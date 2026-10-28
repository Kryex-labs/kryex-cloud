"""In-app feedback: the desktop app's "Report a problem / idea" lands here.

Two audiences, two doors:
  * a signed-in user sends a report:   POST /v1/feedback            (license-authenticated, like every desktop call)
  * Kryex Labs staff read them:        GET/POST /platform/feedback*  (platform admins only, never an org admin)
  * staff answer the person by email:  POST /platform/feedback/{id}/reply (sent through the same mail route as every other
                                       Kryex email, recorded in kryex.feedback_replies, migration 058)

A report is a message plus optional attachments: screenshots and a gzip'd, already-redacted log excerpt. Attachments live in
their own table so listing reports never reads the big columns. Everything here is defensive about size and type: this is
an endpoint that accepts files from clients, so it checks what it is given rather than trusting the label on it.
"""
import base64
import binascii
import json
import logging
import os

from fastapi import APIRouter, Depends, HTTPException

from .main import db
from .gateway import license_user
from .platform_api import platform_admin_auth
from . import notify as _notify

log = logging.getLogger("kryex.feedback")

user_router = APIRouter()
platform_router = APIRouter(prefix="/platform")

KINDS = ("bug", "idea", "confusing", "support", "other")
STATUSES = ("new", "seen", "resolved", "wontfix")

MAX_MESSAGE = 5000
MIN_MESSAGE = 3
MAX_IMAGES = 4
MAX_IMAGE_BYTES = 2_500_000
MAX_LOGS_BYTES = 1_000_000
MAX_TOTAL_BYTES = 8_000_000
MAX_CONTEXT_JSON = 8_000
DAILY_LIMIT = 10                      # reports per user per 24 hours
MAX_REPLY_SUBJECT = 200
MAX_REPLY_MESSAGE = 10000

# Every report / question / idea is emailed here, whoever sent it and whichever org they are in. Comma-separated to add more.
NOTIFY_TO = [a.strip().lower() for a in os.environ.get("FEEDBACK_NOTIFY_TO", "deepak@kryexlabs.com").split(",") if a.strip()]

_IMAGE_MAGIC = (
    (b"\x89PNG\r\n\x1a\n", "image/png"),
    (b"\xff\xd8\xff", "image/jpeg"),
)


def _wf(v):
    """Text safe for the database: a lone surrogate cannot be stored (or encoded as UTF-8), so it is replaced."""
    if isinstance(v, str):
        return v.encode("utf-8", "replace").decode("utf-8")
    if isinstance(v, dict):
        return {_wf(k): _wf(x) for k, x in v.items()}
    if isinstance(v, list):
        return [_wf(x) for x in v]
    return v


def _decode(b64: str, what: str) -> bytes:
    try:
        return base64.b64decode(b64 or "", validate=True)
    except (binascii.Error, ValueError):
        raise HTTPException(422, f"{what} is not valid base64")


def _image_type(raw: bytes) -> str:
    for magic, ctype in _IMAGE_MAGIC:
        if raw.startswith(magic):
            return ctype
    if raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        return "image/webp"
    return ""


def _clean_context(ctx) -> dict:
    """Small, flat, string-valued diagnostics only. Anything else is dropped, and the whole thing is size-capped."""
    out = {}
    if isinstance(ctx, dict):
        for k, v in list(ctx.items())[:40]:
            if isinstance(v, (str, int, float, bool)) or v is None:
                out[str(k)[:60]] = v if not isinstance(v, str) else v[:300]
    if len(json.dumps(out)) > MAX_CONTEXT_JSON:
        return {"_note": "diagnostics too large, dropped"}
    return out


@user_router.post("/v1/feedback")
def submit_feedback(body: dict, user: dict = Depends(license_user)):
    body = _wf(body)
    message = str(body.get("message") or "").strip()
    if len(message) < MIN_MESSAGE:
        raise HTTPException(422, "Tell us a little about what happened")
    if len(message) > MAX_MESSAGE:
        raise HTTPException(422, f"That is a bit long: please keep it under {MAX_MESSAGE} characters")
    kind = str(body.get("kind") or "bug")
    if kind not in KINDS:
        kind = "other"

    files, total = [], 0
    images = body.get("images") or []
    if not isinstance(images, list) or len(images) > MAX_IMAGES:
        raise HTTPException(422, f"At most {MAX_IMAGES} images")
    for i, im in enumerate(images):
        im = im if isinstance(im, dict) else {}
        raw = _decode(im.get("data"), "An image")
        ctype = _image_type(raw)
        if not ctype:
            raise HTTPException(422, "Images must be PNG, JPEG or WebP")
        if len(raw) > MAX_IMAGE_BYTES:
            raise HTTPException(413, "An image is too large (limit about 2.5 MB)")
        total += len(raw)
        role = "screenshot" if im.get("role") == "screenshot" else "image"
        files.append((role, str(im.get("name") or f"{role}-{i + 1}")[:120], ctype, raw))

    logs = body.get("logs_gz")
    if logs:
        raw = _decode(logs, "The logs")
        if raw[:2] != b"\x1f\x8b":
            raise HTTPException(422, "Logs must be gzip")
        if len(raw) > MAX_LOGS_BYTES:
            raise HTTPException(413, "The log excerpt is too large")
        total += len(raw)
        files.append(("logs", "kryex-logs.txt.gz", "application/gzip", raw))
    if total > MAX_TOTAL_BYTES:
        raise HTTPException(413, "Attachments are too large in total")

    uid = user["sub"]
    # The app queues reports and retries until one gets through, so the same report can arrive twice (the first reply was
    # lost on a slow link). A client-made id makes a repeat harmless: it is answered with the original, not stored again.
    client_id = str(body.get("client_id") or "")[:64]
    with db() as con:
        if client_id:
            prior = con.run("select id from kryex.feedback where user_id = cast(:u as uuid) and client_id = :c", u=uid, c=client_id)
            if prior:
                return {"ok": True, "id": prior[0][0], "ref": f"KX-{prior[0][0]}", "duplicate": True}
        n = con.run("select count(*) from kryex.feedback where user_id = cast(:u as uuid) and created_at > now() - interval '24 hours'",
                    u=uid)[0][0]
        if n >= DAILY_LIMIT:
            raise HTTPException(429, "You've sent a lot of reports today. Thank you, we have them; please try again tomorrow")
        email = (user.get("email") or "")[:200]
        try:
            fid = con.run(
                """insert into kryex.feedback (user_id, email, kind, message, app_version, platform, context, client_id)
                   values (cast(:u as uuid), :e, :k, :m, :v, :p, cast(:c as jsonb), :cid) returning id""",
                u=uid, e=email, k=kind, m=message, v=str(body.get("app_version") or "")[:40],
                p=str(body.get("platform") or "")[:80], c=json.dumps(_clean_context(body.get("context"))),
                cid=client_id or None)[0][0]
        except Exception:
            # Two copies of the same report racing each other: the unique index let one in. Answer with that one.
            prior = con.run("select id from kryex.feedback where user_id = cast(:u as uuid) and client_id = :c", u=uid, c=client_id) if client_id else None
            if prior:
                return {"ok": True, "id": prior[0][0], "ref": f"KX-{prior[0][0]}", "duplicate": True}
            raise
        for role, name, ctype, raw in files:
            con.run("""insert into kryex.feedback_files (feedback_id, role, name, content_type, size, data)
                       values (:f, :r, :n, :t, :s, :d)""", f=fid, r=role, n=name, t=ctype, s=len(raw), d=raw)
        _tell_staff(con, fid, email, kind, message, len(files))
    return {"ok": True, "id": fid, "ref": f"KX-{fid}"}


def _tell_staff(con, fid: int, email: str, kind: str, message: str, n_files: int):
    """One email per report to the Kryex Labs inbox (NOTIFY_TO). Never allowed to fail the submission."""
    try:
        for addr in NOTIFY_TO:
            _notify.send_async("feedback", addr, {"user_email": email, "kind": kind, "message": message[:600],
                                                  "attachments": n_files, "ref": f"KX-{fid}"}, ref=f"feedback-{fid}")
    except Exception as e:
        log.warning("feedback %s: staff notification skipped: %s", fid, e)


# ── Staff side ───────────────────────────────────────────────────────────────

@platform_router.get("/feedback", dependencies=[Depends(platform_admin_auth)])
def list_feedback(status: str = "", kind: str = "", limit: int = 100):
    limit = max(1, min(int(limit or 100), 200))
    where, args = [], {}
    if status in STATUSES:
        where.append("f.status = :s"); args["s"] = status
    if kind in KINDS:
        where.append("f.kind = :k"); args["k"] = kind
    w = ("where " + " and ".join(where)) if where else ""
    with db() as con:
        rows = con.run(
            f"""select f.id, f.created_at, f.email, f.kind, left(f.message, 240), f.status, f.app_version, f.platform,
                       (select count(*) from kryex.feedback_files x where x.feedback_id = f.id and x.role <> 'logs'),
                       exists (select 1 from kryex.feedback_files x where x.feedback_id = f.id and x.role = 'logs')
                  from kryex.feedback f {w} order by f.created_at desc limit {limit}""", **args)
        counts = dict(con.run("select status, count(*) from kryex.feedback group by status"))
    return {"counts": {s: int(counts.get(s, 0)) for s in STATUSES},
            "reports": [{"id": r[0], "ref": f"KX-{r[0]}", "created_at": r[1].isoformat() if r[1] else None, "email": r[2],
                         "kind": r[3], "preview": r[4], "status": r[5], "app_version": r[6], "platform": r[7],
                         "images": int(r[8]), "has_logs": bool(r[9])} for r in rows]}


@platform_router.get("/feedback/{fid}", dependencies=[Depends(platform_admin_auth)])
def get_feedback(fid: int):
    with db() as con:
        r = con.run("""select id, created_at, email, kind, message, app_version, platform, context, status, admin_note
                         from kryex.feedback where id = :i""", i=fid)
        if not r:
            raise HTTPException(404, "No such report")
        files = con.run("select id, role, name, content_type, size from kryex.feedback_files where feedback_id = :i order by id", i=fid)
    r = r[0]
    ctx = r[7] if isinstance(r[7], dict) else {}
    return {"id": r[0], "ref": f"KX-{r[0]}", "created_at": r[1].isoformat() if r[1] else None, "email": r[2], "kind": r[3],
            "message": r[4], "app_version": r[5], "platform": r[6], "context": ctx, "status": r[8], "admin_note": r[9],
            "files": [{"id": f[0], "role": f[1], "name": f[2], "content_type": f[3], "size": f[4]} for f in files],
            "replies": _replies(fid)}


def _reply_json(x) -> dict:
    return {"id": x[0], "created_at": x[1].isoformat() if x[1] else None, "sent_by": x[2], "to": x[3], "subject": x[4],
            "message": x[5], "status": x[6], "error": x[7]}


def _replies(fid: int) -> list:
    """Replies already sent for this report, oldest first. On its own connection and defensive, so a database without
    migration 058 still shows the report itself."""
    try:
        with db() as con:
            rows = con.run("""select id, created_at, sent_by, to_email, subject, message, status, error
                                from kryex.feedback_replies where feedback_id = :i order by created_at, id""", i=fid)
        return [_reply_json(x) for x in rows]
    except Exception as e:
        log.warning("feedback %s: replies not loaded: %s", fid, e)
        return []


@platform_router.get("/feedback/{fid}/files/{file_id}", dependencies=[Depends(platform_admin_auth)])
def get_feedback_file(fid: int, file_id: int):
    with db() as con:
        r = con.run("select name, content_type, data from kryex.feedback_files where id = :f and feedback_id = :i", f=file_id, i=fid)
    if not r:
        raise HTTPException(404, "No such attachment")
    name, ctype, data = r[0]
    return {"name": name, "content_type": ctype, "data": base64.b64encode(bytes(data)).decode("ascii")}


@platform_router.post("/feedback/{fid}/status")
def set_feedback_status(fid: int, body: dict, who: dict = Depends(platform_admin_auth)):
    status = str(body.get("status") or "")
    if status not in STATUSES:
        raise HTTPException(422, f"status must be one of {', '.join(STATUSES)}")
    note = body.get("note")
    with db() as con:
        if note is None:
            r = con.run("update kryex.feedback set status = :s where id = :i returning id", s=status, i=fid)
        else:
            r = con.run("update kryex.feedback set status = :s, admin_note = :n where id = :i returning id",
                        s=status, n=str(note)[:2000], i=fid)
    if not r:
        raise HTTPException(404, "No such report")
    return {"ok": True}


@platform_router.post("/feedback/{fid}/reply")
def reply_to_feedback(fid: int, body: dict, who: dict = Depends(platform_admin_auth)):
    """Email the person who sent this report, from the console. Sent now (not queued), so the page can say truthfully
    whether it went out; every attempt is recorded, a failed one with the reason."""
    subject = " ".join(str(body.get("subject") or "").split())
    message = "\n".join(str(body.get("message") or "").splitlines()).strip()
    if not subject or len(subject) > MAX_REPLY_SUBJECT:
        raise HTTPException(422, f"Subject must be 1-{MAX_REPLY_SUBJECT} characters")
    if not message or len(message) > MAX_REPLY_MESSAGE:
        raise HTTPException(422, f"Message must be 1-{MAX_REPLY_MESSAGE} characters")
    with db() as con:
        r = con.run("select email, kind, message, status from kryex.feedback where id = :i", i=fid)
        if not r:
            raise HTTPException(404, "No such report")
        to, kind, original, status = r[0]
        to = (to or "").strip().lower()
        if not to or _notify.suppressed(to):
            raise HTTPException(422, "This report has no email address that can be written to")
        rid = con.run("""insert into kryex.feedback_replies (feedback_id, sent_by, to_email, subject, message)
                         values (:f, :b, :t, :s, :m) returning id""",
                      f=fid, b=str(who.get("email") or "")[:200], t=to, s=subject, m=message)[0][0]
    result = _notify.send("feedback_reply", to, {"subject": subject, "message": message, "ref": f"KX-{fid}",
                                                 "kind": kind, "original": (original or "")[:600]},
                          ref=f"feedback-reply-{rid}")
    ok = result == _notify.SENT
    err = "" if ok else ("Email is switched off on this server, or this person's daily email limit was reached"
                         if result == _notify.SKIPPED else "The mail server did not accept the message. Try again in a moment.")
    with db() as con:
        con.run("update kryex.feedback_replies set status = :s, error = :e where id = :i",
                s="sent" if ok else "failed", e=err, i=rid)
        if ok and status == "new":
            con.run("update kryex.feedback set status = 'seen' where id = :i and status = 'new'", i=fid)
        row = con.run("""select id, created_at, sent_by, to_email, subject, message, status, error
                           from kryex.feedback_replies where id = :i""", i=rid)[0]
    if not ok:
        raise HTTPException(502, err)
    return {"ok": True, "reply": _reply_json(row)}

