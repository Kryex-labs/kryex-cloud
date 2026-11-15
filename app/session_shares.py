"""Shared Kryex Code sessions (migration 070).

A Kryex Code conversation lives on the person's machine. "Share session" uploads a snapshot of it -- the messages, the
working notes, the plan and a little metadata, exactly as the desktop sends them -- for NAMED PEOPLE ONLY. Each person
sees it in Kryex Code under "Shared with you" and imports it as a new conversation of their own; nothing is linked
back, so the owner's copy and theirs go their own ways. A session can hold file contents and command output, so there
is no public or organization-wide link and no web viewer: only the emails the owner typed, signed in to Kryex.

Every share inherits, and is re-checked on EVERY import (so a change takes effect on shares that already exist):
    • the organization's sharing policy, the same one artifacts use (orgs.settings.artifacts, app/artifacts.py):
      sharing on/off, outside emails / allowed domains, the longest a link may live (max_link_days)
    • the owner's account: a suspended, blocked or deleted owner's shares stop opening (404, as if never there)
    • the recipient's account: suspended (licence check) or blocked is refused
    • the share's own expiry (default 30 days, at most 90) and revocation (410)
    • the network guard (main.py): 404s count toward the automatic network block; tokens carry 144 random bits

Anyone who isn't the owner or a recipient gets 404 with no title, whether or not the token exists.

Routes (Kryex Code, licence auth -- the same `Authorization: Bearer <licence>` as /v1/artifacts):
    POST /v1/sessions/share                  share a snapshot with people
    GET  /v1/sessions/shared-with-me         what others shared with me (no payload)
    GET  /v1/sessions/shared/{token}         the snapshot, to import (recipients and the owner)
    GET  /v1/sessions/my-shares              what I shared
    POST /v1/sessions/shares/{token}/revoke  stop sharing
"""
import datetime as _dt
import gzip
import json
import re
import secrets

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .gateway import license_user
from .main import db
from . import artifacts as _art
from . import policy as _policy

router = APIRouter()

MAX_PAYLOAD_BYTES = 8 * 1024 * 1024
MAX_RECIPIENTS = 20
MAX_NOTE_CHARS = 500
MAX_TITLE_CHARS = 120
DEFAULT_DAYS = 30
MAX_DAYS = 90
SHARES_PER_HOUR = 30
_TOKEN_RE = re.compile(r"^[A-Za-z0-9_-]{16,64}$")

_COLS = ("s.id, s.token, s.org_id, s.owner_id, s.owner_email, s.title, s.model_label, s.message_count, s.payload_bytes, "
         "s.recipients, s.note, s.expires_at, s.revoked_at, s.import_count, s.last_imported_at, s.created_at")


def _now():
    return _dt.datetime.now(_dt.timezone.utc)


def _ts(v):
    try:
        return v.isoformat()
    except Exception:
        return v


def _me(con, user: dict):
    """(user id, org id, the account's email, its display name, the org's sharing policy)."""
    from .gateway import _user_org
    uid = user["sub"]
    oid = _user_org(con, uid)
    r = con.run("select email, coalesce(nullif(display_name, ''), nullif(full_name, ''), '') from kryex.profiles "
                "where user_id = cast(:u as uuid)", u=uid)
    email = ((r[0][0] if r else "") or user.get("email") or "").strip().lower()
    name = (r[0][1] if r else "") or ""
    return uid, oid, email, name, _art.org_policy(con, oid)


def _row(r) -> dict:
    keys = ("id", "token", "org_id", "owner_id", "owner_email", "title", "model_label", "message_count", "payload_bytes",
            "recipients", "note", "expires_at", "revoked_at", "import_count", "last_imported_at", "created_at")
    return dict(zip(keys, r))


def _effective_expiry(s: dict, pol: dict):
    """The share's own expiry, or the organization's link cap counted from when it was shared, whichever is first."""
    out = s["expires_at"]
    mx = pol.get("max_link_days") or 0
    if mx and s["created_at"] is not None:
        cap = s["created_at"] + _dt.timedelta(days=mx)
        out = cap if cap < out else out
    return out


def _owner_view(s: dict, pol: dict) -> dict:
    eff = _effective_expiry(s, pol)
    return {"token": s["token"], "title": s["title"], "model_label": s["model_label"],
            "message_count": s["message_count"], "payload_bytes": s["payload_bytes"],
            "recipients": list(s["recipients"] or []), "note": s["note"], "created_at": _ts(s["created_at"]),
            "expires_at": _ts(eff), "expired": eff <= _now(), "revoked": s["revoked_at"] is not None,
            "import_count": s["import_count"], "last_imported_at": _ts(s["last_imported_at"])}


def _owner_name(con, owner_id) -> str:
    r = con.run("select coalesce(nullif(display_name, ''), nullif(full_name, ''), '') from kryex.profiles "
                "where user_id = cast(:u as uuid)", u=str(owner_id))
    return (r[0][0] if r else "") or ""


# ── share ────────────────────────────────────────────────────────────────────
class ShareBody(BaseModel):
    title: str = ""
    model_label: str = ""
    payload: dict
    recipients: list[str]
    note: str = ""
    expires_days: int | None = None     # None: 30 days (or the organization's cap, if shorter)


@router.post("/v1/sessions/share")
def share_session(body: ShareBody, user: dict = Depends(license_user)):
    payload = body.payload if isinstance(body.payload, dict) else {}
    msgs = payload.get("messages")
    if not isinstance(msgs, list) or not msgs:
        raise HTTPException(422, "There's nothing in this session to share yet.")
    raw = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    if len(raw) > MAX_PAYLOAD_BYTES:
        raise HTTPException(413, f"This session is {len(raw) / 1048576:.1f} MB — sharing allows up to 8 MB. "
                                 "Compress it or start the share from a shorter session.")
    title = (body.title or "").strip()[:MAX_TITLE_CHARS] or "Untitled session"
    note = (body.note or "").strip()
    if len(note) > MAX_NOTE_CHARS:
        raise HTTPException(422, f"Keep the note under {MAX_NOTE_CHARS} characters.")
    wanted = {str(e or "").strip().lower() for e in body.recipients or [] if str(e or "").strip()}
    if not wanted:
        raise HTTPException(422, "Add the email of at least one person to share with.")
    if len(wanted) > MAX_RECIPIENTS:
        raise HTTPException(422, f"Share with at most {MAX_RECIPIENTS} people at once.")

    from . import free_guard as _fg
    with db() as con:
        uid, oid, owner_email, owner_name, pol = _me(con, user)
        if not _art._account_ok(con, uid, owner_email):
            raise HTTPException(403, "Your account can't share sessions right now.")
        if not pol["sharing_enabled"]:
            raise HTTPException(403, "Your organization has turned sharing off.")
        recipients = _art._check_emails(sorted(wanted), owner_email, pol)   # format + the org's outside-email rule

        mx = pol.get("max_link_days") or 0
        if body.expires_days is None:
            days = min(DEFAULT_DAYS, mx) if mx else DEFAULT_DAYS
        else:
            days = int(body.expires_days)
            if not 1 <= days <= MAX_DAYS:
                raise HTTPException(422, f"A shared session can stay open for 1 to {MAX_DAYS} days.")
            if mx and days > mx:
                raise HTTPException(403, f"Your organization's links expire within {mx} days.")

        n = _fg._bump(con, [(f"sshare:{uid}", "date_trunc('hour', now())")]).get(f"sshare:{uid}", 0)
        if n > SHARES_PER_HOUR:
            raise HTTPException(429, f"You've shared {SHARES_PER_HOUR} sessions in the last hour. Try again later.")
        _fg.share_storage(con, uid, len(raw))
        _fg.share_emails(con, uid, len([e for e in recipients if e != owner_email]))

        token = secrets.token_urlsafe(18)
        rows = con.run("""insert into kryex.session_shares (token, org_id, owner_id, owner_email, title, model_label,
                              message_count, payload, payload_bytes, recipients, note, expires_at)
                          values (:k, cast(:o as uuid), cast(:u as uuid), :oe, :t, :ml, :mc, :p, :pb,
                                  cast(:r as text[]), :n, now() + make_interval(days => :d))
                          returning id""",
                       k=token, o=oid, u=uid, oe=owner_email, t=title, ml=(body.model_label or "").strip()[:80],
                       mc=len(msgs), p=gzip.compress(raw), pb=len(raw), r=recipients, n=note, d=days)
        sid = str(rows[0][0])
        s = _row(con.run(f"select {_COLS} from kryex.session_shares s where s.id = cast(:i as uuid)", i=sid)[0])
        view = _owner_view(s, pol)
        _policy.audit_event(con, "user", owner_email or uid, "session.shared",
                            {"share_id": sid, "title": title, "recipients": recipients, "messages": len(msgs),
                             "bytes": len(raw), "expires_at": view["expires_at"]}, org_id=oid)

    from . import notify
    for e in recipients:
        if e != owner_email:
            notify.send_async("session_shared", e,
                              {"title": title, "owner": owner_email, "owner_name": owner_name, "note": note,
                               "expires_at": view["expires_at"]},
                              ref=f"session:{sid}:{e}")
    return {"ok": True, "token": token, "expires_at": view["expires_at"], "share": view}


# ── recipient ────────────────────────────────────────────────────────────────
def _open_for(con, s: dict, pol: dict) -> str:
    """'' when this share may be opened now, else why not: 'gone' (owner's account), 'revoked', 'expired', 'policy'."""
    if not _art._account_ok(con, str(s["owner_id"]), s["owner_email"]):
        return "gone"
    if s["revoked_at"] is not None:
        return "revoked"
    if _effective_expiry(s, pol) <= _now():
        return "expired"
    if not pol["sharing_enabled"]:
        return "policy"
    return ""


@router.get("/v1/sessions/shared-with-me")
def shared_with_me(user: dict = Depends(license_user)):
    with db() as con:
        uid, _oid, email, _n, _pol = _me(con, user)
        if not email or not _art._account_ok(con, uid, email, need_profile=False):
            return {"shares": []}
        rows = con.run(f"""select {_COLS}, i.first_imported_at
                             from kryex.session_shares s
                             left join kryex.session_share_imports i on i.share_id = s.id and i.email = :e
                            where :e = any(s.recipients) and s.revoked_at is null and s.expires_at > now()
                            order by s.created_at desc limit 200""", e=email)
        out, pols, names = [], {}, {}
        for r in rows:
            s = _row(r[:16])
            oid = str(s["org_id"])
            pol = pols.get(oid) or pols.setdefault(oid, _art.org_policy(con, oid))
            if _open_for(con, s, pol):
                continue
            if s["owner_id"] not in names:
                names[s["owner_id"]] = _owner_name(con, s["owner_id"])
            out.append({"token": s["token"], "title": s["title"], "model_label": s["model_label"],
                        "from_email": s["owner_email"], "from_name": names[s["owner_id"]], "note": s["note"],
                        "message_count": s["message_count"], "payload_bytes": s["payload_bytes"],
                        "created_at": _ts(s["created_at"]), "expires_at": _ts(_effective_expiry(s, pol)),
                        "imported": r[16] is not None, "imported_at": _ts(r[16])})
    return {"shares": out}


@router.get("/v1/sessions/shared/{token}")
def open_shared(token: str, user: dict = Depends(license_user)):
    """The snapshot, for a recipient to import (or the owner to look at). Everyone else: 404, title never revealed."""
    if not _TOKEN_RE.match(token or ""):
        raise HTTPException(404, "Not found.")
    with db() as con:
        uid, _oid, email, _n, _pol = _me(con, user)
        rows = con.run(f"select {_COLS}, s.payload from kryex.session_shares s where s.token = :k", k=token)
        if not rows:
            raise HTTPException(404, "Not found.")
        s = _row(rows[0][:16])
        is_owner = str(s["owner_id"]) == uid
        is_recipient = bool(email) and email in (s["recipients"] or [])
        if not (is_owner or is_recipient):
            raise HTTPException(404, "Not found.")
        pol = _art.org_policy(con, str(s["org_id"]))
        why = _open_for(con, s, pol)
        if why == "gone":
            raise HTTPException(404, "Not found.")
        if why == "revoked":
            raise HTTPException(410, "The person who shared this session stopped sharing it.")
        if why == "expired":
            raise HTTPException(410, "This shared session has expired. Ask for it to be shared again.")
        if why == "policy":
            raise HTTPException(403, "The organization this session was shared from has turned sharing off.")
        if not is_owner and not _art._account_ok(con, uid, email, need_profile=False):
            raise HTTPException(403, "Your account can't open shared sessions right now.")
        payload = json.loads(gzip.decompress(bytes(rows[0][16])).decode("utf-8"))
        if is_recipient and not is_owner:
            con.run("""insert into kryex.session_share_imports (share_id, email, user_id) values (cast(:i as uuid), :e, cast(:u as uuid))
                       on conflict (share_id, email) do update set imports = kryex.session_share_imports.imports + 1,
                           last_imported_at = now(), user_id = excluded.user_id""",
                    i=str(s["id"]), e=email, u=uid)
            con.run("update kryex.session_shares set import_count = import_count + 1, last_imported_at = now() "
                    "where id = cast(:i as uuid)", i=str(s["id"]))
            _policy.audit_event(con, "user", email, "session.share_imported",
                                {"share_id": str(s["id"]), "title": s["title"], "owner": s["owner_email"]},
                                org_id=str(s["org_id"]))
        share = {"token": s["token"], "title": s["title"], "model_label": s["model_label"],
                 "from_email": s["owner_email"], "from_name": _owner_name(con, s["owner_id"]), "note": s["note"],
                 "message_count": s["message_count"], "created_at": _ts(s["created_at"]),
                 "expires_at": _ts(_effective_expiry(s, pol))}
    return {"share": share, "payload": payload}


# ── owner ────────────────────────────────────────────────────────────────────
@router.get("/v1/sessions/my-shares")
def my_shares(user: dict = Depends(license_user)):
    with db() as con:
        uid, oid, _e, _n, pol = _me(con, user)
        rows = con.run(f"select {_COLS} from kryex.session_shares s where s.owner_id = cast(:u as uuid) "
                       "order by s.created_at desc limit 200", u=uid)
        return {"shares": [_owner_view(_row(r), pol) for r in rows]}


@router.post("/v1/sessions/shares/{token}/revoke")
def revoke_share(token: str, user: dict = Depends(license_user)):
    if not _TOKEN_RE.match(token or ""):
        raise HTTPException(404, "Not found.")
    with db() as con:
        uid, oid, email, _n, _pol = _me(con, user)
        rows = con.run("select id, title, revoked_at from kryex.session_shares where token = :k and owner_id = cast(:u as uuid)",
                       k=token, u=uid)
        if not rows:
            raise HTTPException(404, "Not found.")
        sid, title, revoked = rows[0]
        if revoked is not None:
            return {"ok": True, "revoked": False}
        # The conversation itself is deleted at once (only the record that a share existed is kept): a revoked share can
        # never open again, so keeping its content would only keep the person's data for no reason.
        con.run("""update kryex.session_shares set revoked_at = now(), revoked_by = :b, payload = ''::bytea, payload_bytes = 0
                   where id = cast(:i as uuid)""", b=email or uid, i=str(sid))
        _policy.audit_event(con, "user", email or uid, "session.share_revoked", {"share_id": str(sid), "title": title},
                            org_id=oid)
    return {"ok": True, "revoked": True}


def purge_content(con) -> int:
    """Delete the conversation content of every share that can never open again -- revoked, or past its expiry date
    (a session share is never extended). The row stays as the record that a share existed (title, recipients, dates).
    Run by the sign-up job every couple of minutes (app/signups.py tick). Returns how many were emptied."""
    rows = con.run("""update kryex.session_shares set payload = ''::bytea, payload_bytes = 0
                       where (revoked_at is not null or expires_at <= now()) and octet_length(payload) > 0
                   returning id""")
    return len(rows)
