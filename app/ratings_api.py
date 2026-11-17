"""Session ratings: "How is Kryex doing this session?  Bad / Fine / Good" in Kryex Code (migration 068).

  * the app rates a session:          POST /v1/ratings                  (licence-authenticated, like every desktop call)
  * the person adds a few words:      POST /v1/ratings/{id}/comment
  * the app asks when to show it:     GET  /v1/ratings/config
  * the person's own ratings:         GET  /v1/ratings/mine
  * Kryex Labs staff read them:       GET  /platform/ratings, /platform/ratings/{id}   (platform admins only)
  * staff set how often it shows:     GET/POST /platform/ratings/settings

The app sends only small, plain facts (rating, its session id, reply count, model, effort, app version, the person's
clock and time zone). Who sent it, from which device and which network are filled in here from the licence and the
request -- never taken from the body. No conversation content is ever sent or stored. A fuller report sent from the
"tell us more" box is an ordinary kryex.feedback row linked to the rating (feedback_api.submit_feedback rating_id).
"""
import json
import logging
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Request

from .main import db
from .gateway import license_user
from .platform_api import platform_admin_auth

log = logging.getLogger("kryex.ratings")

user_router = APIRouter()
platform_router = APIRouter(prefix="/platform")

RATINGS = ("bad", "fine", "good")
TRIGGERS = ("replies", "error", "stopped")
DAILY_LIMIT = 60                      # ratings per person per 24 hours (one per session; generous for heavy users)
MAX_COMMENT = 2000
DEFAULT_SETTINGS = {"enabled": True, "after_replies": 3, "on_error": True}
_SETTINGS = {"at": 0.0, "v": None}
_TTL = 60.0


def _s(v, n: int) -> str:
    """A short plain string from the client: text only, no control characters, capped."""
    v = "" if v is None else str(v)
    v = v.encode("utf-8", "replace").decode("utf-8")
    return re.sub(r"[\x00-\x1f\x7f]", " ", v).strip()[:n]


def clean_settings(raw) -> dict:
    raw = raw if isinstance(raw, dict) else {}
    out = dict(DEFAULT_SETTINGS)
    if "enabled" in raw:
        out["enabled"] = bool(raw["enabled"])
    if "on_error" in raw:
        out["on_error"] = bool(raw["on_error"])
    try:
        out["after_replies"] = max(1, min(int(raw.get("after_replies", out["after_replies"])), 50))
    except (TypeError, ValueError):
        pass
    return out


def settings(con) -> dict:
    if _SETTINGS["v"] is not None and time.time() - _SETTINGS["at"] < _TTL:
        return _SETTINGS["v"]
    from . import policy as _policy
    try:
        r = con.run("select settings->'session_rating' from kryex.orgs where id = cast(:o as uuid)", o=_policy.FREE_ORG)
        raw = r[0][0] if r else None
        if isinstance(raw, str):
            raw = json.loads(raw)
    except Exception:
        raw = None
    v = clean_settings(raw)
    _SETTINGS.update(at=time.time(), v=v)
    return v


def _row_json(r, full: bool = False) -> dict:
    (rid, created, email, rating, conv_id, replies, trigger, model, provider, effort, app_version, platform,
     device_label, ip, client_time, tz, locale, comment, comment_at, fid) = r[:20]
    out = {"id": rid, "created_at": created.isoformat() if created else None, "email": email, "rating": rating,
           "conv_id": conv_id, "reply_count": replies, "trigger": trigger, "model": model, "provider": provider,
           "effort": effort, "app_version": app_version, "platform": platform, "device": device_label,
           "client_time": client_time, "time_zone": tz, "locale": locale, "comment": comment,
           "comment_at": comment_at.isoformat() if comment_at else None,
           "feedback_ref": f"KX-{fid}" if fid else None, "feedback_id": fid}
    if full:
        out["ip"] = ip
    return out


_COLS = """r.id, r.created_at, r.email, r.rating, r.conv_id, r.reply_count, r.trigger, r.model, r.provider, r.effort,
           r.app_version, r.platform, r.device_label, r.ip, r.client_time, r.time_zone, r.locale, r.comment,
           r.comment_at, r.feedback_id"""


# ── The app ────────────────────────────────────────────────────────────────────────────────────────────────────────
@user_router.get("/v1/ratings/config")
def rating_config(user: dict = Depends(license_user)):
    with db() as con:
        return settings(con)


@user_router.post("/v1/ratings")
def submit_rating(body: dict, request: Request, user: dict = Depends(license_user)):
    body = body if isinstance(body, dict) else {}
    rating = str(body.get("rating") or "")
    if rating not in RATINGS:
        raise HTTPException(422, "rating must be bad, fine or good")
    trigger = str(body.get("trigger") or "replies")
    if trigger not in TRIGGERS:
        trigger = "replies"
    try:
        replies = max(0, min(int(body.get("reply_count") or 0), 100000))
    except (TypeError, ValueError):
        replies = 0
    uid = user["sub"]
    client_id = _s(body.get("client_id"), 64) or None
    from .client_ip import client_ip
    ip = _s(client_ip(request), 64)
    device_id = _s(user.get("device_id"), 128)
    with db() as con:
        if client_id:
            prior = con.run("select id from kryex.session_ratings where user_id = cast(:u as uuid) and client_id = :c",
                            u=uid, c=client_id)
            if prior:
                return {"ok": True, "id": prior[0][0], "duplicate": True}
        n = con.run("""select count(*) from kryex.session_ratings
                        where user_id = cast(:u as uuid) and created_at > now() - interval '24 hours'""", u=uid)[0][0]
        if n >= DAILY_LIMIT:
            raise HTTPException(429, "Thanks, we have plenty of ratings from you today")
        label = ""
        if device_id:
            d = con.run("select label from kryex.devices where user_id = cast(:u as uuid) and device_id = :d", u=uid, d=device_id)
            label = (d[0][0] or "") if d else ""
        org = user.get("org_id") or None
        if not org:
            o = con.run("select org_id::text from kryex.profiles where user_id = cast(:u as uuid)", u=uid)
            org = o[0][0] if o else None
        try:
            rid = con.run(
                """insert into kryex.session_ratings
                     (user_id, email, org_id, rating, conv_id, reply_count, trigger, model, provider, effort, app_version,
                      platform, device_id, device_label, ip, client_time, time_zone, locale, client_id)
                   values (cast(:u as uuid), :e, cast(:o as uuid), :r, :cv, :n, :t, :m, :p, :ef, :v, :pl, :d, :dl, :ip,
                           :ct, :tz, :lc, :cid) returning id""",
                u=uid, e=_s(user.get("email"), 200), o=org, r=rating, cv=_s(body.get("conv_id"), 80), n=replies, t=trigger,
                m=_s(body.get("model"), 120), p=_s(body.get("provider"), 60), ef=_s(body.get("effort"), 20),
                v=_s(body.get("app_version"), 40), pl=_s(body.get("platform"), 80), d=device_id, dl=_s(label, 120),
                ip=ip, ct=_s(body.get("client_time"), 40), tz=_s(body.get("time_zone"), 60), lc=_s(body.get("locale"), 20),
                cid=client_id)[0][0]
        except Exception:
            prior = con.run("select id from kryex.session_ratings where user_id = cast(:u as uuid) and client_id = :c",
                            u=uid, c=client_id) if client_id else None
            if prior:
                return {"ok": True, "id": prior[0][0], "duplicate": True}
            raise
    log.info("session rating %s: %s", rid, rating)
    return {"ok": True, "id": rid}


@user_router.post("/v1/ratings/{rid}/comment")
def rating_comment(rid: int, body: dict, user: dict = Depends(license_user)):
    comment = _s((body or {}).get("comment"), MAX_COMMENT + 1)
    if len(comment) > MAX_COMMENT:
        raise HTTPException(422, f"Please keep it under {MAX_COMMENT} characters")
    if not comment:
        raise HTTPException(422, "Write a few words first")
    with db() as con:
        r = con.run("""update kryex.session_ratings set comment = :c, comment_at = now()
                        where id = :i and user_id = cast(:u as uuid) returning id""", c=comment, i=rid, u=user["sub"])
    if not r:
        raise HTTPException(404, "No such rating")
    return {"ok": True}


def link_feedback(con, uid: str, rid, fid: int) -> bool:
    """Ties a report to the rating it came from -- only when both belong to the same person."""
    try:
        rid = int(rid)
    except (TypeError, ValueError):
        return False
    r = con.run("""update kryex.session_ratings set feedback_id = :f
                    where id = :i and user_id = cast(:u as uuid)
                      and exists (select 1 from kryex.feedback f where f.id = :f and f.user_id = cast(:u as uuid))
                    returning id""", f=fid, i=rid, u=uid)
    return bool(r)


@user_router.get("/v1/ratings/mine")
def my_ratings(days: int = 365, user: dict = Depends(license_user)):
    days = max(1, min(int(days or 365), 3650))
    with db() as con:
        rows = con.run(f"""select {_COLS} from kryex.session_ratings r
                            where r.user_id = cast(:u as uuid) and r.created_at > now() - make_interval(days => :d)
                            order by r.created_at desc limit 200""", u=user["sub"], d=days)
    items = [_row_json(r) for r in rows]
    for it in items:                       # the person's own view: no device / network details, no email echo
        it.pop("email", None)
    return {"items": items}


# ── Kryex Labs staff ───────────────────────────────────────────────────────────────────────────────────────────────
@platform_router.get("/ratings", dependencies=[Depends(platform_admin_auth)])
def list_ratings(days: int = 30, rating: str = "", q: str = "", model: str = "", limit: int = 200, client: str = ""):
    days = max(1, min(int(days or 30), 3650))
    from . import client_filter as _cf
    client = _cf.norm_client(client)
    limit = max(1, min(int(limit or 200), 500))
    where, args = ["r.created_at > now() - make_interval(days => :d)"], {"d": days}
    if rating in RATINGS:
        where.append("r.rating = :r"); args["r"] = rating
    if model:
        where.append("r.model = :m"); args["m"] = model[:120]
    if q:
        where.append("(r.email ilike :q or r.comment ilike :q or r.device_label ilike :q or r.conv_id = :qe)")
        args["q"] = f"%{q[:120]}%"; args["qe"] = q[:120]
    # client: the app the rated session ran in -- exactly, from the rating's device (app/client_filter.py).
    rclient = _cf.device_client_sql("r")
    if client:
        where.append(f"{rclient} = :cf_client"); args["cf_client"] = client
    w = " and ".join(where)
    with db() as con:
        rows = con.run(f"select {_COLS} from kryex.session_ratings r where {w} order by r.created_at desc limit {limit}", **args)
        row_client = dict(con.run(f"select r.id, {rclient} from kryex.session_ratings r where r.id = any(:ids)",
                                  ids=[r[0] for r in rows])) if rows else {}
        counts = dict(con.run(f"select r.rating, count(*) from kryex.session_ratings r where {w} group by r.rating", **args))
        by_day = con.run(f"""select to_char(date_trunc('day', r.created_at), 'YYYY-MM-DD'),
                                    count(*) filter (where r.rating = 'good'), count(*) filter (where r.rating = 'fine'),
                                    count(*) filter (where r.rating = 'bad')
                               from kryex.session_ratings r where {w} group by 1 order by 1""", **args)
        by_model = con.run(f"""select r.model, count(*) filter (where r.rating = 'good'), count(*) filter (where r.rating = 'fine'),
                                      count(*) filter (where r.rating = 'bad')
                                 from kryex.session_ratings r where {w} group by 1 order by count(*) desc limit 20""", **args)
        by_version = con.run(f"""select r.app_version, count(*) filter (where r.rating = 'good'), count(*) filter (where r.rating = 'fine'),
                                        count(*) filter (where r.rating = 'bad')
                                   from kryex.session_ratings r where {w} group by 1 order by 1 desc limit 20""", **args)
        cfg = settings(con)
    total = sum(int(v) for v in counts.values())
    good, fine, bad = (int(counts.get(k, 0)) for k in ("good", "fine", "bad"))
    split = lambda rows: [{"key": r[0] or "(unknown)", "good": int(r[1]), "fine": int(r[2]), "bad": int(r[3])} for r in rows]
    return {"summary": {"total": total, "good": good, "fine": fine, "bad": bad,
                        "good_pct": round(100 * good / total) if total else None,
                        "bad_pct": round(100 * bad / total) if total else None},
            "by_day": [{"day": r[0], "good": int(r[1]), "fine": int(r[2]), "bad": int(r[3])} for r in by_day],
            "by_model": split(by_model), "by_version": split(by_version),
            "items": [{**_row_json(r, full=True), "client": row_client.get(r[0])} for r in rows], "settings": cfg,
            "client": {"client": client}}


@platform_router.get("/ratings/settings", dependencies=[Depends(platform_admin_auth)])
def get_rating_settings():
    _SETTINGS.update(at=0.0, v=None)
    with db() as con:
        return settings(con)


@platform_router.post("/ratings/settings")
def save_rating_settings(body: dict, who: dict = Depends(platform_admin_auth)):
    from . import policy as _policy
    with db() as con:
        v = clean_settings({**settings(con), **(body or {})})
        con.run("""update kryex.orgs set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{session_rating}', cast(:v as jsonb), true)
                    where id = cast(:o as uuid)""", v=json.dumps(v), o=_policy.FREE_ORG)
        _policy.audit_event(con, "admin", (who or {}).get("email") or "platform", "platform.session_rating.updated", v,
                            org_id=_policy.FREE_ORG)
    _SETTINGS.update(at=time.time(), v=v)
    return v


@platform_router.get("/ratings/{rid}", dependencies=[Depends(platform_admin_auth)])
def get_rating(rid: int):
    with db() as con:
        r = con.run(f"select {_COLS}, r.user_id::text, r.org_id::text from kryex.session_ratings r where r.id = :i", i=rid)
        if not r:
            raise HTTPException(404, "No such rating")
        row = r[0]
        out = _row_json(row, full=True)
        out["user_id"], out["org_id"] = row[20], row[21]
        if out["feedback_id"]:
            f = con.run("select id, kind, left(message, 600), status, created_at from kryex.feedback where id = :f",
                        f=out["feedback_id"])
            if f:
                out["feedback"] = {"id": f[0][0], "ref": f"KX-{f[0][0]}", "kind": f[0][1], "message": f[0][2],
                                   "status": f[0][3], "created_at": f[0][4].isoformat() if f[0][4] else None}
        org = con.run("select name from kryex.orgs where id = cast(:o as uuid)", o=row[21]) if row[21] else []
        out["org_name"] = org[0][0] if org else ""
        hist = con.run(f"""select {_COLS} from kryex.session_ratings r
                            where r.user_id = cast(:u as uuid) and r.id <> :i order by r.created_at desc limit 20""",
                       u=row[20], i=rid) if row[20] else []
        out["history"] = [_row_json(h) for h in hist]
    return out
