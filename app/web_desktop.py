"""Kryex Code desktop <-> the person's Kryex web cloud machine (app.kryexlabs.com).

The desktop app shows the person's CLOUD sessions next to its local ones and can open them. Three pieces, none of which
gives a machine or a browser anything new:

  POST /v1/web/desktop-token   desktop licence -> a broker pass (~5 min) for that person + device. Minted only for a
                               desktop licence (never a web machine's), after every check the licence already gets
                               (account active, device not revoked or signed out, network not blocked). Signed with
                               KRYEX_DESKTOP_BROKER_KEY, held only by Kryex Cloud and the kryex-web broker; the desktop
                               keeps it in memory and asks again when it expires. Revoking the device stops new passes.
  POST /web/sessions/summary   the cloud machine (its machine credential, web_github.machine_user: NAT only, verified
                               device, browser seen recently) reports its session list: id, title, Chat/Code, repo,
                               updated_at, status. Never content. Cleaned and capped here.
  GET  /v1/web/sessions        desktop licence -> that list, so the desktop lists cloud sessions WITHOUT waking the
                               machine (it wakes only when the person opens one, through the broker).

Off (404) until KRYEX_DESKTOP_BROKER_KEY is set.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import time

from fastapi import APIRouter, Depends, HTTPException, Request

from .main import db
from .gateway import license_user

router = APIRouter()

TOKEN_TTL_S = 300
MAX_SESSIONS = 500
SUMMARY_MIN_GAP_S = 10
_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f  ]")
_STATUSES = {"running", "attention", "error", "done", ""}


def _key() -> str:
    return os.environ.get("KRYEX_DESKTOP_BROKER_KEY", "")


def enabled() -> bool:
    return len(_key()) >= 32


def _b64(b: bytes) -> str:
    return base64.urlsafe_b64encode(b).decode().rstrip("=")


def mint(uid: str, device: str, now: float | None = None, key: str | None = None) -> str:
    """kxd1.<payload>.<mac>: payload {u, d, e}; mac = HMAC-SHA256(key, "kryex-desktop-broker:" + payload)."""
    payload = _b64(json.dumps({"u": uid, "d": device, "e": int((now or time.time()) + TOKEN_TTL_S)},
                              separators=(",", ":")).encode())
    mac = hmac.new((key if key is not None else _key()).encode(), f"kryex-desktop-broker:{payload}".encode(),
                   hashlib.sha256).hexdigest()
    return f"kxd1.{payload}.{mac}"


def _desktop(user: dict, request: Request) -> dict:
    """A desktop licence only: never a Kryex web machine's (which already reaches its own machine)."""
    if not enabled():
        raise HTTPException(404, "Not Found")
    if user.get("client") == "web":
        raise HTTPException(403, "This is for the Kryex Code desktop app.")
    device = str(user.get("device_id") or "")
    if not device:
        raise HTTPException(403, "Sign in to Kryex Code again to use your cloud sessions.")
    from . import user_admin as _ua
    from .client_ip import client_ip
    if _ua.network_blocked(db, client_ip(request)):
        raise HTTPException(403, "Access from this network has been blocked by Kryex Labs.")
    return {"uid": str(user["sub"]), "device": device}


@router.post("/v1/web/desktop-token")
def desktop_token(request: Request, user: dict = Depends(license_user)):
    d = _desktop(user, request)
    return {"token": mint(d["uid"], d["device"]), "expires_in": TOKEN_TTL_S}


def _clean(items) -> list:
    out = []
    if not isinstance(items, list):
        return out
    for s in items[:MAX_SESSIONS]:
        if not isinstance(s, dict):
            continue
        sid = str(s.get("id") or "")
        if not _ID.match(sid):
            continue
        repo = str(s.get("repo") or "")
        status = str(s.get("status") or "")
        try:
            updated = float(s.get("updated_at") or 0)
        except (TypeError, ValueError):
            updated = 0.0
        out.append({
            "id": sid,
            "title": _CTRL.sub(" ", str(s.get("title") or ""))[:200],
            "kind": "code" if s.get("kind") == "code" else "chat",
            "repo": repo if _REPO.match(repo) else "",
            "updated_at": updated if 0 <= updated < 1e11 else 0.0,
            "status": status if status in _STATUSES else "",
        })
    return out


@router.post("/web/sessions/summary")
async def sessions_summary(request: Request):
    from .web_github import machine_user
    if not enabled():
        raise HTTPException(404, "Not Found")
    who = machine_user(request)
    raw = await request.body()
    if len(raw) > 512 * 1024:
        raise HTTPException(413, "Too large.")
    try:
        body = json.loads(raw or b"{}")
    except ValueError:
        raise HTTPException(400, "Bad request.")
    sessions = _clean(body.get("sessions") if isinstance(body, dict) else None)
    with db() as con:
        last = con.run("""select extract(epoch from now() - updated_at) from kryex.web_session_summaries
                           where user_id = cast(:u as uuid)""", u=who["user_id"])
        if last and last[0][0] is not None and float(last[0][0]) < SUMMARY_MIN_GAP_S:
            return {"ok": True, "skipped": True}
        con.run("""insert into kryex.web_session_summaries (user_id, device_id, sessions, updated_at)
                   values (cast(:u as uuid), :d, cast(:s as jsonb), now())
                   on conflict (user_id) do update set device_id = excluded.device_id, sessions = excluded.sessions,
                                                       updated_at = excluded.updated_at""",
                u=who["user_id"], d=who["device_id"], s=json.dumps(sessions))
    return {"ok": True, "count": len(sessions)}


@router.get("/v1/web/sessions")
def my_cloud_sessions(request: Request, user: dict = Depends(license_user)):
    d = _desktop(user, request)
    with db() as con:
        r = con.run("""select sessions, extract(epoch from updated_at) from kryex.web_session_summaries
                        where user_id = cast(:u as uuid)""", u=d["uid"])
    if not r:
        return {"sessions": [], "updated_at": None}
    sessions = r[0][0] if isinstance(r[0][0], list) else json.loads(r[0][0] or "[]")
    return {"sessions": sessions, "updated_at": float(r[0][1]) if r[0][1] is not None else None}
