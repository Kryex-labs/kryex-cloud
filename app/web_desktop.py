"""Kryex Code desktop <-> the person's Kryex web cloud machine (app.kryexlabs.com).

The desktop app shows the person's CLOUD sessions next to its local ones and can open them. Opening one drives the
cloud machine (commands, terminal, the GitHub repos the person allowed), so a desktop licence -- or a stolen password
used on someone else's computer -- must not be enough on its own:

  ACCESS (like Claude Code). A computer signed in to the account may open the cloud machine: its first use records it
  as "allowed", and the first time it connects the person is emailed ("not you? remove it"). Only the broker-signed
  browser routes (/web/desktop/b/pairs, WEB_CLIENT_KEY, held by the broker only) can remove it (or allow it again) --
  never a licence, never a machine. Remove takes effect at once: the broker re-checks open desktop connections, and a
  removed computer stays refused. Revoked / signed-out devices are refused.

  POST /v1/web/desktop-token   desktop licence of an ALLOWED computer -> a broker pass (~5 min) for person + device.
                               Refused: a web machine's licence, an unpaired computer, hosting / VPN / blocked
                               networks (the Free plan sign-in rules, unless staff trust the network), more than
                               MINT_PER_HOUR_USER per person or MINT_PER_HOUR_DEVICE per computer. Every pass audited.
  POST /web/desktop/b/check    broker-signed: is this computer still allowed (and not revoked)? On "connect" it is
                               audited, and the first time a computer opens the machine the person gets an email.
  POST /web/sessions/summary   the cloud machine (machine credential: NAT only, verified machine) reports its session
                               list: id, title, Chat/Code, repo, updated_at, status. Never content. Cleaned and capped.
  GET  /v1/web/sessions        desktop licence of an allowed computer -> that list (no machine wake-up).

CLOUD MACHINES ARE OFF since 2026-12-16 (KRYEX_WEB_CODE, the same switch as kryex-web's broker): Code runs in the desktop
app, the web is Chat. GET /v1/web/sessions then answers 403 {"code": "enterprise"}, the answer every desktop since
0.2.42 takes as "this person has no cloud sessions": its Kryex Cloud section isn't shown, with no message. (From 0.2.46
it also takes away "Cloud…" and "Continue in cloud".) The broker refuses the connection itself, with the reason.

A desktop pass never touches web presence: Kryex's free models on the cloud machine stay tied to the person's BROWSER.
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
from fastapi.responses import JSONResponse

from .main import db
from .gateway import license_user

router = APIRouter()

TOKEN_TTL_S = 300
MAX_SESSIONS = 500
SUMMARY_MIN_GAP_S = 10
MINT_PER_HOUR_USER = 30
MINT_PER_HOUR_DEVICE = 20
MAX_OPEN_REQUESTS = 10
_ID = re.compile(r"^[A-Za-z0-9_.:-]{1,80}$")
_DEV = re.compile(r"^[0-9a-f]{32}$")
_REPO = re.compile(r"^[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f  ]")
_STATUSES = {"running", "attention", "error", "done", ""}
NOT_ALLOWED = ("You removed this computer from your Kryex cloud machine. To use it again, allow it at app.kryexlabs.com "
               "-> Settings -> Allowed computers.")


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


def _place(request: Request) -> str:
    """Approximate place from the load balancer's geo header (display only, never a decision): "Region, City".
    The header's NAME is a secret (KRYEX_GEO_HEADER, set on the load balancer's custom request header and here), so a
    client can't send a fake one that looks like the load balancer's -- a place like the person's own city would make a
    stolen-password request look legitimate. Unset -> no place at all (the IP only)."""
    name = os.environ.get("KRYEX_GEO_HEADER", "").strip().lower()
    if len(name) < 20:
        return ""
    values = request.headers.getlist(name) if hasattr(request.headers, "getlist") else [request.headers.get(name) or ""]
    raw = values[-1] if values else ""
    parts = [p.strip() for p in raw.split(",") if p.strip() and p.strip().lower() not in ("unknown", "{client_city}")]
    return _CTRL.sub(" ", ", ".join(parts))[:80]


def _refuse(status: int, code: str, message: str):
    raise HTTPException(status, {"code": code, "message": message})


def _desktop(user: dict, request: Request) -> dict:
    """A desktop licence only (never a Kryex web machine's), from a network the Free plan would accept."""
    if not enabled():
        raise HTTPException(404, "Not Found")
    if user.get("client") == "web":
        _refuse(403, "desktop_only", "This is for the Kryex Code desktop app.")
    device = str(user.get("device_id") or "")
    if not _DEV.match(device):
        _refuse(403, "sign_in_again", "Sign in to Kryex Code again to use your cloud sessions.")
    from . import user_admin as _ua, free_access as _fa
    from .client_ip import client_ip
    ip = client_ip(request)
    if _ua.network_blocked(db, ip):
        _refuse(403, "network_blocked", "Access from this network has been blocked by Kryex Labs.")
    with db() as con:
        provider = _fa._hosting(con, ip, when="signup")
    if provider:
        _refuse(403, "hosting_network", "Your Kryex cloud machine can't be opened from a hosting or VPN network. "
                                        "Turn off the VPN or use another network.")
    return {"uid": str(user["sub"]), "device": device, "ip": ip, "email": user.get("email") or "", "place": _place(request)}


def _pair(con, uid: str, device: str) -> dict | None:
    r = con.run("""select status, name, platform, first_ip, last_ip, notified_at, mint_hour, mint_count
                     from kryex.web_desktop_pairs where user_id = cast(:u as uuid) and device_id = :d""", u=uid, d=device)
    if not r:
        return None
    k = ("status", "name", "platform", "first_ip", "last_ip", "notified_at", "mint_hour", "mint_count")
    return dict(zip(k, r[0]))


def _require_allowed(d: dict) -> None:
    """Like Claude Code: a computer signed in to the person's Kryex account may open their cloud machine -- signing in
    is the proof (a full sign-in on that computer, a device-bound licence, revocable in Settings > Account). Its first
    use records it as "allowed" (audited); the first time it actually connects the person is emailed ("not you?
    remove it", b_check) and it shows in Settings > Allowed computers, where Remove takes effect at once. A computer
    the person removed stays refused until they allow it again; a revoked or signed-out device is refused by the
    broker's checks. The network rules (_desktop) and the pass rate limits still apply.
    (2026-11-16, the person's decision: before, every computer had to be allowed from the browser first.)"""
    from . import policy as _policy
    with db() as con:
        p = _pair(con, d["uid"], d["device"])
        if p is None or p["status"] == "requested":
            dev = con.run("""select coalesce(label, ''), coalesce(platform, ''), revoked_at, signed_out_at
                               from kryex.devices where user_id = cast(:u as uuid) and device_id = :d""",
                          u=d["uid"], d=d["device"])
            if not dev or dev[0][2] is not None or dev[0][3] is not None:
                _refuse(403, "sign_in_again", "Sign in to Kryex Code again to use your cloud sessions.")
            name, platform = _CTRL.sub(" ", dev[0][0])[:80], _CTRL.sub(" ", dev[0][1])[:40]
            con.run("""insert into kryex.web_desktop_pairs (user_id, device_id, status, name, platform, first_ip, last_ip,
                                                            place, allowed_at)
                       values (cast(:u as uuid), :d, 'allowed', :n, :p, :ip, :ip, :pl, now())
                       on conflict (user_id, device_id) do update
                          set status = 'allowed', allowed_at = now()
                        where kryex.web_desktop_pairs.status = 'requested'""",
                    u=d["uid"], d=d["device"], n=name, p=platform, ip=d["ip"][:64], pl=d["place"])
            _policy.audit_event(con, "user", d["email"] or d["uid"], "web_desktop.auto_allowed",
                                {"user_id": d["uid"], "device_id": d["device"], "ip": d["ip"], "place": d["place"]})
            p = _pair(con, d["uid"], d["device"])
        elif p["status"] == "denied":
            _policy.audit_event(con, "user", d["email"] or d["uid"], "web_desktop.denied_attempt",
                                {"user_id": d["uid"], "device_id": d["device"], "ip": d["ip"]})
    if not p or p["status"] != "allowed":
        _refuse(403, "desktop_not_allowed", NOT_ALLOWED)


@router.post("/v1/web/desktop-token")
def desktop_token(request: Request, user: dict = Depends(license_user)):
    d = _desktop(user, request)
    from . import policy as _policy
    hour = int(time.time() // 3600)
    _require_allowed(d)
    with db() as con:
        used = con.run("""update kryex.web_desktop_pairs
                             set mint_count = case when mint_hour = :h then mint_count + 1 else 1 end,
                                 mint_hour = :h, last_ip = :ip, last_used_at = now()
                           where user_id = cast(:u as uuid) and device_id = :d returning mint_count""",
                       h=hour, ip=d["ip"][:64], u=d["uid"], d=d["device"])[0][0]
        total = con.run("""select coalesce(sum(mint_count), 0) from kryex.web_desktop_pairs
                            where user_id = cast(:u as uuid) and mint_hour = :h""", u=d["uid"], h=hour)[0][0]
        if used > MINT_PER_HOUR_DEVICE or total > MINT_PER_HOUR_USER:
            _refuse(429, "too_many", "Too many cloud machine sign-ins from this computer. Try again in an hour.")
        _policy.audit_event(con, "user", d["email"] or d["uid"], "web_desktop.token",
                            {"user_id": d["uid"], "device_id": d["device"], "ip": d["ip"]})
    return {"token": mint(d["uid"], d["device"]), "expires_in": TOKEN_TTL_S}


# ── the person's browser, through the broker (broker-signed: web_github.broker_user) ────────────────────
@router.get("/web/desktop/b/pairs")
async def b_pairs(request: Request):
    from .web_github import broker_user
    if not enabled():
        raise HTTPException(404, "Not Found")
    who = await broker_user(request)
    with db() as con:
        rows = con.run("""select device_id, status, name, platform, first_ip, last_ip, requested_at, allowed_at, last_used_at,
                                 place
                            from kryex.web_desktop_pairs where user_id = cast(:u as uuid) order by requested_at desc""",
                       u=who["user_id"])
    iso = lambda t: t.isoformat() if t else None
    return {"computers": [{"device_id": r[0], "status": r[1], "name": r[2], "platform": r[3], "first_ip": r[4],
                           "last_ip": r[5], "requested_at": iso(r[6]), "allowed_at": iso(r[7]), "last_used_at": iso(r[8]),
                           "place": r[9]}
                          for r in rows]}


@router.post("/web/desktop/b/pairs")
async def b_set_pair(request: Request):
    """{device_id, allowed: true} allows a computer that asked (or was denied before); {allowed: false} denies or
    removes it -- at once, and it stays denied (never comes back as a new request)."""
    from .web_github import broker_user
    from . import policy as _policy
    if not enabled():
        raise HTTPException(404, "Not Found")
    who = await broker_user(request)
    try:
        body = json.loads(who["body"] or b"{}")
    except ValueError:
        body = {}
    device = str(body.get("device_id") or "")
    if not _DEV.match(device):
        raise HTTPException(400, "Unknown computer.")
    with db() as con:
        if body.get("allowed") is True:
            r = con.run("""update kryex.web_desktop_pairs set status = 'allowed', allowed_at = now()
                            where user_id = cast(:u as uuid) and device_id = :d returning 1""", u=who["user_id"], d=device)
            if not r:
                raise HTTPException(404, "That computer hasn't asked to open your cloud machine.")
            kind = "web_desktop.allowed"
        else:
            con.run("""update kryex.web_desktop_pairs set status = 'denied', allowed_at = null
                        where user_id = cast(:u as uuid) and device_id = :d""", u=who["user_id"], d=device)
            kind = "web_desktop.denied"
        _policy.audit_event(con, "user", who["user_id"], kind, {"user_id": who["user_id"], "device_id": device})
    return {"ok": True}


@router.post("/web/desktop/b/check")
async def b_check(request: Request):
    """The broker, for a desktop connection: {device_id, event: "connect" | "check", ip}. allowed=false -> drop it."""
    from .web_github import broker_user
    from . import policy as _policy, notify as _notify
    if not enabled():
        raise HTTPException(404, "Not Found")
    who = await broker_user(request)
    try:
        body = json.loads(who["body"] or b"{}")
    except ValueError:
        body = {}
    device, event, ip = str(body.get("device_id") or ""), str(body.get("event") or "check"), str(body.get("ip") or "")[:64]
    with db() as con:
        p = _pair(con, who["user_id"], device) if _DEV.match(device) else None
        dev = con.run("""select revoked_at, signed_out_at from kryex.devices
                          where user_id = cast(:u as uuid) and device_id = :d""", u=who["user_id"], d=device)
        revoked = bool(dev and (dev[0][0] is not None or dev[0][1] is not None))
        allowed = bool(p and p["status"] == "allowed" and not revoked)
        if allowed and event == "connect":
            prof = con.run("select coalesce(email, '') from kryex.profiles where user_id = cast(:u as uuid)", u=who["user_id"])
            email = prof[0][0] if prof else ""
            _policy.audit_event(con, "user", email or who["user_id"], "web_desktop.connect",
                                {"user_id": who["user_id"], "device_id": device, "ip": ip})
            if p["notified_at"] is None and email:
                con.run("""update kryex.web_desktop_pairs set notified_at = now()
                            where user_id = cast(:u as uuid) and device_id = :d""", u=who["user_id"], d=device)
                _notify.send_async("cloud_desktop_opened", email, {
                    "device_label": p["name"] or "A computer", "platform": p["platform"] or "", "ip": ip,
                    "time_utc": time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime()),
                    "manage_url": "https://app.kryexlabs.com/chat#allowed-computers"}, ref=f"{who['user_id']}:{device}")
    return {"allowed": allowed}


# ── the session list ────────────────────────────────────────────────────────────────────────────────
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
            "pinned": s.get("pinned") is True,         # the desktop lists pinned cloud sessions first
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


def web_code_on() -> bool:
    return os.environ.get("KRYEX_WEB_CODE", "off").strip().lower() == "on"


@router.get("/v1/web/sessions")
def my_cloud_sessions(request: Request, user: dict = Depends(license_user)):
    if not web_code_on():
        _refuse(403, "enterprise", "Cloud sessions have ended. Kryex Code runs on your computer, in the desktop app.")
    d = _desktop(user, request)
    _require_allowed(d)
    with db() as con:
        r = con.run("""select sessions, extract(epoch from updated_at) from kryex.web_session_summaries
                        where user_id = cast(:u as uuid)""", u=d["uid"])
    if not r:
        return {"sessions": [], "updated_at": None}
    sessions = r[0][0] if isinstance(r[0][0], list) else json.loads(r[0][0] or "[]")
    return {"sessions": sessions, "updated_at": float(r[0][1]) if r[0][1] is not None else None}
