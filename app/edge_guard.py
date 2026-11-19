"""The website's guard: kryexlabs.com asks Kryex before its public API spends a paid key or sends an email.

The website (Vercel, middleware.ts) runs on many short-lived instances with no shared memory, so on its own it can only
count per instance. Every guarded request (website chat, voice, contact form, download notify) is checked here instead,
on Kryex's own shared counters (kryex.rate_counters, migration 063) and block list (kryex.blocked_identities kind ip_all,
migration 064). One block list for the website and for Kryex Code's server: a network that attacks one is shut out of
both, and staff see and lift it in Kryex Admin like any other network block.

    POST /v1/edge/guard   header X-Kryex-Edge-Key: <KRYEX_EDGE_KEY>
    {"route": "chat", "ip": "203.0.113.7", "fp": "<16-64 hex>", "event": "call" | "refused"}
    -> {"ok": true} | {"ok": false, "code": "blocked" | "slow_down" | "busy", "retry_after": seconds}

Rotating IP addresses doesn't get around it. Each call is counted five ways, and any one can refuse it:
  * per IP          a minute and an hour
  * per network     the IP's /24 (IPv4) or /48 (IPv6) for an hour -- a botnet slice or a cloud range
  * per client      the fingerprint the website sends (TLS JA4 digest + user agent + language, hashed): one script
                    keeps it while it hops between addresses
  * the whole route an hour and a day across everyone -- the hard ceiling on the bill, however many addresses
                    an attacker has
Strikes: the website reports what it refused on the spot (a script client, a request from another site, a wrong
method) as event "refused" (2 points), and every call refused here counts 1. STRIKES (20) points in 10 minutes block the
IP entirely for BLOCK_HOURS (6), on the website and Kryex's server, and staff get one email.

Kryex Code comes first. A flood on the website must never take database connections from Kryex Code, so at most
DB_SLOTS (3) guard checks touch the database at once; a check that can't get a slot within a quarter second answers busy (the
website's chat and forms wait a little -- nothing else does). Once a key is over its limit, this instance remembers it in
memory until its window ends, so a flood from a refused address, network, client or route costs no database work.

Every limit sits far above a real visitor (a long website chat is about 20 messages; a voice turn is 3 calls).
Trusted networks (Sign-ups > Free plan safety) are never counted. KRYEX_EDGE_KEY unset: the guard answers ok to
everything (off). Fails open: if the counters can't be read, the website's own per-instance limits still apply.
"""
import hmac
import ipaddress
import logging
import os
import re
import threading
import time
from datetime import datetime, timezone

from fastapi import APIRouter, Header, HTTPException
from pydantic import BaseModel

from .main import db
from . import free_guard as _free_guard

log = logging.getLogger("kryex.edge_guard")
router = APIRouter()

# per route: ip a minute, ip an hour, network an hour, client an hour, everyone an hour, everyone a day
LIMITS = {
    "chat":    {"ip_min": 15, "ip_hour": 90,  "net_hour": 400, "fp_hour": 300, "all_hour": 2000, "all_day": 10000},
    "voice":   {"ip_min": 30, "ip_hour": 180, "net_hour": 600, "fp_hour": 450, "all_hour": 3000, "all_day": 15000},
    "contact": {"ip_min": 3,  "ip_hour": 8,   "net_hour": 30,  "fp_hour": 20,  "all_hour": 60,   "all_day": 300},
    "notify":  {"ip_min": 3,  "ip_hour": 8,   "net_hour": 30,  "fp_hour": 20,  "all_hour": 60,   "all_day": 300},
}
STRIKES = 20
BLOCK_HOURS = 6
DB_SLOTS = 3
_SLOTS = threading.BoundedSemaphore(DB_SLOTS)
_HOT: dict = {}            # key -> (until epoch, code): over its limit, answered from memory until the window ends
_HOT_LOCK = threading.Lock()
_FP = re.compile(r"^[0-9a-f]{16,64}$")


class GuardIn(BaseModel):
    route: str
    ip: str
    fp: str = ""
    event: str = "call"


def network_of(ip: str) -> str:
    """The /24 (IPv4) or /48 (IPv6) an address sits in; '' if it isn't an address."""
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError:
        return ""
    return str(ipaddress.ip_network(f"{a}/{24 if a.version == 4 else 48}", strict=False))


def _seconds_left(unit: str) -> int:
    now = datetime.now(timezone.utc)
    if unit == "minute":
        return 60 - now.second
    if unit == "hour":
        return 3600 - now.minute * 60 - now.second
    return 86400 - now.hour * 3600 - now.minute * 60 - now.second


def _strike(con, ip: str, points: int) -> bool:
    """Add strike points for this IP; True when this push crossed the line and blocked it."""
    rows = con.run(f"""insert into kryex.rate_counters (key, bucket, n) values (:k, {_free_guard._TEN}, :p)
                       on conflict (key, bucket) do update set n = kryex.rate_counters.n + :p
                       returning n""", k=f"ws:{ip}", p=points)
    n = int(rows[0][0])
    if n < STRIKES or n - points >= STRIKES:
        return False                                    # exactly once, when the line is crossed
    from . import user_admin as _user_admin, policy as _policy
    new = _user_admin.block_network(con, ip, f"automatic: attacked kryexlabs.com ({n} strikes in 10 minutes)",
                                    "kryex-website-guard", hours=BLOCK_HOURS)
    _policy.audit_event(con, "system", "kryex-website-guard", "platform.network.blocked",
                        {"ip": ip, "strikes": n, "hours": BLOCK_HOURS, "source": "website"}, org_id=_policy.DEFAULT_ORG)
    if new:
        try:
            from . import notify as _notify
            from .feedback_api import NOTIFY_TO
            for addr in NOTIFY_TO:
                _notify.send_async("network_blocked", addr, {"ip": ip, "count": n, "hours": BLOCK_HOURS},
                                   ref=f"network-blocked-{ip}-{datetime.now(timezone.utc).strftime('%Y-%m-%dT%H')}")
        except Exception as e:
            log.info("network-blocked email skipped: %s", e)
    return True


def _hot_get(keys: list) -> dict | None:
    now = time.time()
    with _HOT_LOCK:
        for k in keys:
            hit = _HOT.get(k)
            if hit and hit[0] > now:
                return {"ok": False, "code": hit[1], "retry_after": max(1, int(hit[0] - now))}
    return None


def _hot_set(key: str, seconds: int, code: str) -> None:
    with _HOT_LOCK:
        if len(_HOT) > 20_000:
            now = time.time()
            for k in [k for k, v in _HOT.items() if v[0] <= now]:
                del _HOT[k]
            if len(_HOT) > 20_000:
                _HOT.clear()
        _HOT[key] = (time.time() + seconds, code)


def _keys(route: str, ip: str, fp: str) -> list:
    net = network_of(ip)
    return [f"ip:{ip}", f"{route}:ip:{ip}", f"{route}:all"] + ([f"{route}:net:{net}"] if net else [])         + ([f"{route}:fp:{fp}"] if fp else [])


def check(con, route: str, ip: str, fp: str, event: str) -> dict:
    from . import user_admin as _user_admin
    lim = LIMITS[route]
    if _user_admin.network_blocked(db, ip):
        return {"ok": False, "code": "blocked", "retry_after": BLOCK_HOURS * 3600}
    if _free_guard.trusted(con, ip):
        return {"ok": True}
    if event == "refused":
        if _strike(con, ip, 2):
            _hot_set(f"ip:{ip}", BLOCK_HOURS * 3600, "blocked")
            return {"ok": False, "code": "blocked", "retry_after": BLOCK_HOURS * 3600}
        return {"ok": True}

    M, H, D = _free_guard._MIN, _free_guard._HOUR, "date_trunc('day', now())"
    net = network_of(ip)
    counters = [  # (key, bucket, limit, unit, refusal code)
        (f"w:{route}:ip:{ip}", M, lim["ip_min"], "minute", "slow_down"),
        (f"w:{route}:ip:{ip}", H, lim["ip_hour"], "hour", "slow_down"),
        (f"w:{route}:all", H, lim["all_hour"], "hour", "busy"),
        (f"w:{route}:all", D, lim["all_day"], "day", "busy"),
    ]
    if net:
        counters.append((f"w:{route}:net:{net}", H, lim["net_hour"], "hour", "slow_down"))
    if fp:
        counters.append((f"w:{route}:fp:{fp}", H, lim["fp_hour"], "hour", "slow_down"))
    # the IP and the whole route are counted in two buckets each; _bump answers by key, so the unit goes in the key
    tagged = [(f"{k}|{unit}", b) for k, b, _, unit, _ in counters]
    got = _free_guard._bump(con, tagged)
    over = [(k, unit, code) for (k, b, limit, unit, code), (tk, _) in zip(counters, tagged) if got.get(tk, 0) > limit]
    if not over:
        return {"ok": True}
    for k, unit, code in over:
        _hot_set(k[2:], _seconds_left(unit), code)          # "w:chat:ip:1.2.3.4" -> "chat:ip:1.2.3.4"
    over = [(unit, code) for _, unit, code in over]
    retry = max(_seconds_left(u) for u, _ in over)
    code = "busy" if any(c == "busy" for _, c in over) else "slow_down"
    if code == "slow_down" and _strike(con, ip, 1):
        _hot_set(f"ip:{ip}", BLOCK_HOURS * 3600, "blocked")
        return {"ok": False, "code": "blocked", "retry_after": BLOCK_HOURS * 3600}
    if code == "busy":
        log.warning("website %s is at its ceiling (%s)", route, ", ".join(u for u, _ in over))
    return {"ok": False, "code": code, "retry_after": retry}


@router.post("/v1/edge/guard")
def guard(body: GuardIn, x_kryex_edge_key: str = Header(default="")):
    key = os.environ.get("KRYEX_EDGE_KEY", "")
    if not key:
        return {"ok": True, "off": True}
    if not hmac.compare_digest(x_kryex_edge_key.encode(), key.encode()):
        raise HTTPException(401, "Not allowed.")
    route, ip = body.route.strip().lower(), body.ip.strip().lower()[:64]
    fp = body.fp.strip().lower() if _FP.match(body.fp.strip().lower()) else ""
    if route not in LIMITS or body.event not in ("call", "refused") or not network_of(ip):
        raise HTTPException(400, "Bad request.")
    from . import user_admin as _user_admin
    if _user_admin.cache_fresh() and _user_admin.network_blocked(db, ip):      # from memory, no database
        return {"ok": False, "code": "blocked", "retry_after": BLOCK_HOURS * 3600}
    hot = _hot_get(_keys(route, ip, fp)[:1] if body.event == "refused" else _keys(route, ip, fp))
    if hot:
        return hot
    if not _SLOTS.acquire(timeout=0.25):
        return {"ok": False, "code": "busy", "retry_after": 30}            # Kryex Code keeps the connections
    try:
        with db() as con:
            return check(con, route, ip, fp, body.event)
    except Exception as e:
        log.warning("website guard skipped for %s: %s", ip, e)
        return {"ok": True, "skipped": True}
    finally:
        _SLOTS.release()


# ── Website analytics (migration 089, app/site_analytics.py) ────────────────────────────────────────────────────
class VisitIn(BaseModel):
    kind: str = "view"
    path: str = ""
    ref: str = ""
    s: str = ""
    m: str = ""
    c: str = ""
    country: str = ""
    region: str = ""
    city: str = ""
    ua: str = ""
    ip: str = ""
    vid: str = ""
    platform: str = ""


@router.post("/v1/edge/visit")
def visit(body: VisitIn, x_kryex_edge_key: str = Header(default="")):
    """A page view or Download click on kryexlabs.com, from the website (same shared key as /v1/edge/guard)."""
    key = os.environ.get("KRYEX_EDGE_KEY", "")
    if not key:
        return {"ok": True, "off": True}
    if not hmac.compare_digest(x_kryex_edge_key.encode(), key.encode()):
        raise HTTPException(401, "Not allowed.")
    from . import site_analytics as _sa
    return _sa.ingest(db, body.model_dump())
