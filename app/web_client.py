"""Kryex Code on the web (kryex-web, app.kryexlabs.com): how Kryex Cloud tells a person's cloud machine apart from a
proxy server on a rented one, and judges the PERSON's network instead of ours.

Each signed-in person gets one private cloud machine. Its traffic leaves through ONE fixed address (our Cloud NAT), so
two things must hold, or the free plan's network rules break both ways:

  * the NAT address must never be judged as one person: no automatic or staff network block on it, no sign-in pace
    on it, no "too many accounts on this network" on it. Otherwise one abuser locks out every web user.
  * every network rule must still apply, to the network the person's BROWSER is on. The broker (the only public entry,
    which sees the browser's real address) reports it here, signed with KRYEX_WEB_CLIENT_KEY, while that browser is
    connected: POST /web/presence. A browser on a hosting network or a VPN gets the same answer as the desktop app.

A web licence (claim client="web") is minted only for a verified web machine (free_access.is_kryex_web) calling from
the NAT, and is refused everywhere else: copied out of the machine it is worthless. Kryex's free models also need
the person's browser seen within BROWSER_WINDOW_S, so a machine can't be turned into a relay that serves free models
to someone else around the clock (a plain outbound connection can't be blocked by address, but it can't keep a
browser open on app.kryexlabs.com either). The person's own models and keys are never affected by that.

Off (exactly the behaviour before kryex-web) while KRYEX_WEB_EGRESS_IPS or KRYEX_WEB_CLIENT_KEY is unset.

Env:
  KRYEX_WEB_EGRESS_IPS   comma-separated IPs/CIDRs the cloud machines' traffic leaves from (Cloud NAT)
  KRYEX_WEB_CLIENT_KEY   shared with the kryex-web broker (never given to a machine)
"""
from __future__ import annotations

import hashlib
import hmac
import ipaddress
import logging
import os
import time

from fastapi import APIRouter, HTTPException
from pydantic import BaseModel

log = logging.getLogger("kryex.web_client")
router = APIRouter()

BROWSER_WINDOW_S = 30 * 60        # free models: the person's browser seen this recently
EXCHANGE_WINDOW_S = 24 * 3600     # a licence (or its renewal): the person's browser seen today
PRESENCE_SKEW_S = 120             # a signed presence report is accepted for this long
# The network guard's own words (main._network_guard), for a person whose BROWSER network is fully blocked.
NETWORK_BLOCKED = ("Access from this network has been blocked by Kryex Labs. "
                   "If you think this is a mistake, email support@kryexlabs.com.")


def _egress_networks() -> list:
    out = []
    for t in (os.environ.get("KRYEX_WEB_EGRESS_IPS") or "").split(","):
        t = t.strip()
        if t:
            try:
                out.append(ipaddress.ip_network(t, strict=False))
            except ValueError:
                log.warning("KRYEX_WEB_EGRESS_IPS: ignoring %r", t)
    return out


_EGRESS = _egress_networks()


def _key() -> str:
    return os.environ.get("KRYEX_WEB_CLIENT_KEY", "")


def enabled() -> bool:
    """Both settings present. Either missing: the feature is off (fail closed: no web licence, no exemption)."""
    return bool(_EGRESS) and bool(_key())


def is_egress(ip: str) -> bool:
    """`ip` is the cloud machines' shared address (whether or not the feature is on: never block it as one person)."""
    if not _EGRESS or not ip:
        return False
    try:
        a = ipaddress.ip_address(ip.strip())
    except ValueError:
        return False
    return any(a in n for n in _EGRESS)


def _valid_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address((ip or "").strip()))
    except ValueError:
        return ""


# ── presence: the broker reports the person's browser ───────────────────────
def presence_mac(user_id: str, device_id: str, ip: str, ts: int, key: str | None = None) -> str:
    """Domain-separated from the machine credential (which MACs "<user>:<device>"): one can never stand for the other."""
    k = (key if key is not None else _key()).encode()
    return hmac.new(k, f"kryex-web-presence:{user_id}:{device_id}:{ip}:{int(ts)}".encode(), hashlib.sha256).hexdigest()


class PresenceBody(BaseModel):
    user_id: str
    device_id: str
    ip: str
    ts: int
    sig: str


@router.post("/web/presence")
def web_presence(body: PresenceBody):
    """The kryex-web broker: "this person's browser, at this address, is connected to their machine now"."""
    if not enabled():
        raise HTTPException(404, "Not Found")
    ip = _valid_ip(body.ip)
    uid, did = (body.user_id or "").strip()[:64], (body.device_id or "").strip()[:128]
    if not ip or not uid or not did or abs(time.time() - int(body.ts or 0)) > PRESENCE_SKEW_S:
        raise HTTPException(401, "Invalid presence")
    if not hmac.compare_digest(presence_mac(uid, did, ip, body.ts), (body.sig or "").strip().lower()):
        raise HTTPException(401, "Invalid presence")
    if is_egress(ip):
        raise HTTPException(422, "Invalid presence")       # the broker reports the browser, never our own NAT
    from .main import db
    with db() as con:
        con.run("""insert into kryex.web_presence (user_id, device_id, ip, seen_at)
                   select p.user_id, :d, :ip, now() from kryex.profiles p where p.user_id = cast(:u as uuid)
                   on conflict (user_id, device_id) do update set ip = excluded.ip, seen_at = excluded.seen_at""",
                u=uid, d=did, ip=ip)
    return {"ok": True}


def presence(con, user_id: str, device_id: str) -> tuple[str, float]:
    """(browser ip, seconds since seen) -- ("", inf) when never seen."""
    r = con.run("""select ip, extract(epoch from now() - seen_at) from kryex.web_presence
                    where user_id = cast(:u as uuid) and device_id = :d""", u=user_id, d=device_id)
    if not r or not r[0][0]:
        return "", float("inf")
    return str(r[0][0]), float(r[0][1] or 0)


# ── /license/exchange ────────────────────────────────────────────────────────
def exchange_ip(con, user: dict, device_id: str, app_version: str, ip: str) -> str:
    """At /license/exchange: the address every network rule judges for this sign-in. "" = not a web machine (the
    caller's own address applies, as always). Raises:
      403  a web machine's credential from anywhere but the NAT (copied out of the machine)
      403  anything else from the NAT (only the web machines' own Kryex Code signs in from there)
      403  a web machine whose person's browser hasn't been seen today."""
    if not enabled():
        return ""
    from . import free_access as _free_access
    web = _free_access.is_kryex_web(user, device_id, app_version)
    nat = is_egress(ip)
    if web and not nat:
        log.warning("web credential used off the web NAT: user %s from %s", user.get("user_id"), ip)
        raise HTTPException(403, "This sign-in only works from Kryex on the web (app.kryexlabs.com).")
    if not web:
        if nat:
            raise HTTPException(403, "Sign in to Kryex on the web at app.kryexlabs.com.")
        return ""
    bip, age = presence(con, str(user.get("user_id") or ""), device_id)
    if not bip or age > EXCHANGE_WINDOW_S:
        raise HTTPException(403, "Open app.kryexlabs.com in your browser to sign in to your Kryex cloud machine.")
    from . import user_admin as _user_admin
    from .main import db
    if _user_admin.network_blocked(db, bip):
        raise HTTPException(403, NETWORK_BLOCKED)
    return bip


# ── every licence call (gateway.license_user) ───────────────────────────────
WEB_PRESENCE_SQL = """select p.status, d.revoked_at,
                             p.settings->'kryex_code'->>'local_models_enabled',
                             d.signed_out_at, w.ip, extract(epoch from now() - w.seen_at)
                        from kryex.profiles p
                        left join kryex.devices d on d.user_id = p.user_id and d.device_id = :did
                        left join kryex.web_presence w on w.user_id = p.user_id and w.device_id = :did
                       where p.user_id = :uid"""


def check_licence_origin(claims: dict, ip: str) -> None:
    """A web licence works only from the NAT (and only while the feature is on). 401: the machine's Kryex Code renews
    with the server, which a copied licence can't."""
    if claims.get("client") == "web" and not (enabled() and is_egress(ip)):
        raise HTTPException(401, "This licence only works from Kryex on the web (app.kryexlabs.com).")


def free_models_ip(user: dict) -> str:
    """Before one of Kryex's free models, for a web licence: the person's browser address (what every network rule
    judges), when that browser was seen within BROWSER_WINDOW_S. Raises 403 free_models_off otherwise."""
    ip, age = user.get("web_ip") or "", user.get("web_seen_s")
    if not ip or age is None or float(age) > BROWSER_WINDOW_S:
        raise HTTPException(403, detail={
            "code": "free_models_off", "reason": "web_browser_away",
            "access": "no access to Kryex's free models",
            "message": ("Kryex's free models work on your cloud machine while app.kryexlabs.com is open in your "
                        "browser. Open it again to carry on, or use your own model or API key (Settings → Models).")})
    return ip
