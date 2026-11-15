"""Cloudflare Turnstile: a free CAPTCHA on account creation (POST /signup/request).

Off until both keys are set on the server (Cloud Run env):
  TURNSTILE_SITE_KEY    public, shown on the sign-up page (auth.kryexlabs.com/auth/login)
  TURNSTILE_SECRET_KEY  secret, used only here to verify a token with Cloudflare
When on, every new account needs a token the sign-up page got from Cloudflare -- including requests that skip the
page (scripts, older Kryex Code versions' built-in sign-up form, which are told to finish signing up in the browser).
Verification fails CLOSED for a bad/missing token, and OPEN only if Cloudflare itself can't be reached (logged), so a
Cloudflare outage doesn't stop real people from signing up while the other rules still apply.
"""
import logging
import os

import requests

log = logging.getLogger("kryex.turnstile")
VERIFY_URL = "https://challenges.cloudflare.com/turnstile/v0/siteverify"


def site_key() -> str:
    return os.environ.get("TURNSTILE_SITE_KEY", "").strip()


def enabled() -> bool:
    return bool(site_key() and os.environ.get("TURNSTILE_SECRET_KEY", "").strip())


def verify(token: str, ip: str = "") -> tuple[bool, str]:
    """(ok, reason). Never raises."""
    if not enabled():
        return True, "off"
    token = (token or "").strip()
    if not token or len(token) > 4096:
        return False, "missing"
    try:
        data = {"secret": os.environ["TURNSTILE_SECRET_KEY"].strip(), "response": token}
        if ip and ip not in ("direct", "unknown"):
            data["remoteip"] = ip
        r = requests.post(VERIFY_URL, data=data, timeout=8)
        j = r.json() if r.status_code == 200 else {}
    except Exception as e:
        log.warning("Turnstile unreachable, letting this sign-up through: %s", e)
        return True, "unreachable"
    if j.get("success"):
        return True, "ok"
    return False, ",".join(j.get("error-codes") or []) or "failed"
