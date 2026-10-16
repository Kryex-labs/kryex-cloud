"""Admin console sign-in: organization SSO, "Continue with Google", and
authenticator-app codes (TOTP) for password sign-ins.

The console's session is a normal Supabase session, and EVERY admin request
accepts it directly (admin_api._verify_admin_bearer). So the rules here are
enforced there, per request, keyed on the session id -- never only at the
login page, which tokens fetched straight from the identity service would
simply skip:

  * console_gate(): an admin who turned on two-step verification passes only
    with a session that completed it (or came through Google / SSO, whose
    providers own that step). If the organization requires SSO for the
    console, only SSO sessions pass -- except named break-glass admins, who
    keep password (+ authenticator) access so a broken provider can't lock
    the organization out of its own console.
  * Each console sign-in records its method in kryex.admin_sessions.

Google and SSO reuse the sign-in flows already live for the desktop
(auth_pages direct Google OAuth, app/sso.py) with the SAME redirect URIs; a
console-bound sign-in is marked by an admin_login_tickets row, and the
provider callback sends the browser back to the console with a one-time code
the console exchanges here. "Continue with Google" never creates an admin: the
email must already be an admin, and a domain with company SSO is sent there.
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
import time
from urllib.parse import quote

import jwt
import requests
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .main import db, SUPABASE_URL, ANON_KEY, verify_supabase_bearer
from . import policy, crypto_vault

router = APIRouter()

TICKET_TTL_S = 5 * 60
MFA_MAX_ATTEMPTS = 5
ISSUER_LABEL = "Kryex Admin"
_VAULT_ORG = policy.DEFAULT_ORG      # key that seals authenticator secrets


# ── TOTP (RFC 6238: HMAC-SHA1, 30 s, 6 digits) ───────────────────────────────
def new_secret() -> str:
    return base64.b32encode(secrets.token_bytes(20)).decode().rstrip("=")


def _key(secret: str) -> bytes:
    s = secret.strip().replace(" ", "").upper()
    return base64.b32decode(s + "=" * (-len(s) % 8))


def totp_at(secret: str, step: int) -> str:
    mac = hmac.new(_key(secret), struct.pack(">Q", step), hashlib.sha1).digest()
    off = mac[-1] & 0x0F
    code = (struct.unpack(">I", mac[off:off + 4])[0] & 0x7FFFFFFF) % 1_000_000
    return f"{code:06d}"


def verify_totp(secret: str, code: str, last_step: int, now: "float | None" = None) -> "int | None":
    """The matched time step (to store, so the same code can't be replayed),
    or None. Accepts one step of clock drift either way."""
    code = "".join(ch for ch in str(code or "") if ch.isdigit())
    if len(code) != 6:
        return None
    cur = int((now if now is not None else time.time()) // 30)
    for step in (cur - 1, cur, cur + 1):
        if step > int(last_step or 0) and hmac.compare_digest(totp_at(secret, step), code):
            return step
    return None


def otpauth_uri(secret: str, email: str) -> str:
    return (f"otpauth://totp/{quote(ISSUER_LABEL)}:{quote(email)}?secret={secret}"
            f"&issuer={quote(ISSUER_LABEL)}&algorithm=SHA1&digits=6&period=30")


def _hash_code(c: str) -> str:
    return hashlib.sha256(c.strip().lower().replace("-", "").encode()).hexdigest()


def new_recovery_codes(n: int = 10) -> "tuple[list, list]":
    codes = [f"{secrets.token_hex(2)}-{secrets.token_hex(2)}-{secrets.token_hex(2)}" for _ in range(n)]
    return codes, [_hash_code(c) for c in codes]


# ── MFA state ────────────────────────────────────────────────────────────────
def mfa_row(con, user_id: str) -> "dict | None":
    r = con.run("select secret, enabled, last_step, recovery_hashes from kryex.admin_mfa "
                "where user_id = cast(:u as uuid)", u=user_id)
    if not r:
        return None
    rec = r[0][3]
    if isinstance(rec, str):
        rec = json.loads(rec or "[]")
    return {"secret": crypto_vault.open_value(con, _VAULT_ORG, r[0][0]), "enabled": bool(r[0][1]),
            "last_step": int(r[0][2] or 0), "recovery": list(rec or [])}


def mfa_enabled(con, user_id: str) -> bool:
    return bool(user_id and con.run("select 1 from kryex.admin_mfa where user_id = cast(:u as uuid) and enabled",
                                    u=user_id))


def check_code(con, user_id: str, code: str) -> bool:
    """A current authenticator code or an unused recovery code. Consumes it."""
    row = mfa_row(con, user_id)
    if not row or not row["enabled"]:
        return False
    step = verify_totp(row["secret"], code, row["last_step"])
    if step is not None:
        con.run("update kryex.admin_mfa set last_step = :s where user_id = cast(:u as uuid)", s=step, u=user_id)
        return True
    h = _hash_code(code or "")
    if h in row["recovery"]:
        left = [x for x in row["recovery"] if x != h]
        con.run("update kryex.admin_mfa set recovery_hashes = cast(:r as jsonb) where user_id = cast(:u as uuid)",
                r=json.dumps(left), u=user_id)
        return True
    return False


# ── Sessions + the per-request gate ──────────────────────────────────────────
def session_ids(access_token: str) -> "tuple[str, str]":
    c = jwt.decode(access_token, options={"verify_signature": False})
    return str(c.get("sub") or ""), str(c.get("session_id") or "")


def register_session(con, session_id: str, user_id: str, method: str) -> None:
    if not session_id:
        return
    con.run("""insert into kryex.admin_sessions (session_id, user_id, method)
               values (:s, cast(:u as uuid), :m)
               on conflict (session_id) do update set method = excluded.method""",
            s=session_id, u=user_id, m=method)


def _console_sso_rule(con, org_id: str) -> "tuple[bool, list]":
    r = con.run("select enabled, console_require_sso, console_breakglass from kryex.sso_configs "
                "where org_id = cast(:o as uuid)", o=org_id) if org_id else []
    if not r or not (r[0][0] and r[0][1]):
        return False, []
    bg = r[0][2]
    if isinstance(bg, str):
        bg = json.loads(bg or "[]")
    return True, [str(x).lower() for x in (bg or [])]


def console_gate(con, user_id: str, email: str, session_id: str, org_id: str = "") -> None:
    """Raise when this session may not use the console (see module doc)."""
    method = ""
    if session_id:
        r = con.run("select method from kryex.admin_sessions where session_id = :s", s=session_id)
        method = r[0][0] if r else ""
    if mfa_enabled(con, user_id) and method not in ("password_mfa", "google", "sso"):
        raise HTTPException(401, "Two-step verification is on for this account — sign in again.")
    required, breakglass = _console_sso_rule(con, org_id)
    if required and method != "sso" and (email or "").lower() not in breakglass:
        raise HTTPException(403, "Your organization requires single sign-on for the admin console — "
                                 "sign in with your work email.")


# ── Login: password (+ authenticator code) ───────────────────────────────────
def _admin_orgs(con, user_id: str) -> list:
    return [str(r[0]) for r in con.run("select org_id from kryex.admins where user_id = cast(:u as uuid) "
                                       "and status <> 'revoked' order by created_at", u=user_id)]


def password_login_precheck(con, user_id: str, email: str) -> None:
    """Before a password sign-in is accepted: refuse plainly when every org
    this person administers requires console SSO and they aren't break-glass
    there (the per-request gate would refuse anyway; this says why up front)."""
    orgs = _admin_orgs(con, user_id)
    if not orgs:
        return
    blocked = 0
    for o in orgs:
        required, bg = _console_sso_rule(con, o)
        if required and email.lower() not in bg:
            blocked += 1
    if blocked == len(orgs):
        raise HTTPException(403, "Your organization requires single sign-on for the admin console — "
                                 "use Continue with SSO.")


def start_mfa_ticket(con, user_id: str, tokens: dict, target: str) -> str:
    con.run("delete from kryex.admin_login_tickets where created_at < now() - make_interval(secs => :s)",
            s=TICKET_TTL_S)
    t = secrets.token_urlsafe(32)
    con.run("""insert into kryex.admin_login_tickets (ticket, kind, user_id, method, payload)
               values (:t, 'mfa', cast(:u as uuid), :m, cast(:p as jsonb))""",
            t=t, u=user_id, m=target, p=json.dumps(tokens))
    return t


class MfaLoginBody(BaseModel):
    ticket: str
    code: str


def _session_reply(tok: dict, identity: dict) -> dict:
    return {"ok": True, "access_token": tok["access_token"], "refresh_token": tok.get("refresh_token", ""),
            "expires_in": tok.get("expires_in", 3600), "email": identity.get("email", ""),
            "org_id": identity.get("org_id"), "available_orgs": identity.get("available_orgs") or []}


@router.post("/admin/session/mfa")
def admin_session_mfa(body: MfaLoginBody):
    """Second step of a password sign-in: the authenticator (or recovery) code."""
    with db() as con:
        r = con.run("""select user_id, method, payload, attempts from kryex.admin_login_tickets
                        where ticket = :t and kind = 'mfa' and created_at > now() - make_interval(secs => :s)""",
                    t=body.ticket, s=TICKET_TTL_S)
        if not r:
            raise HTTPException(401, "This sign-in has expired — enter your password again.")
        user_id, target, payload, attempts = str(r[0][0]), r[0][1], r[0][2], int(r[0][3])
        if isinstance(payload, str):
            payload = json.loads(payload)
        if not check_code(con, user_id, body.code):
            if attempts + 1 >= MFA_MAX_ATTEMPTS:
                con.run("delete from kryex.admin_login_tickets where ticket = :t", t=body.ticket)
                raise HTTPException(401, "Too many wrong codes — enter your password again.")
            con.run("update kryex.admin_login_tickets set attempts = attempts + 1 where ticket = :t", t=body.ticket)
            raise HTTPException(401, "That code isn't right — try the current one from your authenticator app.")
        con.run("delete from kryex.admin_login_tickets where ticket = :t", t=body.ticket)
        _, sid = session_ids(payload["access_token"])
        register_session(con, sid, user_id, "password_mfa")
    if target == "platform":
        from .platform_api import platform_admin_auth
        ident = platform_admin_auth(x_platform_token=None, authorization=f"Bearer {payload['access_token']}")
        reply = _session_reply(payload, ident)
        reply["platform"] = True
        return reply
    from .admin_api import _verify_admin_bearer
    ident = _verify_admin_bearer(payload["access_token"])
    with db() as con:
        con.run("update kryex.admins set last_login_at = now() where user_id = cast(:u as uuid) "
                "and status <> 'revoked'", u=user_id)
        _audit_login(con, ident, "password_mfa")
    return _session_reply(payload, ident)


def _audit_login(con, ident: dict, method: str) -> None:
    try:
        policy.audit_event(con, "admin", ident.get("email", ""), "console.login", {"method": method},
                           org_id=ident.get("org_id") or policy.DEFAULT_ORG)
    except Exception:
        pass


# ── Login: organization SSO / Google (console-bound) ─────────────────────────
def _new_console_state(con, method: str) -> str:
    con.run("delete from kryex.admin_login_tickets where created_at < now() - make_interval(secs => :s)",
            s=TICKET_TTL_S * 3)
    state = secrets.token_urlsafe(24)
    con.run("insert into kryex.pending_auth_sessions(state) values (:s)", s=state)
    con.run("insert into kryex.admin_login_tickets (ticket, kind, method) values (:t, 'console_oauth', :m)",
            t=state, m=method)
    return state


def console_redirect_for(state: str) -> "str | None":
    """Where the provider callback should send the browser: back to the
    console (with a one-time code) when this sign-in started there."""
    from .admin_api import KRYEX_ADMIN_URL
    with db() as con:
        r = con.run("select 1 from kryex.admin_login_tickets where ticket = :t and kind = 'console_oauth'", t=state)
    if not r:
        return None
    return f"{KRYEX_ADMIN_URL.rstrip('/')}/login?console_code={quote(state)}"


class SsoStartBody(BaseModel):
    email: str


@router.post("/admin/session/sso/start")
def admin_session_sso_start(body: SsoStartBody):
    from . import sso
    from .auth_pages import KRYEX_CLOUD_URL
    email = (body.email or "").strip().lower()
    with db() as con:
        org_id, cfg = sso.org_for_email(con, email)
        if not org_id:
            raise HTTPException(400, "Single sign-on isn't set up for this email domain.")
        state = _new_console_state(con, "sso")
    return {"ok": True, "url": f"{KRYEX_CLOUD_URL}/auth/sso/start?state={quote(state)}&email={quote(email)}",
            "label": sso.PROVIDERS[cfg["provider"]]["label"]}


@router.post("/admin/session/google/start")
def admin_session_google_start():
    from . import auth_pages
    if not auth_pages._direct_oauth_enabled("google"):
        raise HTTPException(409, "Google sign-in isn't available.")
    with db() as con:
        state = _new_console_state(con, "google")
    r = auth_pages.oauth_init(auth_pages.OAuthInitBody(provider="google", state=state))
    return {"ok": True, "url": r["authorize_url"]}


class ExchangeBody(BaseModel):
    code: str


@router.post("/admin/session/exchange")
def admin_session_exchange(body: ExchangeBody):
    """The console swaps the one-time code from a Google / SSO sign-in for its
    session. Google: the email must already be an admin, and a domain with
    company SSO must use SSO instead."""
    from . import sso
    with db() as con:
        t = con.run("delete from kryex.admin_login_tickets where ticket = :t and kind = 'console_oauth' "
                    "and created_at > now() - make_interval(secs => :s) returning method",
                    t=body.code, s=TICKET_TTL_S * 3)
        tok = con.run("delete from kryex.pending_auth_sessions where state = :s and tokens is not null "
                      "returning tokens", s=body.code)
        if not t or not tok:
            raise HTTPException(401, "This sign-in has expired — try again.")
        method = t[0][0]
        tokens = tok[0][0]
        if isinstance(tokens, str):
            tokens = json.loads(tokens)
        ident0 = verify_supabase_bearer(tokens["access_token"])
        user_id, email, sid = ident0["user_id"], ident0["email"].lower(), ident0.get("session_id", "")
        if method == "google":
            org_id, _cfg = sso.org_for_email(con, email)
            if org_id:
                raise HTTPException(403, "Your organization uses single sign-on — choose Continue with SSO.")
        register_session(con, sid, user_id, method)
        is_platform = bool(con.run("select 1 from kryex.platform_admins where user_id = cast(:u as uuid) "
                                   "and status <> 'revoked'", u=user_id))
        is_admin = bool(_admin_orgs(con, user_id)) or bool(con.run(
            "select 1 from kryex.pending_org_invites where email = :e and role = 'admin'", e=email))
    if not is_admin and is_platform:
        reply = _session_reply(tokens, {"email": email})
        reply["platform"] = True
        return reply
    if not is_admin:
        raise HTTPException(403, "This account isn't an admin here. Ask an admin of your organization to invite you.")
    from .admin_api import _verify_admin_bearer
    ident = _verify_admin_bearer(tokens["access_token"])
    with db() as con:
        con.run("update kryex.admins set last_login_at = now() where user_id = cast(:u as uuid) "
                "and status <> 'revoked'", u=user_id)
        _audit_login(con, ident, method)
    return _session_reply(tokens, ident)


# ── Two-step verification settings (console admins and platform staff) ───────
def _me(admin: dict) -> "tuple[str, str]":
    uid = (admin or {}).get("user_id")
    if not uid:
        raise HTTPException(400, "sign in with your own account to manage two-step verification")
    return str(uid), (admin or {}).get("email", "")


def _mfa_status(admin: dict) -> dict:
    uid, _ = _me(admin)
    with db() as con:
        r = con.run("select enabled, recovery_hashes, enabled_at from kryex.admin_mfa "
                    "where user_id = cast(:u as uuid)", u=uid)
    if not r or not r[0][0]:
        return {"enabled": False}
    rec = r[0][1]
    if isinstance(rec, str):
        rec = json.loads(rec or "[]")
    return {"enabled": True, "recovery_codes_left": len(rec or []),
            "enabled_at": r[0][2].isoformat() if r[0][2] else None}


def _mfa_setup(admin: dict) -> dict:
    uid, email = _me(admin)
    with db() as con:
        if mfa_enabled(con, uid):
            raise HTTPException(409, "two-step verification is already on")
        secret = new_secret()
        con.run("""insert into kryex.admin_mfa (user_id, secret, enabled) values (cast(:u as uuid), :s, false)
                   on conflict (user_id) do update set secret = excluded.secret, enabled = false, last_step = 0""",
                u=uid, s=crypto_vault.seal_value(con, _VAULT_ORG, secret))
    return {"secret": secret, "otpauth_uri": otpauth_uri(secret, email)}


class CodeBody(BaseModel):
    code: str


def _mfa_enable(admin: dict, body: CodeBody) -> dict:
    uid, email = _me(admin)
    with db() as con:
        row = mfa_row(con, uid)
        if not row:
            raise HTTPException(400, "start setup first")
        if row["enabled"]:
            raise HTTPException(409, "two-step verification is already on")
        step = verify_totp(row["secret"], body.code, 0)
        if step is None:
            raise HTTPException(400, "That code isn't right — check your phone's time and try the current code.")
        codes, hashes = new_recovery_codes()
        con.run("""update kryex.admin_mfa set enabled = true, last_step = :st, recovery_hashes = cast(:r as jsonb),
                          enabled_at = now() where user_id = cast(:u as uuid)""",
                st=step, r=json.dumps(hashes), u=uid)
        # The session that just proved the code stays signed in.
        if admin.get("session_id"):
            register_session(con, admin["session_id"], uid, "password_mfa")
        policy.audit_event(con, "admin", email, "console.mfa_enabled", {}, org_id=admin.get("org_id") or policy.DEFAULT_ORG)
    return {"ok": True, "recovery_codes": codes}


def _mfa_disable(admin: dict, body: CodeBody) -> dict:
    uid, email = _me(admin)
    with db() as con:
        if not check_code(con, uid, body.code):
            raise HTTPException(400, "That code isn't right.")
        con.run("delete from kryex.admin_mfa where user_id = cast(:u as uuid)", u=uid)
        policy.audit_event(con, "admin", email, "console.mfa_disabled", {}, org_id=admin.get("org_id") or policy.DEFAULT_ORG)
    return {"ok": True}


def _mfa_new_codes(admin: dict, body: CodeBody) -> dict:
    uid, email = _me(admin)
    with db() as con:
        if not check_code(con, uid, body.code):
            raise HTTPException(400, "That code isn't right.")
        codes, hashes = new_recovery_codes()
        con.run("update kryex.admin_mfa set recovery_hashes = cast(:r as jsonb) where user_id = cast(:u as uuid)",
                r=json.dumps(hashes), u=uid)
    return {"ok": True, "recovery_codes": codes}


def _admin_dep():
    from .admin_api import admin_auth
    return admin_auth


def _platform_dep():
    from .platform_api import platform_admin_auth
    return platform_admin_auth


def register_mfa_routes(app_router: APIRouter, prefix: str, dep) -> None:
    @app_router.get(f"{prefix}/mfa")
    def mfa_status(admin: dict = Depends(dep)):
        return _mfa_status(admin)

    @app_router.post(f"{prefix}/mfa/setup")
    def mfa_setup(admin: dict = Depends(dep)):
        return _mfa_setup(admin)

    @app_router.post(f"{prefix}/mfa/enable")
    def mfa_enable(body: CodeBody, admin: dict = Depends(dep)):
        return _mfa_enable(admin, body)

    @app_router.post(f"{prefix}/mfa/disable")
    def mfa_disable(body: CodeBody, admin: dict = Depends(dep)):
        return _mfa_disable(admin, body)

    @app_router.post(f"{prefix}/mfa/recovery-codes")
    def mfa_codes(body: CodeBody, admin: dict = Depends(dep)):
        return _mfa_new_codes(admin, body)
