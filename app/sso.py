"""Enterprise single sign-on, per organization (OpenID Connect).

Works with Microsoft Entra ID (Azure AD), Okta, Google Workspace and any
standard OIDC provider. Plugs into the SAME hand-off every other sign-in uses
(see auth_pages: a one-time `state` row the desktop polls), so the desktop
needs no changes: a person types their work email on the hosted sign-in page,
an SSO domain is sent to their company's sign-in, and the result is a normal
Kryex session.

Security model -- each line is a real attack it closes:
  * The provider's id_token is validated HERE: signature against the
    provider's published keys (JWKS), issuer, audience = our client id,
    expiry, and the nonce we generated. Plus PKCE on the code exchange.
  * Microsoft Entra: the token must come from the organization's OWN tenant
    (tid), never "any Microsoft account".
  * The email's domain must be one the organization PROVED it owns (DNS TXT
    record) -- otherwise anyone could claim "@yourcompany.com".
    Google Workspace additionally checks the `hd` (hosted domain) claim.
  * The provider's stable user id (issuer + subject) is bound to one Kryex
    user on first sign-in; later sign-ins use that binding, so a renamed or
    recycled email can't take over someone else's account.
  * "Require SSO" is enforced server-side when a licence is issued (see
    sso_gate): only sessions created through SSO pass. Org admins keep a
    password fallback so a broken SSO setup can never lock everyone out.

Groups: identity-provider groups, Entra app roles and (optionally) job-title
rules map to Kryex groups; membership is updated on every sign-in. Only
groups that SSO manages are ever touched -- never a hand-made group that
isn't mapped.
"""
import base64
import hashlib
import json
import os
import re
import secrets
import time
import threading
from urllib.parse import urlencode, urlparse, quote

import jwt
import requests
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

from .main import db
from . import policy, crypto_vault, tenancy
from .admin_api import admin_auth, get_current_admin_email, _caller_org
from .auth_pages import (KRYEX_CLOUD_URL, _OAUTH_REDIRECT_BASE, _store_completed_session,
                         mint_session_for_email)

router = APIRouter()

PROVIDERS = {
    "entra":  {"label": "Microsoft Entra ID"},
    "okta":   {"label": "Okta"},
    "google": {"label": "Google Workspace"},
    "oidc":   {"label": "OpenID Connect"},
}
ATTEMPT_TTL_S = 15 * 60
# Tests point issuers at a local fake provider; production never sets this.
ALLOW_PRIVATE_ISSUERS = False
# Public mailbox domains can never be claimed by one organization.
_PUBLIC_EMAIL_DOMAINS = {
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com",
    "yahoo.com", "ymail.com", "icloud.com", "me.com", "mac.com", "aol.com",
    "protonmail.com", "proton.me", "gmx.com", "zoho.com", "yandex.com", "mail.com",
    "rediffmail.com",
}
_DOMAIN_RX = re.compile(r"^(?=.{4,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")


def redirect_uri() -> str:
    return f"{_OAUTH_REDIRECT_BASE}/auth/sso/callback"


def _err(reason: str) -> RedirectResponse:
    return RedirectResponse(f"{KRYEX_CLOUD_URL}/auth/error?reason={quote(reason)}")


# ── Provider metadata (discovery + keys), cached ─────────────────────────────
_META_CACHE: dict = {}          # issuer -> (expires_at, metadata)
_JWKS_CLIENTS: dict = {}        # jwks_uri -> PyJWKClient
_CACHE_LOCK = threading.Lock()


def issuer_for(cfg: dict) -> str:
    """The issuer to discover. Entra: the organization's own tenant (never
    /common or /organizations). Google: fixed. Okta / OIDC: as entered."""
    p = cfg.get("provider")
    if p == "entra":
        t = (cfg.get("tenant_id") or "").strip()
        return f"https://login.microsoftonline.com/{t}/v2.0" if t else ""
    if p == "google":
        return "https://accounts.google.com"
    return (cfg.get("issuer") or "").strip().rstrip("/")


def _check_public_url(url: str) -> None:
    if ALLOW_PRIVATE_ISSUERS:
        return
    if not url.lower().startswith("https://"):
        raise ValueError("must be an https:// address")
    g = policy.ssrf_check(url)
    if not g["allowed"]:
        raise ValueError(f"blocked address: {g['reason']}")


def provider_metadata(issuer: str) -> dict:
    """The provider's OpenID configuration (cached 1 hour). Raises ValueError
    with a plain message on any problem."""
    if not issuer:
        raise ValueError("issuer is not set")
    now = time.time()
    with _CACHE_LOCK:
        hit = _META_CACHE.get(issuer)
        if hit and hit[0] > now:
            return hit[1]
    _check_public_url(issuer)
    url = issuer + "/.well-known/openid-configuration"
    try:
        r = requests.get(url, timeout=10)
    except requests.RequestException as e:
        raise ValueError(f"couldn't reach {url}: {type(e).__name__}")
    if r.status_code != 200:
        raise ValueError(f"{url} answered HTTP {r.status_code}")
    try:
        meta = r.json()
    except Exception:
        raise ValueError(f"{url} didn't return JSON")
    for k in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri"):
        if not meta.get(k):
            raise ValueError(f"the provider's configuration has no {k}")
    for k in ("authorization_endpoint", "token_endpoint", "jwks_uri"):
        _check_public_url(meta[k])
    with _CACHE_LOCK:
        _META_CACHE[issuer] = (now + 3600, meta)
    return meta


def _jwks_client(jwks_uri: str) -> "jwt.PyJWKClient":
    with _CACHE_LOCK:
        c = _JWKS_CLIENTS.get(jwks_uri)
        if c is None:
            c = jwt.PyJWKClient(jwks_uri, cache_keys=True, lifespan=3600)
            _JWKS_CLIENTS[jwks_uri] = c
        return c


def validate_id_token(id_token: str, meta: dict, client_id: str, nonce: str) -> dict:
    """Signature (provider keys), issuer, audience, expiry, nonce. Raises
    ValueError with a plain message."""
    try:
        key = _jwks_client(meta["jwks_uri"]).get_signing_key_from_jwt(id_token).key
        claims = jwt.decode(
            id_token, key,
            algorithms=["RS256", "RS384", "RS512", "PS256", "ES256", "ES384"],
            audience=client_id, issuer=meta["issuer"], leeway=60,
            options={"require": ["exp", "iat", "iss", "aud", "sub"]})
    except jwt.ExpiredSignatureError:
        raise ValueError("the identity token has expired")
    except jwt.InvalidAudienceError:
        raise ValueError("the identity token was issued for a different application")
    except jwt.InvalidIssuerError:
        raise ValueError("the identity token came from a different issuer")
    except Exception as e:
        raise ValueError(f"the identity token is not valid ({type(e).__name__})")
    if not nonce or claims.get("nonce") != nonce:
        raise ValueError("the identity token doesn't match this sign-in (nonce)")
    return claims


# ── Config / domains ─────────────────────────────────────────────────────────
_CFG_COLS = ("org_id", "provider", "issuer", "tenant_id", "client_id", "client_secret", "enabled",
             "require_sso", "jit_provisioning", "auto_create_groups", "groups_claim",
             "roles_claim", "title_claim", "updated_at", "updated_by", "session_max_hours",
             "console_require_sso", "console_breakglass")


def load_config(con, org_id: str) -> "dict | None":
    rows = con.run(f"select {', '.join(_CFG_COLS)} from kryex.sso_configs where org_id = cast(:o as uuid)",
                   o=org_id)
    if not rows:
        return None
    cfg = dict(zip(_CFG_COLS, rows[0]))
    cfg["org_id"] = str(cfg["org_id"])
    if isinstance(cfg.get("console_breakglass"), str):
        cfg["console_breakglass"] = json.loads(cfg["console_breakglass"] or "[]")
    return cfg


def verified_domains(con, org_id: str) -> list:
    return [r[0] for r in con.run(
        "select domain from kryex.sso_domains where org_id = cast(:o as uuid) and verified_at is not null "
        "order by domain", o=org_id)]


def org_for_email(con, email: str) -> "tuple[str, dict] | tuple[None, None]":
    """(org_id, config) when this email's domain is a verified SSO domain of
    an organization whose SSO is switched on."""
    domain = (email or "").rsplit("@", 1)[-1].strip().lower() if "@" in (email or "") else ""
    if not domain:
        return None, None
    rows = con.run("select org_id from kryex.sso_domains where domain = :d and verified_at is not null",
                   d=domain)
    if not rows:
        return None, None
    cfg = load_config(con, str(rows[0][0]))
    if not cfg or not cfg["enabled"]:
        return None, None
    return cfg["org_id"], cfg


# ── Sign-in flow ─────────────────────────────────────────────────────────────
@router.get("/auth/sso/discover")
def sso_discover(email: str = Query(default="")):
    """Does this work email sign in through SSO? The hosted sign-in page asks
    after the email step. Reveals only the provider kind, never the org."""
    with db() as con:
        org_id, cfg = org_for_email(con, email)
    if not org_id:
        return {"sso": False}
    return {"sso": True, "provider": cfg["provider"], "label": PROVIDERS[cfg["provider"]]["label"]}


def _pkce_pair() -> "tuple[str, str]":
    verifier = secrets.token_urlsafe(64)[:96]
    challenge = base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).rstrip(b"=").decode()
    return verifier, challenge


@router.get("/auth/sso/start")
def sso_start(state: str = Query(default=""), email: str = Query(default=""), request: Request = None):
    """Send the browser to the organization's identity provider."""
    from .auth_pages import _network_ok, _request_ip, _confirm_page, KRYEX_CLOUD_URL as _CLOUD
    if state and request is not None:
        with db() as con:
            if not _network_ok(con, state, _request_ip(request)):
                return _confirm_page(state, f"{_CLOUD}/auth/sso/start?{urlencode({'state': state, 'email': email})}")
    email = (email or "").strip().lower()
    with db() as con:
        con.run("delete from kryex.sso_login_attempts where created_at < now() - make_interval(secs => :s)",
                s=ATTEMPT_TTL_S)
        if not state or not con.run("select 1 from kryex.pending_auth_sessions where state = :s", s=state):
            return _err("This sign-in link has expired — start again from Kryex Code.")
        org_id, cfg = org_for_email(con, email)
        if not org_id:
            return _err("Single sign-on isn't set up for this email domain.")
        try:
            meta = provider_metadata(issuer_for(cfg))
        except ValueError as e:
            return _err(f"Your organization's sign-in provider isn't reachable: {e}")
        attempt = secrets.token_urlsafe(24)
        nonce = secrets.token_urlsafe(24)
        verifier, challenge = _pkce_pair()
        con.run("""insert into kryex.sso_login_attempts (id, desktop_state, org_id, nonce, code_verifier, email_hint)
                   values (:i, :s, cast(:o as uuid), :n, :v, :e)""",
                i=attempt, s=state, o=org_id, n=nonce, v=verifier, e=email)
    scope = "openid profile email"
    if cfg["provider"] == "entra":
        scope += " User.Read"          # job title / department from Microsoft Graph (no admin consent needed)
    params = {
        "response_type": "code", "client_id": cfg["client_id"], "redirect_uri": redirect_uri(),
        "scope": scope, "state": attempt, "nonce": nonce,
        "code_challenge": challenge, "code_challenge_method": "S256",
    }
    if email:
        params["login_hint"] = email
    domain = email.rsplit("@", 1)[-1] if "@" in email else ""
    if cfg["provider"] == "google" and domain:
        params["hd"] = domain
    if cfg["provider"] == "entra" and domain:
        params["domain_hint"] = domain
    if cfg["provider"] in ("entra", "google"):
        params["prompt"] = "select_account"
    return RedirectResponse(f"{meta['authorization_endpoint']}?{urlencode(params)}")


def _exchange_code(meta: dict, cfg: dict, secret: str, code: str, verifier: str) -> dict:
    data = {"grant_type": "authorization_code", "code": code, "redirect_uri": redirect_uri(),
            "client_id": cfg["client_id"], "code_verifier": verifier}
    try:
        r = requests.post(meta["token_endpoint"], data={**data, "client_secret": secret},
                          headers={"Accept": "application/json"}, timeout=15)
        if r.status_code in (400, 401) and "invalid_client" in (r.text or ""):
            # Some providers only accept the secret as HTTP Basic auth.
            r = requests.post(meta["token_endpoint"], data=data, auth=(cfg["client_id"], secret),
                              headers={"Accept": "application/json"}, timeout=15)
    except requests.RequestException as e:
        raise ValueError(f"couldn't reach the sign-in provider ({type(e).__name__})")
    try:
        body = r.json()
    except Exception:
        body = {}
    if r.status_code != 200 or not body.get("id_token"):
        raise ValueError(body.get("error_description") or body.get("error")
                         or f"the provider refused the sign-in (HTTP {r.status_code})")
    return body


def _graph_profile(access_token: str) -> dict:
    """Entra: job title + department from Microsoft Graph (User.Read).
    Best effort -- sign-in never depends on it."""
    try:
        r = requests.get("https://graph.microsoft.com/v1.0/me?$select=jobTitle,department",
                         headers={"Authorization": f"Bearer {access_token}"}, timeout=5)
        if r.status_code == 200:
            j = r.json()
            return {"title": j.get("jobTitle") or "", "department": j.get("department") or ""}
    except Exception:
        pass
    return {}


def _as_list(v) -> list:
    if isinstance(v, list):
        return [str(x) for x in v if x is not None and str(x) != ""]
    if isinstance(v, str) and v:
        return [v]
    return []


def resolve_identity(claims: dict, cfg: dict, domains: list) -> dict:
    """Who signed in, checked against this organization's rules. Raises
    ValueError with a message the person can act on."""
    p = cfg["provider"]
    email = (claims.get("email") or "").strip().lower()
    if not email and p in ("entra", "oidc", "okta"):
        # Entra often omits `email`; the sign-in name is the work address.
        email = (claims.get("preferred_username") or claims.get("upn") or "").strip().lower()
    if not email or "@" not in email:
        raise ValueError("your sign-in provider didn't share an email address")
    if claims.get("email_verified") is False:
        raise ValueError("your email address isn't verified with your sign-in provider")
    domain = email.rsplit("@", 1)[1]
    if domain not in domains:
        raise ValueError(f"{domain} isn't a verified domain of this organization")
    if p == "google":
        if claims.get("email_verified") is not True:
            raise ValueError("Google didn't confirm this email address")
        if (claims.get("hd") or "").lower() != domain:
            raise ValueError("this isn't a Google Workspace account of your organization")
    if p == "entra":
        tid = str(claims.get("tid") or "")
        want = str(cfg.get("_tenant_guid") or "")
        if not tid or (want and tid.lower() != want.lower()):
            raise ValueError("this Microsoft account isn't from your organization's tenant")
    overage = "groups" in (claims.get("_claim_names") or {})
    name = claims.get("name") or " ".join(x for x in (claims.get("given_name"), claims.get("family_name")) if x)
    title_claim = (cfg.get("title_claim") or "").strip()
    return {
        "email": email,
        "name": (name or "").strip()[:200],
        "issuer": str(claims.get("iss")),
        "subject": str(claims.get("sub")),
        "groups": _as_list(claims.get(cfg.get("groups_claim") or "groups")),
        "roles": _as_list(claims.get(cfg.get("roles_claim") or "roles")),
        "title": str(claims.get(title_claim) or "") if title_claim else "",
        "department": str(claims.get("department") or ""),
        "groups_overage": overage,
    }


def _session_ids(access_token: str) -> "tuple[str, str]":
    """(user_id, session_id) from a token Supabase just minted for us."""
    c = jwt.decode(access_token, options={"verify_signature": False})
    return str(c.get("sub") or ""), str(c.get("session_id") or "")


def provision_user(con, org_id: str, ident: dict, cfg: dict) -> "tuple[str, dict]":
    """Find (or create) the Kryex user for a verified SSO identity and mint a
    session. Returns (user_id, supabase_session). Raises ValueError."""
    bound = con.run("select user_id, org_id from kryex.sso_identities where issuer = :i and subject = :s",
                    i=ident["issuer"], s=ident["subject"])
    if bound:
        if str(bound[0][1]) != org_id:
            raise ValueError("this sign-in belongs to a different organization")
        prow = con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=str(bound[0][0]))
        session_email = prow[0][0] if prow else ident["email"]
    else:
        prow = con.run("select user_id, org_id from kryex.profiles where lower(email) = :e", e=ident["email"])
        if prow:
            existing_org = str(prow[0][1]) if prow[0][1] else ""
            if existing_org and existing_org != org_id and existing_org != str(policy.FREE_ORG):
                raise ValueError("this email is already part of a different Kryex organization — "
                                 "ask Kryex support to move it")
            claimed = con.run("select 1 from kryex.sso_identities where user_id = cast(:u as uuid) "
                              "and org_id = cast(:o as uuid)", u=str(prow[0][0]), o=org_id)
            if claimed:
                raise ValueError("this Kryex account is already linked to a different identity in your "
                                 "sign-in provider")
        else:
            invite = tenancy.pending_invite(con, ident["email"])
            if not cfg["jit_provisioning"] and not (invite and invite["org_id"] == org_id):
                raise ValueError("you don't have a Kryex account yet — ask your administrator to invite you")
        session_email = ident["email"]

    sess = mint_session_for_email(session_email)
    if not sess:
        raise ValueError("couldn't create your Kryex session")
    user_id, session_id = _session_ids(sess["access_token"])
    if not user_id:
        raise ValueError("couldn't create your Kryex session")

    from . import user_admin
    if user_admin.is_blocked(db, session_email):
        raise ValueError("this account has been blocked — contact Kryex Labs if you think this is a mistake")

    prow = con.run("select org_id, status from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
    if prow and prow[0][1] != "active":
        raise ValueError("your Kryex account is suspended")
    current_org = str(prow[0][0]) if prow and prow[0][0] else ""
    if current_org != org_id:
        invite = tenancy.pending_invite(con, session_email)
        if invite and invite["org_id"] == org_id and invite["role"] == "admin":
            tenancy.join_org_as_admin(con, user_id, session_email, org_id, invite["invited_by"])
        else:
            tenancy.join_org(con, user_id, session_email, org_id)

    con.run("""insert into kryex.sso_identities (issuer, subject, org_id, user_id, email)
               values (:i, :s, cast(:o as uuid), cast(:u as uuid), :e)
               on conflict (issuer, subject) do update set last_login_at = now(), email = excluded.email""",
            i=ident["issuer"], s=ident["subject"], o=org_id, u=user_id, e=ident["email"])
    if session_id:
        con.run("""insert into kryex.sso_sessions (session_id, user_id, org_id)
                   values (:s, cast(:u as uuid), cast(:o as uuid)) on conflict (session_id) do nothing""",
                s=session_id, u=user_id, o=org_id)
    return user_id, sess


def sync_groups(con, org_id: str, user_id: str, ident: dict, auto_create: bool) -> dict:
    """Put the person in exactly the Kryex groups their provider groups, app
    roles and job title map to. Only SSO-managed groups (mapping targets and
    groups SSO created) are ever changed. Returns {added, removed, created}."""
    groups, roles = set(ident["groups"]), set(ident["roles"])
    title = (ident.get("title") or "").lower()
    maps = con.run("select kind, match_value, group_id from kryex.sso_group_mappings "
                   "where org_id = cast(:o as uuid)", o=org_id)
    target, managed, covered = set(), set(), set()
    for kind, value, gid in maps:
        gid = str(gid)
        managed.add(gid)
        hit = ((kind == "group" and value in groups) or (kind == "role" and value in roles)
               or (kind == "title" and value and value.lower() in title))
        if hit:
            target.add(gid)
            if kind in ("group", "role"):
                covered.add(value)
    created = []
    for gid, ext in con.run("select id, external_id from kryex.groups where org_id = cast(:o as uuid) "
                            "and source = 'idp'", o=org_id):
        managed.add(str(gid))
        if ext and ext in (groups | roles):
            target.add(str(gid))
            covered.add(ext)
    if auto_create:
        for value in sorted((groups | roles) - covered):
            name = value[:120]
            if con.run("select 1 from kryex.groups where org_id = cast(:o as uuid) and name = :n",
                       o=org_id, n=name):
                name = f"{value[:110]} (SSO)"
            row = con.run("""insert into kryex.groups (org_id, source, external_id, name)
                             values (cast(:o as uuid), 'idp', :x, :n)
                             on conflict (org_id, name) do nothing returning id""",
                          o=org_id, x=value, n=name)
            if row:
                gid = str(row[0][0])
                managed.add(gid)
                target.add(gid)
                created.append(name)
    current = {str(r[0]) for r in con.run(
        "select group_id from kryex.group_members where user_id = cast(:u as uuid)", u=user_id)}
    added = sorted(target - current)
    # If the provider said "too many groups to list" (Entra overage), don't
    # remove anything we can't see -- only add.
    removed = [] if ident.get("groups_overage") else sorted((managed - target) & current)
    for gid in added:
        con.run("""insert into kryex.group_members (group_id, user_id) values (cast(:g as uuid), cast(:u as uuid))
                   on conflict do nothing""", g=gid, u=user_id)
    for gid in removed:
        con.run("delete from kryex.group_members where group_id = cast(:g as uuid) and user_id = cast(:u as uuid)",
                g=gid, u=user_id)
    if added or removed:
        try:
            policy.bump_manifest(con, user_id)
        except Exception:
            pass
    return {"added": added, "removed": removed, "created": created}


def _save_profile_fields(con, user_id: str, ident: dict) -> None:
    info = {"title": ident.get("title") or "", "department": ident.get("department") or "",
            "groups": len(ident["groups"]), "roles": ident["roles"][:20],
            "last_sso_at": int(time.time())}
    con.run("""update kryex.profiles
                  set settings = coalesce(settings, '{}'::jsonb) || jsonb_build_object('sso', cast(:j as jsonb)),
                      full_name = case when coalesce(full_name, '') = '' then :n else full_name end,
                      work_role = case when coalesce(work_role, '') = '' then :t else work_role end
                where user_id = cast(:u as uuid)""",
            j=json.dumps(info), n=ident.get("name") or "", t=(ident.get("title") or "")[:120], u=user_id)


@router.get("/auth/sso/callback")
def sso_callback(code: str = Query(default=""), state: str = Query(default=""),
                 error: str = Query(default=""), error_description: str = Query(default=""), request: Request = None):
    if error:
        return _err(f"Your organization's sign-in was cancelled or refused: {error_description or error}")
    if not code or not state:
        return _err("The sign-in response was incomplete — try again.")
    with db() as con:
        row = con.run("""delete from kryex.sso_login_attempts
                          where id = :i and created_at > now() - make_interval(secs => :s)
                      returning desktop_state, org_id, nonce, code_verifier""", i=state, s=ATTEMPT_TTL_S)
        if not row:
            return _err("This sign-in has expired — start again from Kryex Code.")
        desktop_state, org_id, nonce, verifier = row[0][0], str(row[0][1]), row[0][2], row[0][3]
        cfg = load_config(con, org_id)
        if not cfg or not cfg["enabled"]:
            return _err("Single sign-on is switched off for your organization.")
        try:
            secret = crypto_vault.open_value(con, org_id, cfg["client_secret"])
        except Exception:
            return _err("Your organization's SSO settings couldn't be read — ask your administrator.")
        domains = verified_domains(con, org_id)
    try:
        meta = provider_metadata(issuer_for(cfg))
        tokens = _exchange_code(meta, cfg, secret, code, verifier)
        claims = validate_id_token(tokens["id_token"], meta, cfg["client_id"], nonce)
        if cfg["provider"] == "entra":
            m = re.search(r"/([0-9a-fA-F-]{36})/v2\.0$", meta["issuer"])
            cfg["_tenant_guid"] = m.group(1) if m else ""
        ident = resolve_identity(claims, cfg, domains)
        if cfg["provider"] == "entra" and tokens.get("access_token") and not ident["title"]:
            ident.update({k: v for k, v in _graph_profile(tokens["access_token"]).items() if v})
    except ValueError as e:
        with db() as con:
            policy.audit_event(con, "user", "sso", "sso.login_failed", {"reason": str(e)[:300]}, org_id=org_id)
        return _err(f"Sign-in failed: {e}")
    with db() as con:
        try:
            user_id, sess = provision_user(con, org_id, ident, cfg)
        except ValueError as e:
            policy.audit_event(con, "user", ident["email"], "sso.login_failed",
                               {"reason": str(e)[:300]}, org_id=org_id)
            return _err(f"Sign-in failed: {e}")
        changes = sync_groups(con, org_id, user_id, ident, bool(cfg["auto_create_groups"]))
        _save_profile_fields(con, user_id, ident)
        policy.audit_event(con, "user", ident["email"], "sso.login",
                           {"provider": cfg["provider"], "groups_added": len(changes["added"]),
                            "groups_removed": len(changes["removed"]),
                            "groups_created": changes["created"][:20],
                            "groups_overage": ident["groups_overage"]}, org_id=org_id)
    from .auth_pages import _request_ip
    if not _store_completed_session(desktop_state, sess["access_token"], sess.get("refresh_token", ""),
                                    sess.get("expires_in"), ip=_request_ip(request)):
        return _err("Sign-in session expired or wasn't confirmed — start again from Kryex.")
    from . import console_auth
    back = console_auth.console_redirect_for(desktop_state)   # started on the admin console's login page
    from .auth_pages import verified_url
    return RedirectResponse(back or verified_url(desktop_state))


def sso_gate(con, user_id: str, session_id: str) -> "str | None":
    """None when this session may get a licence, else the message to show.

    * An SSO sign-in is valid for the org's session_max_hours; after that the
      person signs in through the identity provider again -- so someone IT
      disabled there loses Kryex access within that time (a refreshed token
      keeps its session id, so refreshing alone never extends it).
    * "Require SSO": only SSO sessions pass. Org admins keep a password
      fallback (break-glass), so a misconfigured provider can't lock the
      organization out."""
    prow = con.run("select org_id from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
    if not prow or not prow[0][0]:
        return None
    org_id = str(prow[0][0])
    cfg = con.run("select enabled, require_sso, session_max_hours from kryex.sso_configs "
                  "where org_id = cast(:o as uuid)", o=org_id)
    if not cfg or not cfg[0][0]:
        return None
    enabled, require, max_hours = cfg[0][0], cfg[0][1], int(cfg[0][2] or 168)
    srow = con.run("select created_at < now() - make_interval(hours => :h) from kryex.sso_sessions "
                   "where session_id = :s", s=session_id, h=max_hours) if session_id else []
    if srow:
        if srow[0][0]:
            return ("Your organization's sign-in has expired. Sign out, then sign in again with your "
                    "work email to continue.")
        return None
    if not require:
        return None
    if con.run("select 1 from kryex.admins where user_id = cast(:u as uuid) and org_id = cast(:o as uuid) "
               "and status = 'active'", u=user_id, o=org_id):
        return None
    return ("Your organization signs in with single sign-on. Sign out, then sign in again with your "
            "work email to continue.")


# ── Admin API ────────────────────────────────────────────────────────────────
def _require_org_admin(admin: dict, con) -> str:
    return str(_caller_org(con, admin))


def _domain_view(con, org_id: str) -> list:
    out = []
    for d, tok, ver in con.run("select domain, verify_token, verified_at from kryex.sso_domains "
                               "where org_id = cast(:o as uuid) order by domain", o=org_id):
        out.append({"domain": d, "verified": ver is not None,
                    "txt_name": f"_kryex-verify.{d}", "txt_value": f"kryex-verify={tok}"})
    return out


@router.get("/admin/sso")
def admin_sso_get(admin: dict = Depends(admin_auth)):
    with db() as con:
        org_id = _require_org_admin(admin, con)
        cfg = load_config(con, org_id)
        maps = con.run("""select m.id, m.kind, m.match_value, m.group_id, g.name
                            from kryex.sso_group_mappings m join kryex.groups g on g.id = m.group_id
                           where m.org_id = cast(:o as uuid) order by m.kind, m.match_value""", o=org_id)
        groups = con.run("select id, name, source from kryex.groups where org_id = cast(:o as uuid) order by name",
                         o=org_id)
        domains = _domain_view(con, org_id)
        logins = con.run("select count(*) from kryex.sso_identities where org_id = cast(:o as uuid)", o=org_id)[0][0]
        admins = [r[0] for r in con.run("select email from kryex.admins where org_id = cast(:o as uuid) "
                                        "and status <> 'revoked' order by email", o=org_id)]
    view = None
    if cfg:
        view = {k: cfg[k] for k in _CFG_COLS if k not in ("client_secret", "org_id", "updated_at")}
        view["has_client_secret"] = bool(cfg["client_secret"])
        view["updated_at"] = cfg["updated_at"].isoformat() if cfg["updated_at"] else None
    return {"config": view, "domains": domains, "redirect_uri": redirect_uri(),
            "mappings": [{"id": r[0], "kind": r[1], "match_value": r[2], "group_id": str(r[3]),
                          "group_name": r[4]} for r in maps],
            "groups": [{"id": str(r[0]), "name": r[1], "source": r[2]} for r in groups],
            "providers": PROVIDERS, "linked_users": logins, "admins": admins,
            "you": get_current_admin_email(admin)}


class SsoConfigBody(BaseModel):
    provider: str
    issuer: str = ""
    tenant_id: str = ""
    client_id: str = ""
    client_secret: str = ""          # empty = keep the stored one
    enabled: bool = False
    require_sso: bool = False
    jit_provisioning: bool = True
    auto_create_groups: bool = False
    groups_claim: str = "groups"
    roles_claim: str = "roles"
    title_claim: str = ""
    session_max_hours: int = 168


def _clean_claim(v: str, default: str) -> str:
    v = (v or "").strip()
    if not v:
        return default
    if not re.fullmatch(r"[A-Za-z0-9_:./-]{1,100}", v):
        raise HTTPException(400, f"claim name '{v[:40]}' has characters that aren't allowed")
    return v


@router.post("/admin/sso")
def admin_sso_save(body: SsoConfigBody, admin: dict = Depends(admin_auth)):
    p = (body.provider or "").strip().lower()
    if p not in PROVIDERS:
        raise HTTPException(400, "provider must be entra, okta, google or oidc")
    issuer = (body.issuer or "").strip().rstrip("/")
    tenant = (body.tenant_id or "").strip()
    if p == "entra":
        if not re.fullmatch(r"[0-9a-fA-F-]{36}|[A-Za-z0-9.-]{3,253}", tenant or ""):
            raise HTTPException(400, "enter your Entra tenant ID (Directory ID) or primary domain")
        if tenant.lower() in ("common", "organizations", "consumers"):
            raise HTTPException(400, "use your own tenant ID, not 'common' — that would admit any Microsoft account")
    if p in ("okta", "oidc"):
        if not issuer.lower().startswith("https://") and not ALLOW_PRIVATE_ISSUERS:
            raise HTTPException(400, "the issuer must be an https:// address")
    client_id = (body.client_id or "").strip()
    if not 1 <= int(body.session_max_hours or 0) <= 2160:
        raise HTTPException(400, "sign-in lifetime must be between 1 hour and 90 days")
    with db() as con:
        org_id = _require_org_admin(admin, con)
        old = load_config(con, org_id)
        secret = old["client_secret"] if (old and not body.client_secret) else \
            crypto_vault.seal_value(con, org_id, body.client_secret.strip())
        if body.enabled:
            if not client_id or not secret:
                raise HTTPException(400, "add the client ID and client secret before switching SSO on")
            if not verified_domains(con, org_id):
                raise HTTPException(400, "verify at least one email domain before switching SSO on")
            try:
                provider_metadata(issuer_for({"provider": p, "issuer": issuer, "tenant_id": tenant}))
            except ValueError as e:
                raise HTTPException(400, f"the sign-in provider isn't reachable: {e}")
        con.run("""insert into kryex.sso_configs
                       (org_id, provider, issuer, tenant_id, client_id, client_secret, enabled, require_sso,
                        jit_provisioning, auto_create_groups, groups_claim, roles_claim, title_claim,
                        updated_at, updated_by, session_max_hours)
                   values (cast(:o as uuid), :p, :iss, :t, :cid, :sec, :en, :req, :jit, :auto, :gc, :rc, :tc,
                           now(), :by, :smh)
                   on conflict (org_id) do update set
                       provider = excluded.provider, issuer = excluded.issuer, tenant_id = excluded.tenant_id,
                       client_id = excluded.client_id, client_secret = excluded.client_secret,
                       enabled = excluded.enabled, require_sso = excluded.require_sso,
                       jit_provisioning = excluded.jit_provisioning,
                       auto_create_groups = excluded.auto_create_groups, groups_claim = excluded.groups_claim,
                       roles_claim = excluded.roles_claim, title_claim = excluded.title_claim,
                       updated_at = now(), updated_by = excluded.updated_by,
                       session_max_hours = excluded.session_max_hours""",
                o=org_id, p=p, iss=issuer if p in ("okta", "oidc") else "", t=tenant if p == "entra" else "",
                cid=client_id, sec=secret or "", en=body.enabled, req=body.require_sso and body.enabled,
                jit=body.jit_provisioning, auto=body.auto_create_groups,
                gc=_clean_claim(body.groups_claim, "groups"), rc=_clean_claim(body.roles_claim, "roles"),
                tc=_clean_claim(body.title_claim, "") if body.title_claim else "",
                by=get_current_admin_email(admin), smh=int(body.session_max_hours))
        if not body.enabled:
            con.run("update kryex.sso_configs set console_require_sso = false where org_id = cast(:o as uuid)",
                    o=org_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "sso.config_saved",
                           {"provider": p, "enabled": body.enabled, "require_sso": body.require_sso and body.enabled,
                            "jit": body.jit_provisioning, "auto_create_groups": body.auto_create_groups,
                            "secret_changed": bool(body.client_secret)}, org_id=org_id)
    return {"ok": True}


class ConsoleSsoBody(BaseModel):
    require: bool
    breakglass: list = []


@router.post("/admin/sso/console")
def admin_sso_console(body: ConsoleSsoBody, admin: dict = Depends(admin_auth)):
    """"Require SSO for the admin console". Guards against locking the
    organization out: SSO must be on, at least one break-glass admin (who
    keeps password + authenticator access) is required, every break-glass
    entry must be an admin here, and whoever turns it on must either be
    break-glass or be signed in with SSO right now."""
    me = (get_current_admin_email(admin) or "").lower()
    bg = sorted({str(e).strip().lower() for e in (body.breakglass or []) if str(e).strip()})
    with db() as con:
        org_id = _require_org_admin(admin, con)
        cfg = load_config(con, org_id)
        if body.require:
            if not cfg or not cfg["enabled"]:
                raise HTTPException(400, "switch single sign-on on first")
            if not bg:
                raise HTTPException(400, "choose at least one break-glass admin, so a provider problem can't lock "
                                         "your organization out of the console")
            admins = {r[0].lower() for r in con.run("select email from kryex.admins where org_id = cast(:o as uuid) "
                                                     "and status <> 'revoked'", o=org_id)}
            unknown = [e for e in bg if e not in admins]
            if unknown:
                raise HTTPException(400, f"not an admin of this organization: {', '.join(unknown)}")
            via_sso = bool(admin.get("session_id") and con.run(
                "select 1 from kryex.admin_sessions where session_id = :s and method = 'sso'", s=admin["session_id"]))
            if me not in bg and not via_sso:
                raise HTTPException(400, "sign in to the console with SSO first, or add yourself as a break-glass "
                                         "admin — otherwise this would sign you out")
        if not cfg:
            raise HTTPException(400, "set up single sign-on first")
        con.run("""update kryex.sso_configs set console_require_sso = :r, console_breakglass = cast(:b as jsonb),
                          updated_at = now(), updated_by = :by where org_id = cast(:o as uuid)""",
                r=body.require, b=json.dumps(bg), by=me, o=org_id)
        policy.audit_event(con, "admin", me, "sso.console_rule_saved",
                           {"require": body.require, "breakglass": bg}, org_id=org_id)
    return {"ok": True}


class SsoTestBody(BaseModel):
    provider: str
    issuer: str = ""
    tenant_id: str = ""


@router.post("/admin/sso/test")
def admin_sso_test(body: SsoTestBody, admin: dict = Depends(admin_auth)):
    """Check the provider is reachable and publishes signing keys."""
    with db() as con:
        _require_org_admin(admin, con)
    try:
        meta = provider_metadata(issuer_for({"provider": body.provider, "issuer": (body.issuer or "").rstrip("/"),
                                             "tenant_id": body.tenant_id}))
        keys = requests.get(meta["jwks_uri"], timeout=10).json().get("keys") or []
    except ValueError as e:
        return {"ok": False, "error": str(e)}
    except Exception as e:
        return {"ok": False, "error": f"couldn't read the provider's signing keys ({type(e).__name__})"}
    if not keys:
        return {"ok": False, "error": "the provider publishes no signing keys"}
    return {"ok": True, "issuer": meta["issuer"], "authorization_endpoint": meta["authorization_endpoint"],
            "keys": len(keys)}


class DomainBody(BaseModel):
    domain: str


def _norm_domain(d: str) -> str:
    d = (d or "").strip().lower().lstrip("@").rstrip(".")
    if not _DOMAIN_RX.fullmatch(d):
        raise HTTPException(400, "enter a domain like yourcompany.com")
    if d in _PUBLIC_EMAIL_DOMAINS:
        raise HTTPException(400, f"{d} is a public email service — use your company's own domain")
    return d


@router.post("/admin/sso/domains")
def admin_sso_add_domain(body: DomainBody, admin: dict = Depends(admin_auth)):
    d = _norm_domain(body.domain)
    with db() as con:
        org_id = _require_org_admin(admin, con)
        row = con.run("select org_id, verified_at, created_at from kryex.sso_domains where domain = :d", d=d)
        if row and str(row[0][0]) != org_id:
            stale = row[0][1] is None and con.run(
                "select :c < now() - interval '7 days'", c=row[0][2])[0][0]
            if not stale:
                raise HTTPException(409, f"{d} is claimed by another organization")
            con.run("delete from kryex.sso_domains where domain = :d", d=d)
            row = []
        if not row:
            con.run("insert into kryex.sso_domains (domain, org_id, verify_token) values (:d, cast(:o as uuid), :t)",
                    d=d, o=org_id, t=secrets.token_hex(16))
            policy.audit_event(con, "admin", get_current_admin_email(admin), "sso.domain_added",
                               {"domain": d}, org_id=org_id)
        return {"ok": True, "domains": _domain_view(con, org_id)}


def txt_records(name: str) -> list:
    """TXT records for `name` via DNS-over-HTTPS (Google, then Cloudflare)."""
    out = []
    for url, headers in (("https://dns.google/resolve", {}),
                         ("https://cloudflare-dns.com/dns-query", {"Accept": "application/dns-json"})):
        try:
            r = requests.get(url, params={"name": name, "type": "TXT"}, headers=headers, timeout=8)
            if r.status_code == 200:
                for a in r.json().get("Answer") or []:
                    if a.get("type") == 16:
                        out.append(str(a.get("data") or "").replace('" "', "").strip('"'))
                return out
        except Exception:
            continue
    return out


@router.post("/admin/sso/domains/verify")
def admin_sso_verify_domain(body: DomainBody, admin: dict = Depends(admin_auth)):
    d = _norm_domain(body.domain)
    with db() as con:
        org_id = _require_org_admin(admin, con)
        row = con.run("select verify_token, verified_at from kryex.sso_domains "
                      "where domain = :d and org_id = cast(:o as uuid)", d=d, o=org_id)
        if not row:
            raise HTTPException(404, "add the domain first")
        if row[0][1] is None:
            want = f"kryex-verify={row[0][0]}"
            if want not in txt_records(f"_kryex-verify.{d}"):
                return {"ok": False, "error": f"no TXT record _kryex-verify.{d} with value {want} yet — DNS "
                                              "changes can take a few minutes to appear",
                        "domains": _domain_view(con, org_id)}
            con.run("update kryex.sso_domains set verified_at = now() where domain = :d", d=d)
            policy.audit_event(con, "admin", get_current_admin_email(admin), "sso.domain_verified",
                               {"domain": d}, org_id=org_id)
        return {"ok": True, "domains": _domain_view(con, org_id)}


@router.post("/admin/sso/domains/delete")
def admin_sso_delete_domain(body: DomainBody, admin: dict = Depends(admin_auth)):
    d = (body.domain or "").strip().lower()
    with db() as con:
        org_id = _require_org_admin(admin, con)
        con.run("delete from kryex.sso_domains where domain = :d and org_id = cast(:o as uuid)", d=d, o=org_id)
        if not verified_domains(con, org_id):
            con.run("update kryex.sso_configs set enabled = false, require_sso = false "
                    "where org_id = cast(:o as uuid)", o=org_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "sso.domain_removed",
                           {"domain": d}, org_id=org_id)
        return {"ok": True, "domains": _domain_view(con, org_id)}


class MappingBody(BaseModel):
    kind: str
    match_value: str
    group_id: str = ""
    new_group_name: str = ""


@router.post("/admin/sso/mappings")
def admin_sso_add_mapping(body: MappingBody, admin: dict = Depends(admin_auth)):
    kind = (body.kind or "").strip().lower()
    value = (body.match_value or "").strip()
    if kind not in ("group", "role", "title"):
        raise HTTPException(400, "kind must be group, role or title")
    if not value or len(value) > 200:
        raise HTTPException(400, "enter the group ID, role value or title text to match")
    with db() as con:
        org_id = _require_org_admin(admin, con)
        gid = (body.group_id or "").strip()
        if gid:
            if not con.run("select 1 from kryex.groups where id = cast(:g as uuid) and org_id = cast(:o as uuid)",
                           g=gid, o=org_id):
                raise HTTPException(404, "group not found")
        else:
            name = (body.new_group_name or "").strip()[:80]
            if not name:
                raise HTTPException(400, "pick a group or name a new one")
            row = con.run("""insert into kryex.groups (org_id, source, name) values (cast(:o as uuid), 'idp', :n)
                             on conflict (org_id, name) do nothing returning id""", o=org_id, n=name)
            if not row:
                row = con.run("select id from kryex.groups where org_id = cast(:o as uuid) and name = :n",
                              o=org_id, n=name)
            gid = str(row[0][0])
        con.run("""insert into kryex.sso_group_mappings (org_id, kind, match_value, group_id)
                   values (cast(:o as uuid), :k, :v, cast(:g as uuid)) on conflict do nothing""",
                o=org_id, k=kind, v=value, g=gid)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "sso.mapping_added",
                           {"kind": kind, "match_value": value, "group_id": gid}, org_id=org_id)
    return {"ok": True, "group_id": gid}


class MappingDeleteBody(BaseModel):
    id: int


@router.post("/admin/sso/mappings/delete")
def admin_sso_delete_mapping(body: MappingDeleteBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        org_id = _require_org_admin(admin, con)
        con.run("delete from kryex.sso_group_mappings where id = :i and org_id = cast(:o as uuid)",
                i=body.id, o=org_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "sso.mapping_removed",
                           {"id": body.id}, org_id=org_id)
    return {"ok": True}
