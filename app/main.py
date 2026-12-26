"""
Kryex Cloud — Phase 1 service.

Endpoints (see docs/KRYEX-CLOUD-ARCHITECTURE.md in the extension repo):
    GET  /health                    → liveness + db check
    POST /license/exchange          → Supabase access token → Kryex license JWT
    POST /coupons/redeem            → coupon code (+ session) → entitlement + fresh license
    GET  /license/public-key        → the RS256 public key (PEM) clients pin

Identity is OWNED by Supabase Auth. This service never sees passwords —
it verifies the caller's Supabase access token against GoTrue, then issues
Kryex's own RS256 license with tier/quota claims. Licensing is the product;
identity is plumbing.
"""
import hmac
import logging
import os
import threading
import time
import uuid
import queue
import secrets
from contextlib import contextmanager
from datetime import datetime, timedelta, timezone

import jwt
import pg8000.native
import requests
from dotenv import load_dotenv
from fastapi import Depends, FastAPI, HTTPException, Header, Request
from pydantic import BaseModel

# Explicit path: find_dotenv() frame-walks and breaks under embedded/stdin
# interpreters (Python 3.14 asserts). Root = one level above app/.
load_dotenv(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), ".env"))

SUPABASE_URL   = os.environ["SUPABASE_URL"].rstrip("/")
ANON_KEY       = os.environ["SUPABASE_ANON_KEY"]
DATABASE_URL   = os.environ["DATABASE_URL"]

def _load_pem(env_name: str, path_name: str, default_path: str) -> str:
    # Railway-friendly: allow pasting PEM contents directly into env vars.
    # Production sets the env vars. The key files are NOT in git (they were
    # once, and that key was rotated out); a local file is only for local dev.
    pem = os.environ.get(env_name, "").strip()
    if pem:
        return pem
    path = os.environ.get(path_name, default_path)
    try:
        with open(path) as f:
            return f.read()
    except FileNotFoundError:
        raise RuntimeError(
            f"License signing key not configured: set {env_name} "
            f"(or point {path_name} at a PEM file). Refusing to start without it.")

PRIV_KEY_PEM   = _load_pem("JWT_PRIVATE_KEY_PEM", "JWT_PRIVATE_KEY_PATH", "keys/jwt_private.pem")
PUB_KEY_PEM    = _load_pem("JWT_PUBLIC_KEY_PEM", "JWT_PUBLIC_KEY_PATH", "keys/jwt_public.pem")


# ── License signing key ring ───────────────────────────────────────────────
# Every license carries a `kid` (key id = first 16 hex chars of the SHA-256
# of the public key PEM), so the signing key can be ROTATED without signing
# anyone out: set the new pair as JWT_PRIVATE/PUBLIC_KEY_PEM, move the old
# public key to JWT_PREVIOUS_PUBLIC_KEY_PEM, and set
# JWT_PREVIOUS_KEY_VALID_UNTIL (unix seconds, ~25 h ahead = one license
# lifetime + slack). Licenses signed with the old key keep working until
# then and are replaced by the client's normal renewal; after it, the old
# key is refused. Only PUBLIC keys are kept for verification.
def _kid(pub_pem: str) -> str:
    import hashlib as _hashlib
    return _hashlib.sha256(pub_pem.strip().encode()).hexdigest()[:16]


LICENSE_KID = _kid(PUB_KEY_PEM)
_PREV_PUB_PEM = os.environ.get("JWT_PREVIOUS_PUBLIC_KEY_PEM", "").strip()
try:
    _PREV_UNTIL = float(os.environ.get("JWT_PREVIOUS_KEY_VALID_UNTIL", "0") or 0)
except ValueError:
    _PREV_UNTIL = 0.0


def license_verification_keys() -> list:
    """[(kid, public_pem)] currently accepted: the signing key, plus the
    previous key until its cutoff."""
    keys = [(LICENSE_KID, PUB_KEY_PEM)]
    if _PREV_PUB_PEM and time.time() < _PREV_UNTIL:
        keys.append((_kid(_PREV_PUB_PEM), _PREV_PUB_PEM))
    return keys


def decode_license(token: str) -> dict:
    """Verify a license JWT against the key ring (RS256 only). A token with a
    kid must match an accepted key; a token without one (issued before key
    ids existed) is tried against every accepted key. Raises jwt errors."""
    keys = license_verification_keys()
    try:
        kid = jwt.get_unverified_header(token).get("kid")
    except jwt.PyJWTError:
        raise jwt.InvalidTokenError("malformed license")
    try:
        typ = str(jwt.get_unverified_header(token).get("typ") or "")
    except jwt.PyJWTError:
        typ = ""
    if typ == POLICY_TYP:
        # A signed policy (same key, different purpose) is never a licence: it would otherwise unlock the gateway.
        raise jwt.InvalidTokenError("not a license")
    candidates = [pem for k, pem in keys if k == kid] if kid else [pem for _, pem in keys]
    if not candidates:
        raise jwt.InvalidTokenError("license signed with a key that is no longer accepted")
    last = None
    for pem in candidates:
        try:
            claims = jwt.decode(token, pem, algorithms=["RS256"], options={"verify_aud": False})
            if "aud" in claims or "policy" in claims:
                raise jwt.InvalidTokenError("not a license")
            return claims
        except jwt.ExpiredSignatureError:
            raise
        except jwt.PyJWTError as e:
            last = e
    raise last or jwt.InvalidTokenError("invalid license")

# ── Signed Kryex Code policy (the "brain check" work: app/brain.py, docs/POLICY-ENFORCEMENT.md) ────────────────
# The policy part of the manifest is signed with the LICENSE key (already pinned in every desktop, with its rotation
# path) for a DIFFERENT purpose: header typ "kx-policy", audience "kryex-policy". decode_license refuses anything with
# that typ or an audience, and decode_policy refuses anything without both -- so neither token can stand in for the
# other. The desktop checks it against its pinned keys and stops trusting an edited or missing copy.
POLICY_TYP = "kx-policy"
POLICY_AUD = "kryex-policy"
POLICY_TTL_S = 24 * 3600


def sign_policy(claims: dict) -> str:
    now = int(time.time())
    body = dict(claims, iss="kryex-cloud", aud=POLICY_AUD, iat=now, exp=now + POLICY_TTL_S)
    return jwt.encode(body, PRIV_KEY_PEM, algorithm="RS256", headers={"kid": LICENSE_KID, "typ": POLICY_TYP})


def decode_policy(token: str) -> dict:
    """Verify a signed policy (tests and the admin console's check). Raises jwt errors."""
    hdr = jwt.get_unverified_header(token)
    if str(hdr.get("typ") or "") != POLICY_TYP:
        raise jwt.InvalidTokenError("not a signed policy")
    keys = license_verification_keys()
    kid = hdr.get("kid")
    candidates = [pem for k, pem in keys if k == kid] if kid else []
    if not candidates:
        raise jwt.InvalidTokenError("policy signed with a key that is not accepted")
    return jwt.decode(token, candidates[0], algorithms=["RS256"], audience=POLICY_AUD)


LICENSE_TTL_HOURS = 24          # extension refreshes daily; 72 h offline grace is client-side
DEFAULT_TIER      = "free"

# Entitlement templates a coupon can grant. Deliberately data, not code.
ENTITLEMENT_TEMPLATES = {
    "pro_1yr_free": {"tier": "pro", "days": 365},
    "pro_90d":      {"tier": "pro", "days": 90},
}

QUOTA_CLASSES = {  # tokens/day at the gateway
    "free": 100_000,
    "pro": 1_000_000,
    "enterprise": 0,   # enterprise never uses the hosted gateway
}

# No public API docs: /docs, /redoc and /openapi.json handed anyone the full map of the API (2026-11-01).
app = FastAPI(title="Kryex Cloud", version="0.1.0", docs_url=None, redoc_url=None, openapi_url=None)

# Routers are attached at the bottom of this module (they import from here).


# ── DB ────────────────────────────────────────────────────────────────────────
def _parse_db_url(url: str) -> dict:
    # postgresql://user:pass@host:port/db  (password never contains '/' here;
    # if it ever does, switch to urllib.parse with quoting)
    rest = url.split("://", 1)[1]
    creds, hostpart = rest.rsplit("@", 1)
    user, password = creds.split(":", 1)
    hostport, db = hostpart.split("/", 1)
    host, port = hostport.split(":", 1)
    return dict(user=user, password=password, host=host, port=int(port), database=db)

_DB = _parse_db_url(DATABASE_URL)

def _new_connection():
    return pg8000.native.Connection(
        _DB["user"], host=_DB["host"], port=_DB["port"],
        database=_DB["database"], password=_DB["password"],
        timeout=15, ssl_context=True)


# Every db() call used to open a brand-new pg8000 connection — a full
# TCP+TLS handshake to Supabase, from scratch, every single time. Measured
# live: /v1/tools/call (which opens db() TWICE — once inside license_user's
# own dependency, once in the route handler itself) was taking 7-8s per
# call, even though the actual queries it runs are sub-100ms once
# connected (verified separately). That's connection-setup cost, not query
# cost, and it was hitting EVERY governed check — manifest fetches, browser
# domain checks, DB tool calls — everywhere db() is called, which is why
# fixing the query count earlier (the N+1 in build_manifest) never fully
# closed the gap.
#
# This is a minimal, thread-safe pool: FastAPI's sync endpoints (this file
# has no `async def` routes) run in a worker threadpool, so concurrent
# checkout/return across threads is real, not hypothetical — every checkout
# and return happens under _pool_cv, and a checked-out connection is out of
# _pool_idle until it is returned, so two threads can never hold the same one.
#
# The size is a HARD cap on connections this process has open (in use + idle).
# Supabase's session pooler admits 15 clients in total, shared by every running
# instance of every revision, migrations, admin scripts and developers. A
# superseded revision keeps its instance alive while a long request (the
# manifest SSE stream) is still open on it, so a deploy briefly runs several
# instances at once. The old pool bounded only the IDLE connections: a burst
# opened one connection per concurrent request (9 at once on 2026-10-28) while
# three superseded instances still held 5 idle each -> EMAXCONNSESSION on every
# endpoint. Budget: service max-instances 4 x DB_POOL_SIZE 3 = 12, leaving 3.
_POOL_SIZE = int(os.environ.get("DB_POOL_SIZE", "3"))
# How long a request waits for a free connection before it gets a 503.
_POOL_WAIT_S = float(os.environ.get("DB_POOL_WAIT_S", "15"))
# An idle connection unused this long is closed, so a quiet instance (a
# superseded revision draining its streams) gives its slots back.
_POOL_IDLE_S = float(os.environ.get("DB_POOL_IDLE_S", "60"))
_pool_cv = threading.Condition()
_pool_idle: list = []         # LIFO: the most recently used is reused first, so the rest age out
_pool_open = 0                # connections open in this process, idle or in use
_pool_held = threading.local()
_log_db = logging.getLogger("kryex.db")


# A connection handed back within this many seconds skips the "select 1" check:
# that check is a full database round trip, and every admin click paid it.
# Server-side idle timeouts are minutes, not seconds.
_POOL_FRESH_S = 20.0


class DatabaseBusy(HTTPException):
    """Every connection this instance may open is in use: a clean, retryable 503
    instead of a pooler error surfacing as a 500."""
    def __init__(self):
        super().__init__(503, "The service is busy right now. Please try again in a moment.",
                         headers={"Retry-After": "2"})


def _close_quietly(con):
    try: con.close()
    except Exception: pass


def _pool_release(con):
    """A connection leaves circulation for good (closed or never opened)."""
    global _pool_open
    if con is not None:
        _close_quietly(con)
    with _pool_cv:
        _pool_open -= 1
        _pool_cv.notify()


def _pool_checkout():
    """An idle connection, or None with a slot reserved for a new one. Waits up to
    _POOL_WAIT_S for a slot. A nested db() in a thread that already holds one is
    let past the cap: waiting would mean waiting on itself."""
    global _pool_open
    nested = getattr(_pool_held, "n", 0) > 0
    deadline = time.monotonic() + _POOL_WAIT_S
    stale = []
    try:
        with _pool_cv:
            while True:
                now = time.time()
                keep = [c for c in _pool_idle if now - c._kryex_returned_at <= _POOL_IDLE_S]
                if len(keep) != len(_pool_idle):
                    stale += [c for c in _pool_idle if c not in keep]
                    _pool_open -= len(_pool_idle) - len(keep)
                    _pool_idle[:] = keep
                if _pool_idle:
                    return _pool_idle.pop()
                if _pool_open < _POOL_SIZE or nested:
                    if nested and _pool_open >= _POOL_SIZE:
                        _log_db.warning("db pool: nested db() opened a connection past the cap (%s)", _POOL_SIZE)
                    _pool_open += 1
                    return None
                left = deadline - time.monotonic()
                if left <= 0:
                    _log_db.warning("db pool: all %s connections busy for %.1fs", _POOL_SIZE, _POOL_WAIT_S)
                    raise DatabaseBusy()
                _pool_cv.wait(left)
    finally:
        for c in stale:
            _close_quietly(c)


def _open_connection(deadline: float):
    """A new connection. The pooler refusing a client (all 15 taken, e.g. by
    another revision mid-deploy) is retried until the deadline, then a 503."""
    wait = 0.25
    while True:
        try:
            return _new_connection()
        except Exception as e:
            if "EMAXCONN" not in str(e) or time.monotonic() + wait > deadline:
                if "EMAXCONN" in str(e):
                    _log_db.warning("db pool: pooler full, gave up: %s", e)
                    raise DatabaseBusy() from e
                raise
            time.sleep(wait)
            wait = min(wait * 2, 2.0)


@contextmanager
def db():
    deadline = time.monotonic() + _POOL_WAIT_S
    while True:
        con = _pool_checkout()
        if con is None:
            try:
                con = _open_connection(deadline)
            except BaseException:
                _pool_release(None)
                raise
            break
        if time.time() - con._kryex_returned_at <= _POOL_FRESH_S:
            break
        try:
            con.run("select 1")   # cheap health check — a pooled connection can have been closed server-side (idle timeout) since it was returned; far cheaper than a failed query mid-request
            break
        except Exception:
            _pool_release(con)    # dead: drop it and take the next one
    _pool_held.n = getattr(_pool_held, "n", 0) + 1
    ok = True
    try:
        yield con
    except HTTPException:
        # An ordinary 4xx/5xx answer (not found, forbidden): the connection is
        # fine unless it was left inside a transaction.
        from .dbtx import in_transaction
        ok = not in_transaction(con)
        raise
    except BaseException:
        ok = False
        raise
    finally:
        _pool_held.n -= 1
        if not ok:
            # Don't return a connection that may be mid-transaction or in
            # an unknown state back into circulation for someone else.
            _pool_release(con)
        else:
            with _pool_cv:
                if _pool_open <= _POOL_SIZE:
                    con._kryex_returned_at = time.time()
                    _pool_idle.append(con)
                    _pool_cv.notify()
                    con = None
            if con is not None:       # a nested call's extra connection
                _pool_release(con)


# ── Identity: verify a Supabase access token, upsert profile ─────────────────
# Successful token checks, remembered briefly. Every console click used to wait
# on a call to Supabase before doing anything. A token is good until it
# expires, and whether the person is still an admin (or still active) is
# checked live in the database on every request, so a short memory here only
# delays noticing a revoked Supabase session by up to this long.
_BEARER_CACHE: dict = {}
_BEARER_TTL_S = 60.0
_BEARER_CACHE_MAX = 2000


def verify_supabase_bearer(token: str) -> dict:
    import hashlib as _hl
    key = _hl.sha256(token.encode("utf-8", "replace")).hexdigest()
    hit = _BEARER_CACHE.get(key)
    if hit and hit[1] > time.time():
        return dict(hit[0])
    ident = _verify_supabase_bearer_remote(token)
    if len(_BEARER_CACHE) >= _BEARER_CACHE_MAX:
        now = time.time()
        for k in [k for k, v in list(_BEARER_CACHE.items()) if v[1] <= now] or list(_BEARER_CACHE)[:_BEARER_CACHE_MAX // 2]:
            _BEARER_CACHE.pop(k, None)
    _BEARER_CACHE[key] = (dict(ident), time.time() + _BEARER_TTL_S)
    return ident


def _verify_supabase_bearer_remote(token: str) -> dict:
    """Validate a raw Supabase access token against GoTrue and return the
    caller's identity. No database write — this is the shared primitive
    BOTH the engineer path (verify_supabase_user, below, which upserts a
    kryex.profiles row) and the admin path (admin_api.py's admin_auth, which
    must NOT create an engineer profile for an admin-only account) build on.
    Kept here, not duplicated, so the two paths can't drift apart on how a
    token is actually validated."""
    r = requests.get(
        f"{SUPABASE_URL}/auth/v1/user",
        headers={"apikey": ANON_KEY, "Authorization": f"Bearer {token}"},
        timeout=10,
    )
    if r.status_code != 200:
        raise HTTPException(401, "Invalid or expired session")
    u = r.json()
    # The sign-in session this token belongs to (GoTrue puts it in the token;
    # /auth/v1/user just confirmed the token is genuine). A refreshed token keeps
    # the same session_id; signing in again makes a new one. Settings > Account
    # uses it to sign a device out for real (see account_api.py).
    sid = ""
    try:
        import base64 as _b64, json as _json
        part = token.split(".")[1]
        sid = str(_json.loads(_b64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("session_id") or "")
    except Exception:
        pass
    # Whether the email is proven (a code / link was answered, or the sign-in provider vouched for it): an org
    # invite is only ever handed to an account that proved it owns the invited address (2026-11-15 audit).
    confirmed = bool(u.get("email_confirmed_at") or u.get("confirmed_at"))
    return {"user_id": u["id"], "email": u.get("email") or "", "session_id": sid, "email_confirmed": confirmed}


def _org_name_for_signup(email: str) -> str:
    """No org-name field exists at signup today -- this derives a reasonable
    default so a fresh org isn't just an opaque uuid in the console. Domain
    for a real company address, the email itself for a personal one (gmail,
    outlook, etc. aren't a company name); can be renamed later, this is just
    what a brand-new org is called on day one."""
    domain = email.split("@")[-1] if "@" in email else ""
    personal = {"gmail.com", "outlook.com", "hotmail.com", "yahoo.com",
                "icloud.com", "protonmail.com", "aol.com", "live.com"}
    if domain and domain.lower() not in personal:
        return domain
    return email or "New Organization"


def verify_supabase_user(authorization: str = Header(...), request: Request = None) -> dict:
    """FastAPI dependency: Authorization: Bearer <supabase access token>.
    Engineer-facing — this is the one that upserts kryex.profiles; the admin
    path in admin_api.py calls verify_supabase_bearer directly instead,
    precisely to avoid this side effect for admin-only accounts.

    Invite-gated for ORGANIZATIONS, not for individuals. A genuinely
    first-ever signup (no existing profiles row) resolves in one of three
    ways, checked in order:
      1. A pending ADMIN invite (a platform admin onboarded them as a new
         tenant's admin #0) -- joins that org as its admin.
      2. A pending MEMBER invite (an existing org admin invited them as a
         teammate) -- joins that org as an engineer.
      3. Neither -- an individual developer who downloaded kryex-desktop
         with no company/team behind them. Lands in policy.FREE_ORG, a
         single admin-managed org (see FREE_ORG's own docstring), as an
         ordinary engineer -- NOT rejected, and NOT given a brand-new org
         of their own the way the old pre-invite-only default did. Every
         real design-partner org stays exactly as invite-gated as before;
         this fallback is only ever consulted when tenancy.pending_invite()
         finds literally nothing.
    An existing profile is untouched here beyond the email refresh, exactly
    as before; org assignment only ever happens once, at first signup."""
    if not authorization.startswith("Bearer "):
        raise HTTPException(401, "Bearer token required")
    ident = verify_supabase_bearer(authorization[7:])
    user_id, email = ident["user_id"], ident["email"]
    # Blocked by Kryex Labs (the email): refused before a profile is even
    # created, so a deleted-and-blocked person signing up again with the same
    # email gets nothing. A blocked IP only withholds Kryex's free models
    # (app/free_access.py): the person's own model or key still works.
    from . import user_admin
    if user_admin.is_blocked(db, email):
        raise HTTPException(403, "This account has been blocked. Contact Kryex Labs if you think this is a mistake.")
    with db() as con:
        existing = con.run(
            "select 1 from kryex.profiles where user_id = :uid", uid=user_id)
        if not existing:
            from . import tenancy
            from . import policy as _policy
            invite = tenancy.pending_invite(con, email)
            if invite and not ident.get("email_confirmed", True):
                # An organization is waiting for this address, but this account hasn't proved it owns it: no profile
                # yet (joining the free plan now would lose the invite for good).
                raise HTTPException(403, "Confirm your email address first (open the code or link we sent you), then "
                                         "sign in again to join your organization.")
            if not invite:
                tenancy.join_org(con, user_id, email, _policy.FREE_ORG)
            elif invite["role"] == "admin":
                tenancy.join_org_as_admin(
                    con, user_id, email, invite["org_id"], invite["invited_by"])
            else:
                tenancy.join_org(con, user_id, email, invite["org_id"])
        else:
            con.run(
                """update kryex.profiles set email = :email where user_id = :uid""",
                uid=user_id, email=email)
        status = con.run(
            "select status from kryex.profiles where user_id = :uid", uid=user_id)[0][0]
    if status != "active":
        raise HTTPException(403, "Account suspended")
    return {"user_id": user_id, "email": email, "session_id": ident.get("session_id", "")}


# ── Licensing ─────────────────────────────────────────────────────────────────
def current_tier(con, user_id: str) -> str:
    rows = con.run(
        """select tier from kryex.entitlements
           where user_id = :uid
             and starts_at <= now()
             and (ends_at is null or ends_at > now())
           order by case tier when 'enterprise' then 3 when 'pro' then 2 else 1 end desc
           limit 1""",
        uid=user_id)
    return rows[0][0] if rows else DEFAULT_TIER

def issue_license(user_id: str, email: str, tier: str,
                  device_id: str = "", org_id: str = "", client: str = "") -> str:
    """Mint a license JWT.

    `client` = "web" for a verified Kryex web machine (app/web_client.py): signed like every other claim, and the
    gateway then accepts the licence only from the web machines' NAT.

    `device_id` and `org_id` are OPTIONAL and omitted from the token when empty.
    That is what makes this change safe to deploy: a client that does not send a
    device id gets exactly the token shape it got before, and license_user()
    only enforces binding on tokens that actually carry the claim. No flag day,
    no mass re-sign-in.

    `jti` is always present — it costs nothing and gives the audit trail a
    handle on an individual token.
    """
    now = datetime.now(timezone.utc)
    claims = {
        "iss": "kryex-cloud",
        "sub": user_id,
        "email": email,
        "tier": tier,
        "quota_class": QUOTA_CLASSES.get(tier, 0),
        # Real, always-present claim -- not a future placeholder. Everyone
        # gets true today (this endpoint is unreachable for a non-active
        # profile anyway -- verify_supabase_user already 403s before this
        # function is ever called), but the desktop agent loop checks this
        # EXACT field before running any turn, local model or not, so
        # flipping someone to false later (a lapsed subscription, an abuse
        # cutoff) takes effect with zero client-side changes -- only what
        # this line computes needs to change.
        "agentic_enabled": True,
        # Same idea as agentic_enabled, narrower scope: blocks only a user's
        # OWN configured model (own key/endpoint), not Kryex-managed models.
        # This is a static issuance-time snapshot (offline fallback only) --
        # gateway.license_user() re-reads the live value from
        # profiles.settings->'kryex_code' on every call, so an admin toggle
        # in the console takes effect immediately, not just on next reissue.
        "local_models_enabled": True,
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + timedelta(hours=LICENSE_TTL_HOURS),
    }
    if device_id:
        claims["device_id"] = device_id
    if org_id:
        claims["org_id"] = str(org_id)
    if client:
        claims["client"] = client
    return jwt.encode(claims, PRIV_KEY_PEM, algorithm="RS256", headers={"kid": LICENSE_KID})


def _register_device(con, user_id: str, device_id: str, meta: dict, ip: str) -> None:
    """Record (or refresh) the device a license was just issued to.

    Deliberately written HERE, at issuance — roughly once per day per device —
    and never on the request path. A last_seen_at update per API call would be a
    write on the hottest path in the system for information nobody needs at that
    resolution.

    Never raises: a bookkeeping failure must not stop someone signing in.
    Returns True when the device was new to this account (the row was inserted), else False.
    """
    if not device_id:
        return False
    try:
        rows = con.run(
            """insert into kryex.devices
                   (user_id, device_id, label, platform, app_version, last_ip)
               values (:uid, :did, :label, :plat, :ver, :ip)
               on conflict (user_id, device_id) do update
                   set last_seen_at = now(),
                       last_ip      = excluded.last_ip,
                       label        = case when excluded.label <> ''
                                           then excluded.label
                                           else kryex.devices.label end,
                       app_version  = case when excluded.app_version <> ''
                                           then excluded.app_version
                                           else kryex.devices.app_version end
               returning (xmax = 0)""",
            uid=user_id, did=device_id,
            label=str(meta.get("label") or "")[:120],
            plat=str(meta.get("platform") or "")[:60],
            ver=str(meta.get("app_version") or "")[:40],
            ip=(ip or "")[:64])
        return bool(rows and rows[0][0])       # True only when this call created the row: a device new to this account
    except Exception:
        return False


# ── Endpoints ────────────────────────────────────────────────────────────────
@app.get("/health")
def health():
    # Proves the database answers without publishing how many accounts Kryex has (2026-11-15 audit).
    with db() as con:
        con.run("select 1")
    return {"ok": True, "service": "kryex-cloud"}


@app.get("/license/public-key")
def public_key():
    """The current signing key (`pem`, `kid`) plus every key still accepted
    (`keys`), so clients can verify licenses and pin keys by id."""
    return {"alg": "RS256", "pem": PUB_KEY_PEM, "kid": LICENSE_KID,
            "keys": [{"kid": k, "pem": p} for k, p in license_verification_keys()]}


class SignupRequestBody(BaseModel):
    email: str
    # Optional now: /auth/login's redesigned signup flow (email -> verify
    # code -> THEN choose a password -> confirm) doesn't have a password
    # yet at account-creation time. When omitted, a random one is generated
    # here -- Supabase's admin API requires SOME password to create the
    # auth.users row, but it's never shown to or usable by anyone: the real
    # password the user picks is set afterward via a direct, Supabase-
    # authenticated PUT /auth/v1/user call once they're verified and signed
    # in (their own access_token from the OTP verify authorizes that call —
    # this endpoint is never involved in setting the REAL password at all).
    # A caller that still passes a password up front (kept for backward
    # compatibility) works exactly as before.
    password: str = ""
    # Cloudflare Turnstile token from the sign-up page (app/turnstile.py); required once the keys are set.
    turnstile_token: str = ""


# ── Signup OTP cache ─────────────────────────────────────────────────────────
# kryex.pending_signup_otp: email -> {otp, created_at}. Needed because
# Supabase's admin generate_link (below) can only be called ONCE per
# unconfirmed signup -- confirmed live: a second call for the same still-
# unconfirmed email returns 422, and Supabase's own /auth/v1/resend doesn't
# hand the code back to us (it would send it through Supabase's own mailer,
# the exact unreliable path this whole flow exists to avoid). So a "resend"
# is really "re-send the SAME code we already generated" -- this cache is
# what makes that possible without a second, rejected, generate_link call.
#
# A REAL table, not an in-memory dict -- confirmed live this was the exact
# same bug as auth_pages.py's _oauth_store: a Railway redeploy (which
# happens on every push) wipes an in-memory dict outright regardless of
# TTL, and this cache lives for up to an hour, comfortably long enough to
# get caught by one. TTL kept comfortably under Supabase's own default
# email-OTP expiry (1h) so this cache never claims a code is valid that
# Supabase would already have expired.
_SIGNUP_OTP_TTL_MIN = 55


def _gc_signup_otp() -> None:
    with db() as con:
        con.run(f"delete from kryex.pending_signup_otp "
                f"where created_at < now() - interval '{_SIGNUP_OTP_TTL_MIN} minutes'")


# Abuse guard for the public sign-up endpoints: each request creates a
# Supabase account and/or sends an email, so without a limit anyone could
# mass-create accounts or flood an inbox. In-memory sliding windows are
# enough because Kryex Cloud runs as a single instance; limits are generous
# so real people never notice them.
_SIGNUP_LIMITS = {"email": (5, 3600), "ip": (30, 3600)}   # (max requests, window seconds)
_signup_hits: dict = {}
_signup_hits_lock = __import__("threading").Lock()
_EMAIL_RE = __import__("re").compile(r"^[^@\s]+@[^@\s]+\.[^@\s.]+$")   # one @, a dot in the domain, no spaces
# Domains nobody may self-sign-up with: Kryex's own corporate domain (staff come in by invite). Comma-separated override.
_RESERVED_SIGNUP_DOMAINS = {d.strip().lower() for d in os.environ.get("KRYEX_RESERVED_SIGNUP_DOMAINS", "kryexlabs.com").split(",") if d.strip()}
# Throwaway domains an abuser used to self-confirm junk accounts (2026-11-01: fldubai.com). Signup refused; editable here.
_BLOCKED_SIGNUP_DOMAINS = {d.strip().lower() for d in os.environ.get("KRYEX_BLOCKED_SIGNUP_DOMAINS", "fldubai.com").split(",") if d.strip()}
# Common disposable / temp-mail domains (app/disposable_domains.txt), merged with the abuse list above. Loaded once; a
# missing or unreadable file just means an empty set (the other guards still apply). KRYEX_DISPOSABLE_BLOCK=0 turns it off.
def _load_disposable_domains() -> set:
    if os.environ.get("KRYEX_DISPOSABLE_BLOCK", "1").strip() == "0":
        return set()
    try:
        with open(os.path.join(os.path.dirname(__file__), "disposable_domains.txt"), encoding="utf-8") as f:
            return {ln.strip().lower() for ln in f if ln.strip() and not ln.startswith("#")}
    except Exception:
        return set()
_BLOCKED_SIGNUP_DOMAINS |= _load_disposable_domains()


def _client_ip(request) -> str:
    if request is None:            # called directly (scripts/tests), not over HTTP
        return "direct"
    from .client_ip import client_ip as _real_ip      # the LAST X-Forwarded-For hop: the one Cloud Run appended
    return _real_ip(request) or "unknown"


def _signup_rate_check(request: Request, email: str) -> None:
    now = time.time()
    keys = [("email", email), ("ip", _client_ip(request))]
    with _signup_hits_lock:
        for kind, val in keys:
            limit, window = _SIGNUP_LIMITS[kind]
            hits = [t for t in _signup_hits.get((kind, val), []) if now - t < window]
            _signup_hits[(kind, val)] = hits
            if len(hits) >= limit:
                raise HTTPException(429, "Too many sign-up attempts. Please wait a while and try again.")
        for kind, val in keys:
            _signup_hits[(kind, val)].append(now)
        if len(_signup_hits) > 50_000:      # keep memory bounded
            for k in [k for k, v in _signup_hits.items() if not v or now - v[-1] > 3600]:
                _signup_hits.pop(k, None)


@app.post("/signup/request")
def signup_request(body: SignupRequestBody, request: Request = None):
    """Creates a Supabase account and emails a verification CODE (not a
    clickable link) -- routed the same reliable way every invite/reset email
    in this codebase already is, NOT Supabase's own /auth/v1/signup, which
    the desktop app (kryex_account.py's signup()) used to call directly.

    LIVE INCIDENT, confirmed live, not a hypothetical: /auth/v1/signup
    triggers Supabase's OWN built-in confirmation email via Supabase's own
    mailer -- the exact mailer already documented elsewhere in this
    codebase (admin_api.py's _find_or_invite_supabase_user) to have a very
    low, easy-to-exhaust rate limit. Observed directly against two real
    signups this session: one delivered, one did not, both with
    confirmation_sent_at genuinely set on Supabase's side -- the
    intermittent-not-always-broken shape is the signature of a rate limit,
    not evidence it's fine.

    Why a CODE, not the confirmation LINK this used to send: a real user
    report, traced live -- they clicked the link, the page never visibly
    finished redirecting so they closed the tab, then couldn't sign in
    ("Invalid login credentials" -- Supabase's own generic message for BOTH
    a wrong password and a not-yet-confirmed email, indistinguishable from
    the error text alone). A 6-8 digit code typed straight into the desktop
    app removes the browser hop entirely: no redirect to get wrong, no
    Supabase dashboard allowlist to misconfigure, no separate "now go sign
    in" step -- verifying the code IS the sign-in (see /signup/verify-otp's
    equivalent in kryex_account.py, which calls Supabase's own
    /auth/v1/verify and gets a real session back directly).

    /auth/v1/admin/generate_link (type="signup") is what makes this
    possible without depending on Supabase's own mailer at all: it returns
    the real `email_otp` for this signup SYNCHRONOUSLY, creating the
    account in the same call -- this app's own proven Vercel-relayed sender
    (the same one every admin invite and password reset already uses)
    emails just that code."""
    email = body.email.strip().lower()
    ip = _client_ip(request)
    # A malformed address, or one aimed at Kryex's own corporate domain (nobody self-signs-up as deepak@kryexlabs.com --
    # staff are provisioned by invite), is an attack, not a mistake. Refuse it AND feed it to the network guard so a
    # flood of them auto-blocks the whole network (app/free_guard.py). Real people never hit this.
    from . import free_guard as _free_guard
    real_ip = ip not in ("direct", "unknown", "")      # a genuine client IP (not an internal/script call)
    def _reject_signup(code, msg):
        if real_ip:
            try:
                _free_guard.note_refused(db, ip)
            except Exception:
                pass
        raise HTTPException(code, msg)
    if not email or not _EMAIL_RE.match(email):
        _reject_signup(422, "valid email required")
    domain = email.rsplit("@", 1)[1]
    if domain in _RESERVED_SIGNUP_DOMAINS:
        _reject_signup(403, "This email domain is managed by Kryex Labs. Ask your administrator for access.")
    if domain in _BLOCKED_SIGNUP_DOMAINS:
        _reject_signup(403, "This email domain can't be used to sign up for Kryex. If you think this is a mistake, email support@kryexlabs.com.")
    # One shared per-IP limit across every instance (also covers sign-in starts): a flood here is paced and, sustained,
    # auto-blocks the network. Legit people signing up once are nowhere near it.
    if real_ip:
        with db() as con:
            _free_guard.check_signin(con, ip)
    _signup_rate_check(request, email)
    # A real person on the sign-up page passes Cloudflare Turnstile; a script doesn't (app/turnstile.py, off until the
    # keys are set). Older Kryex Code versions' built-in sign-up form can't show it: they're sent to the browser page.
    from . import turnstile as _turnstile
    if _turnstile.enabled():
        ok, why = _turnstile.verify(body.turnstile_token, ip if real_ip else "")
        if not ok:
            if not body.turnstile_token:
                _reject_signup(403, "To create your account, click Sign in in Kryex Code and choose Sign up: the "
                                    "sign-up page opens in your browser.")
            _reject_signup(403, "The security check didn't pass. Please try again on the sign-up page.")
    if body.password and len(body.password) < 8:
        raise HTTPException(422, "password must be at least 8 characters")
    password = body.password or secrets.token_urlsafe(24)
    from .admin_api import _supabase_admin_headers, _send_invite_email
    r = requests.post(
        f"{SUPABASE_URL}/auth/v1/admin/generate_link",
        headers=_supabase_admin_headers(),
        json={"type": "signup", "email": email, "password": password},
        timeout=10)
    if r.status_code not in (200, 201):
        # The provider's own words stay in the log: echoed back they told anyone which emails already have accounts.
        logging.getLogger("kryex.signup").warning("signup: generate_link refused (%s): %s", r.status_code, r.text[:300])
        raise HTTPException(502, "We couldn't create the account right now. If you already have one, sign in instead "
                                 "(or use Forgot password); otherwise try again in a minute.")
    resp = r.json()
    if (resp.get("email") or "").strip().lower() != email:
        raise HTTPException(502, "Supabase's response did not match the requested email")
    otp = resp.get("email_otp") or ""
    if not otp:
        raise HTTPException(502, "Supabase did not return a verification code")
    _gc_signup_otp()
    with db() as con:
        con.run("insert into kryex.pending_signup_otp(email, otp) values (:e, :o) "
                "on conflict (email) do update set otp = :o, created_at = now()",
                e=email, o=otp)
    # Sent before returning, same ordering principle as every other invite
    # in this codebase: a failed send must fail the whole request, not
    # leave a real account behind that nobody can actually confirm.
    _send_invite_email(email, otp, "Kryex Labs", kind="confirm_signup_otp")
    return {"ok": True}


class ResendOtpBody(BaseModel):
    email: str


@app.post("/signup/resend-otp")
def signup_resend_otp(body: ResendOtpBody, request: Request = None):
    """Re-sends the SAME code from the cache above -- deliberately not a
    fresh generate_link call (see the cache's docstring for why that's
    rejected outright by Supabase for a still-unconfirmed user)."""
    email = body.email.strip().lower()
    _signup_rate_check(request, email)
    _gc_signup_otp()
    with db() as con:
        row = con.run("select otp from kryex.pending_signup_otp where email = :e", e=email)
    if not row:
        raise HTTPException(404, "No pending signup for this email — please sign up again.")
    from .admin_api import _send_invite_email
    _send_invite_email(email, row[0][0], "Kryex Labs", kind="confirm_signup_otp")
    return {"ok": True}


class ExchangeBody(BaseModel):
    """What Kryex Code sends. A client that doesn't send Kryex Code's device id and app_version is refused
    (app/free_access.py, "Kryex Code only")."""
    device_id: str = ""
    label: str = ""
    platform: str = ""
    app_version: str = ""


@app.post("/license/exchange")
def license_exchange(body: ExchangeBody | None = None,
                     request: Request = None,
                     user: dict = Depends(verify_supabase_user)):
    b = body or ExchangeBody()
    device_id = (b.device_id or "").strip()[:128]
    from .client_ip import client_ip as _real_ip
    ip = _real_ip(request)
    with db() as con:
        tier = current_tier(con, user["user_id"])
        org_id = ""
        try:
            r = con.run("select org_id from kryex.profiles where user_id = :uid",
                        uid=user["user_id"])
            org_id = str(r[0][0]) if r and r[0][0] else ""
        except Exception:
            pass
        # Kryex accounts work in Kryex Code only: a proxy or script that doesn't present itself as Kryex Code gets no
        # licence at all (app/free_access.py).
        from . import free_access as _free_access, free_guard as _free_guard, web_client as _web_client
        # Kryex on the web (app/web_client.py): a person's cloud machine signs in through our shared NAT, so every
        # network rule below judges the network of the person's browser instead; the licence says "web" and works
        # only from the NAT. A web credential from anywhere else, or anything else from the NAT: 403.
        web_ip = _web_client.exchange_ip(con, user, device_id, b.app_version, ip)
        if web_ip:
            ip = web_ip
        _free_guard.check_signin(con, ip)         # one network flooding sign-ins: 429 for a few minutes
        # A verified web machine is recorded as "web", never with its credential.
        b.app_version = _free_access.refuse_other_client(con, user, device_id, b.app_version, ip, org_id)
        # Signed out of this device (Settings > Account): the ended session can't
        # quietly get a new license -- only signing in again (a new session) can.
        sid = str(user.get("session_id") or "")
        # "Require SSO" (app/sso.py): only sessions created through the
        # organization's single sign-on get a licence (org admins excepted).
        from . import sso as _sso
        _sso_msg = _sso.sso_gate(con, user["user_id"], sid)
        if _sso_msg:
            raise HTTPException(403, _sso_msg)
        if device_id:
            try:
                so = con.run("""select signed_out_session from kryex.devices
                                 where user_id = :uid and device_id = :did""",
                             uid=user["user_id"], did=device_id)
            except Exception:
                so = []
            if so and so[0][0] and (not sid or sid == so[0][0]):
                raise HTTPException(401, "This device was signed out of your Kryex account. Sign in again to continue.")
        # Kryex's free plan decides the free models (never the account) at an account's first sign-in, before this
        # computer is registered to it (app/free_access.py). The sign-in itself always goes through.
        # One first sign-in decided at a time, across every instance: otherwise ten new accounts signing in at the same
        # moment each see "no other account on this computer / network yet" and all keep the free models. The lock is
        # held only until this computer is recorded (the connection writes straight away), and only for an account's
        # first sign-in, which is rare.
        _first = not con.run("select 1 from kryex.devices where user_id = cast(:u as uuid) limit 1", u=user["user_id"])
        if _first:
            _free_access.prefetch_domain_age(con, user.get("email") or "")     # network lookup BEFORE the lock
            con.run("select pg_advisory_lock(hashtext('kryex:first-sign-in'))")
        try:
            _free_access.on_first_sign_in(con, user, device_id, ip, org_id)
            is_new_device = _register_device(con, user["user_id"], device_id, b.model_dump(), ip)
        finally:
            if _first:
                try:
                    con.run("select pg_advisory_unlock(hashtext('kryex:first-sign-in'))")
                except Exception:
                    pass
        if device_id:
            try:
                con.run("""update kryex.devices
                              set session_id = nullif(:sid, ''), signed_out_at = null, signed_out_session = null
                            where user_id = :uid and device_id = :did""",
                        sid=sid, uid=user["user_id"], did=device_id)
            except Exception:
                pass
        # A device that was revoked must not simply re-arm itself by signing in
        # again -- otherwise "revoke" means "log out once", which is not a
        # security control. Clearing it is an explicit admin action.
        try:
            rv = con.run("""select revoked_at from kryex.devices
                             where user_id = :uid and device_id = :did""",
                         uid=user["user_id"], did=device_id) if device_id else []
            if rv and rv[0][0] is not None:
                # This IS an audit-worthy event, not just a 403 the caller
                # sees and forgets: someone is attempting to use a device an
                # admin explicitly cut off. See app/anomaly.py's
                # revoked_device_retry() detector, which surfaces this to the
                # console the moment it happens.
                try:
                    from . import policy as _policy
                    _policy.audit_event(
                        con, "user", user["email"], "auth.token_issued.blocked",
                        {"device_id": device_id, "ip": ip}, org_id=org_id or _policy.DEFAULT_ORG)
                except Exception:
                    pass
                raise HTTPException(403, "This device's access has been revoked "
                                         "by an administrator.")
        except HTTPException:
            raise
        except Exception:
            pass
        # Every successful sign-in, logged. Nothing consumed this before now
        # (_register_device only upserts kryex.devices' CURRENT snapshot, so
        # the last_seen_at/last_ip of a PRIOR sign-in is overwritten and lost)
        # -- meaning there was no history to detect anything FROM. This one
        # append-only event is what makes every detector in app/anomaly.py
        # possible: concurrent devices, IP churn, and new-device bursts all
        # need to see the sequence of sign-ins, not just the latest one.
        try:
            from . import policy as _policy
            _policy.audit_event(
                con, "user", user["email"], "auth.token_issued",
                {"device_id": device_id, "ip": ip, "label": b.label},
                org_id=org_id or _policy.DEFAULT_ORG)
        except Exception:
            pass
        # Welcome (first ever sign-in) and new-device alert. Scheduled on a background thread and wrapped so that
        # nothing here can change what this sign-in returns. See app/notify.py.
        try:
            from . import notify as _notify
            _notify.on_sign_in(con, user["user_id"], user["email"], device_id, b.model_dump(), ip, is_new_device)
        except Exception:
            pass
    return {
        "license": issue_license(user["user_id"], user["email"], tier,
                                 device_id=device_id, org_id=org_id, client="web" if web_ip else ""),
        "tier": tier,
        "expires_in_hours": LICENSE_TTL_HOURS,
        "device_id": device_id,
    }


@app.post("/v1/web/chat-signin")
async def web_chat_signin(request: Request, user: dict = Depends(verify_supabase_user)):
    """Kryex on the web, Chat: the person signed in in their browser and no machine starts (Chat runs on Kryex Cloud,
    app/chat). Until now a person's first sign-in ran inside their machine's /license/exchange; with no machine, the
    broker calls this instead, with the person's own Supabase session (Authorization: verify_supabase_user creates the
    account exactly as for any first sign-in: invites, the free plan, blocked emails) and its signature over the
    device id (X-Kryex-Broker: only the broker holds that key). The same sign-in steps then run, in the same order, for
    the browser's network as reported by the broker (web presence): network block, the sign-in flood guard, Require
    SSO, a device signed out of this session, the free plan's first-sign-in decision, the device record, a revoked
    device, the audit event the anomaly detectors read, and the welcome / new-device emails. No licence is issued."""
    from starlette.concurrency import run_in_threadpool
    from .web_github import broker_user
    b = await broker_user(request)
    if b["user_id"] != user["user_id"]:
        raise HTTPException(403, "This sign-in doesn't match the signed-in person.")
    device_id = str(b["device_id"] or "").strip()[:128]
    if not device_id:
        raise HTTPException(400, "device_id is required")

    def _run() -> dict:
        from . import free_access as _free_access, free_guard as _free_guard, web_client as _web_client
        from . import user_admin as _user_admin, sso as _sso, policy as _policy
        uid, email = user["user_id"], user.get("email") or ""
        with db() as con:
            r = con.run("select org_id from kryex.profiles where user_id = :uid", uid=uid)
            org_id = str(r[0][0]) if r and r[0][0] else ""
            ip, age = _web_client.presence(con, uid, device_id)
            if not ip or age > _web_client.EXCHANGE_WINDOW_S:
                raise HTTPException(403, "Open app.kryexlabs.com in your browser to sign in.")
            if _user_admin.network_blocked(db, ip):
                raise HTTPException(403, _web_client.NETWORK_BLOCKED)
            _free_guard.check_signin(con, ip)
            sid = str(user.get("session_id") or "")
            msg = _sso.sso_gate(con, uid, sid)
            if msg:
                raise HTTPException(403, msg)
            so = con.run("select signed_out_session from kryex.devices where user_id = :uid and device_id = :did",
                         uid=uid, did=device_id)
            if so and so[0][0] and (not sid or sid == so[0][0]):
                raise HTTPException(401, "This device was signed out of your Kryex account. Sign in again to continue.")
            meta = {"label": "Kryex on the web", "platform": "web", "app_version": "web"}
            first = not con.run("select 1 from kryex.devices where user_id = cast(:u as uuid) limit 1", u=uid)
            if first:
                _free_access.prefetch_domain_age(con, email)
                con.run("select pg_advisory_lock(hashtext('kryex:first-sign-in'))")
            try:
                _free_access.on_first_sign_in(con, user, device_id, ip, org_id)
                is_new_device = _register_device(con, uid, device_id, meta, ip)
            finally:
                if first:
                    try:
                        con.run("select pg_advisory_unlock(hashtext('kryex:first-sign-in'))")
                    except Exception:
                        pass
            con.run("""update kryex.devices set session_id = nullif(:sid, ''), signed_out_at = null,
                              signed_out_session = null
                        where user_id = :uid and device_id = :did""", sid=sid, uid=uid, did=device_id)
            rv = con.run("select revoked_at from kryex.devices where user_id = :uid and device_id = :did",
                         uid=uid, did=device_id)
            if rv and rv[0][0] is not None:
                try:
                    _policy.audit_event(con, "user", email, "auth.token_issued.blocked",
                                        {"device_id": device_id, "ip": ip, "client": "web_chat"},
                                        org_id=org_id or _policy.DEFAULT_ORG)
                except Exception:
                    pass
                raise HTTPException(403, "This device's access has been revoked by an administrator.")
            try:
                _policy.audit_event(con, "user", email, "auth.token_issued",
                                    {"device_id": device_id, "ip": ip, "label": meta["label"], "client": "web_chat"},
                                    org_id=org_id or _policy.DEFAULT_ORG)
            except Exception:
                pass
            try:
                from . import notify as _notify
                _notify.on_sign_in(con, uid, email, device_id, meta, ip, is_new_device)
            except Exception:
                pass
        return {"ok": True, "new_device": bool(is_new_device)}

    return await run_in_threadpool(_run)


@app.get("/license/status")
def license_status(request: Request):
    """Lightweight LIVE re-check of the kill-switch claim, for the desktop
    agent loop to poll periodically during a session without paying for a
    full /license/exchange (which also re-registers the device, re-runs
    anomaly audit logging, etc. -- unnecessary overhead for "am I still
    allowed to run this turn").

    Deliberately reuses gateway.py's license_user() rather than duplicating
    its JWT-decode + live-status + device-revocation logic a second time --
    one enforcement path, not two that could quietly drift apart. Imported
    locally (not at module load) because gateway.py imports from this
    module; a top-level import here would be circular."""
    from .gateway import license_user
    # license_user() itself already raises 403/401 for a suspended profile
    # or a revoked device before returning -- reaching the line below means
    # that already passed, so there is nothing left to re-check here.
    user = license_user(request, request.headers.get("authorization") or request.headers.get("Authorization") or "")
    return {
        "ok": True,
        "agentic_enabled": bool(user.get("agentic_enabled", True)),
        "local_models_enabled": bool(user.get("local_models_enabled", True)),
        "tier": user.get("tier", DEFAULT_TIER),
    }


# ── License tamper alerts ────────────────────────────────────────────────────
# The desktop verifies the license signature locally (kryex_license.py). When
# a stored license fails that check (edited, forged, or signed by a key the
# org didn't pin) it reports here. Each report becomes an append-only audit
# event in the user's org, shows on the console's Security page, and emails
# the org's active admins. Authenticated with the Supabase session, not the
# license, because the license is the thing that failed.
TAMPER_KINDS = {
    "license_signature_invalid": "The license stored on the device failed its signature check",
    "license_expiry_edited": "The license expiry stored on the device was edited",
    "license_rejected_at_sign_in": "The device refused a license that wasn't signed by a trusted key",
}
_TAMPER_DAILY_LIMIT = 20


class TamperBody(BaseModel):
    kind: str
    detail: str = ""
    kid: str = ""
    device_id: str = ""
    app_version: str = ""
    observed_at: int = 0


@app.post("/license/tamper")
def license_tamper(body: TamperBody, request: Request = None,
                   authorization: str = Header(...)):
    if not authorization.lower().startswith("bearer "):
        raise HTTPException(401, "Missing bearer token")
    user = verify_supabase_bearer(authorization[7:])
    if body.kind not in TAMPER_KINDS:
        raise HTTPException(422, "Unknown report kind")
    from .client_ip import client_ip as _real_ip
    ip = _real_ip(request)
    payload = {"reason": body.kind, "summary": TAMPER_KINDS[body.kind],
               "detail": (body.detail or "")[:200], "kid": (body.kid or "")[:32],
               "device_id": (body.device_id or "")[:128], "app_version": (body.app_version or "")[:32],
               "observed_at": int(body.observed_at or 0), "ip": ip}
    from . import policy as _policy
    with db() as con:
        r = con.run("select org_id::text from kryex.profiles where user_id = :u",
                    u=user["user_id"])
        org_id = (r[0][0] if r and r[0][0] else "") or _policy.DEFAULT_ORG
        n = con.run("""select count(*) from kryex.audit_events
                        where kind = 'license.tamper_detected' and actor_id = :a
                          and ts > now() - interval '24 hours'""", a=user["email"])[0][0]
        if n >= _TAMPER_DAILY_LIMIT:
            return {"ok": True, "recorded": False}
        _policy.audit_event(con, "user", user["email"], "license.tamper_detected",
                            payload, org_id=org_id)
        try:
            from . import notify as _notify
            day = time.strftime("%Y-%m-%d", time.gmtime())
            for addr in _notify.admins_of(con, org_id):
                _notify.send_async("license_tamper", addr, {
                    "user_email": user["email"], "summary": TAMPER_KINDS[body.kind],
                    "device_label": payload["device_id"][:12], "app_version": payload["app_version"],
                }, ref=f"tamper-{user['user_id']}-{payload['device_id'][:40]}-{body.kind}-{day}")
        except Exception:
            pass
    return {"ok": True, "recorded": True}


class RedeemBody(BaseModel):
    code: str


@app.post("/coupons/redeem")
def redeem(body: RedeemBody, user: dict = Depends(verify_supabase_user)):
    code = body.code.strip().upper()
    with db() as con:
        from . import free_guard as _free_guard
        _free_guard.check_coupon(con, user["user_id"])     # guessing codes: 10 tries an hour per account
        # One coupon per account, period — without this, a single person
        # just redeems every code they can get their hands on from the
        # same account instead of "sharing" one, which defeats the entire
        # point of a per-person allowance. (Someone determined to create
        # throwaway accounts can still work around this — that needs real
        # identity verification, out of scope here — but this closes the
        # trivial "same account, N different codes" loophole completely.)
        prior = con.run(
            "select code from kryex.coupons where redeemed_by = :uid limit 1",
            uid=user["user_id"])
        if prior:
            raise HTTPException(
                409, f"This account already redeemed a coupon ({prior[0][0]}) — "
                     "one coupon per account.")
        rows = con.run(
            "select entitlement_template, redeemed_by from kryex.coupons where code = :c",
            c=code)
        if not rows:
            raise HTTPException(404, "Unknown coupon code")
        template_name, redeemed_by = rows[0]
        if redeemed_by is not None:
            raise HTTPException(409, "Coupon already redeemed")
        template = ENTITLEMENT_TEMPLATES.get(template_name)
        if not template:
            raise HTTPException(500, f"Coupon has unknown template '{template_name}'")
        # Atomic claim: only succeeds if still unredeemed AND this account
        # hasn't claimed one in the meantime (closes the race between the
        # check above and this write, e.g. two tabs submitting at once).
        claimed = con.run(
            """update kryex.coupons set redeemed_by = :uid, redeemed_at = now()
               where code = :c and redeemed_by is null
                 and not exists (select 1 from kryex.coupons where redeemed_by = :uid)
               returning code""",
            uid=user["user_id"], c=code)
        if not claimed:
            raise HTTPException(409, "Coupon already redeemed, or this account already has one")
        con.run(
            """insert into kryex.entitlements(user_id, tier, source, ends_at)
               values (:uid, :tier, 'coupon', now() + make_interval(days => :days))""",
            uid=user["user_id"], tier=template["tier"], days=template["days"])
        tier = current_tier(con, user["user_id"])
    try:
        from datetime import datetime as _dt, timedelta as _td, timezone as _tz
        from . import notify as _notify
        _notify.plan_changed(user["email"], template["tier"],
                             (_dt.now(_tz.utc) + _td(days=template["days"])).strftime("%Y-%m-%d"), "coupon")
    except Exception:
        pass
    return {
        "redeemed": code,
        "tier": tier,
        "license": issue_license(user["user_id"], user["email"], tier),
    }


# ── Sub-routers (import late: they import db/keys from this module) ──────────
from . import gateway as _gateway          # noqa: E402
from . import voice_gateway as _voice      # noqa: E402
from . import admin_api as _admin          # noqa: E402
from . import org_api as _org              # noqa: E402
from . import platform_api as _platform    # noqa: E402
from . import auth_pages as _auth_pages    # noqa: E402
from . import feedback_api as _feedback    # noqa: E402
from . import ratings_api as _ratings      # noqa: E402  session ratings (migration 068)
from . import oauth_broker as _oauth_broker  # noqa: E402
from . import connectors as _connectors      # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402

app.include_router(_gateway.router)
app.include_router(_voice.router)
app.include_router(_admin.router)
from . import org_agent as _org_agent  # noqa: E402
app.include_router(_org_agent.router)   # org instructions + skills (migration 050)
app.include_router(_org_agent.member_router)   # desktop: skill usage + suggestions (migration 051)
app.include_router(_org.router)
app.include_router(_platform.router)
app.include_router(_feedback.user_router)
app.include_router(_feedback.platform_router)
app.include_router(_ratings.user_router)
from . import google_mcp as _google_mcp    # noqa: E402  Gmail / Drive / Calendar / Contacts MCP servers (migration 069)
app.include_router(_google_mcp.router)
app.include_router(_ratings.platform_router)
app.include_router(_auth_pages.router)
from . import sso as _sso_mod              # noqa: E402
app.include_router(_sso_mod.router)
from . import console_auth as _console_auth  # noqa: E402
_console_auth.register_mfa_routes(_console_auth.router, "/admin", _admin.admin_auth)
_console_auth.register_mfa_routes(_console_auth.router, "/platform", _platform.platform_admin_auth)
app.include_router(_console_auth.router)
app.include_router(_oauth_broker.router)
app.include_router(_connectors.router)
from . import personal_mcp as _personal_mcp  # noqa: E402
app.include_router(_personal_mcp.router)   # personal MCP servers, individual edition (migration 073)
from . import connection_signin as _connection_signin  # noqa: E402
app.include_router(_connection_signin.router)
from . import inbox_api as _inbox  # noqa: E402
app.include_router(_inbox.router)
from . import account_api as _account  # noqa: E402
app.include_router(_account.router)
from . import my_requests_api as _my_requests  # noqa: E402
app.include_router(_my_requests.router)
from . import insights_api as _insights  # noqa: E402
app.include_router(_insights.router)   # /admin/insights: who uses which model, how much
from . import own_key_usage as _own_key_usage  # noqa: E402
app.include_router(_own_key_usage.router)   # /v1/usage/own-key: own-key call metadata (migration 057)
from . import org_search as _org_search  # noqa: E402
app.include_router(_org_search.router)        # /v1/search: web search with the org's key
app.include_router(_org_search.admin_router)  # /admin/web-search
from . import artifacts as _artifacts  # noqa: E402
app.include_router(_artifacts.member_router)  # /v1/artifacts: Kryex Code shares an artifact (migration 062)
app.include_router(_artifacts.public_router)  # /v1/shared/{token}: the artifact viewer page
app.include_router(_artifacts.router)         # /admin/artifacts: shares + sharing policy
from . import session_shares as _session_shares  # noqa: E402
app.include_router(_session_shares.router)     # /v1/sessions: Kryex Code shares a session with people (migration 070)
from . import edge_guard as _edge_guard  # noqa: E402
app.include_router(_edge_guard.router)        # /v1/edge/guard: kryexlabs.com checks its public API calls here
from . import checkins as _checkins  # noqa: E402
app.include_router(_checkins.router)          # /checkin/{token}: "What are you building with Kryex Code?" (migration 085)
from . import web_client as _web_client  # noqa: E402
app.include_router(_web_client.router)        # /web/presence: kryex-web reports the person's browser (migration 079)
from . import web_github as _web_github  # noqa: E402
app.include_router(_web_github.router)        # /web/github/repos, /web/git/github/...: GitHub for web machines (no token on the machine)
from . import web_desktop as _web_desktop  # noqa: E402
app.include_router(_web_desktop.router)       # /v1/web/desktop-token, /web/sessions/summary, /v1/web/sessions: cloud sessions in the desktop app
from .chat import api as _chat_api  # noqa: E402
app.include_router(_chat_api.router)          # /v1/chat/*: Kryex Chat v2, chats without a machine (migration 091)
from . import careers as _careers  # noqa: E402
app.include_router(_careers.router)            # /v1/careers/applications: kryexlabs.com/careers stores applications (migration 084)
app.include_router(_careers.platform_router)   # /platform/careers/*: Kryex Labs staff read them (Kryex Admin > Applicants)
from . import own_models_report as _own_models_report  # noqa: E402
app.include_router(_own_models_report.platform_router)  # /platform/own-models: Kryex Admin > Own models (staff)

from . import background as _background  # noqa: E402
# /internal/tasks/notify + /internal/jobs/<name>: Cloud Tasks / Cloud Scheduler on Cloud Run
# (KRYEX_BG_MODE=cloud). 404 everywhere else.
app.include_router(_background.router)

from . import connector_health as _connector_health  # noqa: E402
# Automatic connector checks: a daemon thread, only on Railway (or with
# KRYEX_CONNECTOR_HEALTH=1); one worker at a time via an advisory lock.
_connector_health.start()

from . import signups as _signups  # noqa: E402
# Staff email for every new account: same rules (Railway only, or
# KRYEX_SIGNUP_NOTIFY=1; one worker at a time).
_signups.start()

from . import crypto_vault as _crypto_vault  # noqa: E402
# Every stored secret encrypted: converts any plaintext connection credential
# or model key left from before (and re-wraps org keys after a master-key
# rotation). Background, idempotent, one worker at a time; only where the
# master key is set.
_crypto_vault.start()

# Tamper-evident audit log: seal new events into each org's hash chain (app/audit_seal.py).
# Self-hosted: a background thread every few seconds. Cloud: Cloud Scheduler calls the
# audit-seal job every minute, and every read of the log seals first.
from . import audit_seal as _audit_seal  # noqa: E402
_audit_seal.start()

# Public status page (kryexlabs.com/status; migration 080): components, incidents, subscribers, and the
# 5-minute probe (a thread here, or Cloud Scheduler's status-probe job in cloud mode).
from . import status_page as _status_page  # noqa: E402
app.include_router(_status_page.router)
app.include_router(_status_page.platform_router)
_status_page.start()

# What the providers billed (Anthropic's cost report), hourly; see app/provider_costs.py.
from . import provider_costs as _provider_costs  # noqa: E402
_provider_costs.start()

# Load the block list (banned emails, blocked / fully-blocked IPs) into memory at startup, so a cold instance never
# serves an empty cache and lets an attacker's blocked IP through under flood (app/user_admin.py).
from . import user_admin as _user_admin_boot  # noqa: E402
_user_admin_boot.warm_cache(db)
# Cloud / hosting networks (free models aren't given out there; app/hosting_networks.py): downloaded in the background.
if os.environ.get("KRYEX_HOSTING_NETWORKS", "1") != "0":
    from . import hosting_networks as _hosting_networks  # noqa: E402
    _hosting_networks.warm()


@app.exception_handler(_crypto_vault.VaultError)
async def _vault_error(request, exc):
    # A secret couldn't be encrypted or opened (no master key, or a key that
    # doesn't match): a clear answer, never a stack trace and never plaintext.
    from fastapi.responses import JSONResponse
    return JSONResponse(status_code=500, content={"detail": f"Encryption error: {exc}"})

# Network guard: a fully blocked network (blocked_identities kind ip_all) gets nothing; a network piling up refused
# answers is blocked for an hour by app/free_guard.py. Registered before CORS, so it runs inside it and blocked
# answers still carry CORS headers (the admin console can show them).
@app.middleware("http")
async def _network_guard(request, call_next):
    from fastapi.responses import JSONResponse
    from starlette.concurrency import run_in_threadpool
    from . import user_admin as _user_admin, free_guard as _free_guard
    from .client_ip import client_ip as _real_ip, all_hops as _all_hops
    ip = _real_ip(request)
    if ip:
        if not _user_admin.cache_fresh():
            await run_in_threadpool(_user_admin.network_blocked, db, ip)       # a stale reload, off the event loop
        # Blocked if the real client is a blocked network -- or ANY hop in the chain is: whichever hop a proxy put
        # where, traffic that passes through a blocked machine is that machine's traffic (pure cache reads).
        blocked = _user_admin.network_blocked(db, ip) or any(_user_admin.network_blocked(db, h) for h in _all_hops(request))
        if blocked:
            return JSONResponse(status_code=403, content={
                "detail": "Access from this network has been blocked by Kryex Labs. "
                          "If you think this is a mistake, email support@kryexlabs.com."})
    # Every Kryex web user reaches us from the web service's one address, and an office of people from theirs: a refused
    # call that Kryex itself signed for a known person (the web service's signature, a licence that has only expired) is
    # not a stranger knocking, and never counts towards blocking that address for everyone behind it.
    request.state.kx_known = False
    response = await call_next(request)
    if ip and response.status_code in (401, 403, 404, 405) and not request.state.kx_known:
        await run_in_threadpool(_free_guard.note_refused, db, ip)
    return response


# CORS: the admin panel (Vercel) calls /admin/* from the browser.
app.add_middleware(
    CORSMiddleware,
    # Comma-separated KRYEX_CORS_ORIGINS (e.g. the admin console and website
    # origins) restricts browser access; unset keeps "*" (safe here: no
    # cookies are used and allow_credentials stays off -- every call carries
    # an explicit bearer token).
    allow_origins=[o.strip() for o in os.environ.get("KRYEX_CORS_ORIGINS", "").split(",") if o.strip()] or ["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)
