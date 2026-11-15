"""Envelope encryption for connection credentials (kryex.connection_credentials,
migrations/025_mcp_credential_vault.sql).

Two tiers, standard envelope-encryption shape:

  master key (env var today; see MasterKeyProvider below for why it's
  behind an interface, not a bare os.environ lookup everywhere)
      wraps -->
  one random 32-byte data key PER ORG (kryex.org_data_keys)
      encrypts -->
  the actual secret (a connection's credential dict)

Rotating the master key later means re-wrapping N org data keys, not
re-encrypting every credential in the system — that's the entire reason
for the extra tier; a single-tier "master key encrypts everything
directly" design would make master-key rotation an O(every secret) job.

Nothing in this module is wired into any live request path yet. It is
pure, additive infrastructure (migration 025) — existing plaintext
kryex.connections.credentials rows are untouched and keep working exactly
as they do today. The dual-read helper that lets callers transparently
prefer an encrypted connection_credentials row when one exists, falling
back to the legacy plaintext column otherwise, is resolve_creds() at the
bottom of this file — also not called from anywhere yet.

Library: `cryptography` (PyCA) — already a transitive dependency of this
project via PyJWT[crypto], confirmed installed; now also a first-class
entry in requirements.txt rather than an unpinned transitive one.
"""
from __future__ import annotations

import base64
import json
import os
from . import deploy_env as _deploy_env
import threading
import time
import uuid

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

_NONCE_LEN = 12  # AES-GCM standard nonce size


class VaultError(Exception):
    """Any vault failure — missing master key, bad org data key, a
    decrypt that doesn't authenticate (wrong org, tampered ciphertext,
    corrupt row). Callers must treat this as "credential unavailable",
    never fall back to guessing a plaintext value."""


# ── Master key provider ──────────────────────────────────────────────────────
class MasterKeyProvider:
    """Wraps/unwraps a per-org DATA key. Never touches a connection's real
    secret directly — only ever wraps the one 32-byte key that in turn
    encrypts secrets. Kept as an interface (not a bare os.environ lookup
    inlined at every call site) so a real KMS/HSM, or an air-gapped sealed
    key file, is a provider swap later, not a rewrite of every caller —
    the same pluggability kryex.connections.vault_ref's own (currently
    unused) comment already anticipated for this exact purpose."""

    def wrap(self, org_id: str, data_key: bytes) -> bytes:
        raise NotImplementedError

    def unwrap(self, org_id: str, wrapped: bytes) -> bytes:
        raise NotImplementedError


class EnvMasterKeyProvider(MasterKeyProvider):
    """Master key lives in KRYEX_MASTER_KEY_B64 (32 raw bytes, base64),
    same "secret in a Railway env var, never in code or in the DB" pattern
    every POOL_<PROVIDER>_KEY already uses in this codebase. AAD binds a
    wrapped data key to its org, same reasoning as _encrypt below applies
    one level up: a wrapped key copied into a different org's row can
    never unwrap there."""

    def __init__(self) -> None:
        self._previous = None
        prev = os.environ.get("KRYEX_MASTER_KEY_PREVIOUS_B64", "")
        if prev:
            try:
                pk = base64.b64decode(prev)
            except Exception as e:
                raise VaultError(f"KRYEX_MASTER_KEY_PREVIOUS_B64 is not valid base64: {e}")
            if len(pk) != 32:
                raise VaultError("KRYEX_MASTER_KEY_PREVIOUS_B64 must decode to 32 bytes")
            self._previous = AESGCM(pk)
        raw = os.environ.get("KRYEX_MASTER_KEY_B64", "")
        if not raw:
            # Fails only when actually used (constructed lazily — see
            # _provider() below), not at import time, so a deployment that
            # never touches this feature doesn't need the env var set.
            raise VaultError(
                "KRYEX_MASTER_KEY_B64 is not set — generate one with "
                "`python -c \"import os,base64;print(base64.b64encode(os.urandom(32)).decode())\"` "
                "and set it before any connection credential is registered."
            )
        try:
            key = base64.b64decode(raw)
        except Exception as e:
            raise VaultError(f"KRYEX_MASTER_KEY_B64 is not valid base64: {e}")
        if len(key) != 32:
            raise VaultError(
                f"KRYEX_MASTER_KEY_B64 must decode to 32 bytes, got {len(key)}"
            )
        self._aead = AESGCM(key)

    def wrap(self, org_id: str, data_key: bytes) -> bytes:
        nonce = os.urandom(_NONCE_LEN)
        ct = self._aead.encrypt(nonce, data_key, org_id.encode("utf-8"))
        return nonce + ct

    def unwrap(self, org_id: str, wrapped: bytes) -> bytes:
        nonce, ct = wrapped[:_NONCE_LEN], wrapped[_NONCE_LEN:]
        try:
            return self._aead.decrypt(nonce, ct, org_id.encode("utf-8"))
        except Exception as e:
            if self._previous is not None:
                try:
                    return self._previous.decrypt(nonce, ct, org_id.encode("utf-8"))
                except Exception:
                    pass
            raise VaultError(f"master key could not unwrap org data key: {e}")

    def wrapped_by_current(self, org_id: str, wrapped: bytes) -> bool:
        nonce, ct = wrapped[:_NONCE_LEN], wrapped[_NONCE_LEN:]
        try:
            self._aead.decrypt(nonce, ct, org_id.encode("utf-8"))
            return True
        except Exception:
            return False


_provider_instance: MasterKeyProvider | None = None


def _provider() -> MasterKeyProvider:
    global _provider_instance
    if _provider_instance is None:
        _provider_instance = EnvMasterKeyProvider()
    return _provider_instance


# ── Per-org data key ──────────────────────────────────────────────────────────
_KEY_CACHE: dict = {}          # org_id -> (data key, fetched at); process memory only
_KEY_CACHE_TTL = 600
_KEY_CACHE_LOCK = threading.Lock()


def get_or_create_org_key(con, org_id: str) -> bytes:
    """Returns the org's unwrapped 32-byte data key, creating+wrapping a new
    one on first use. Never logs or persists the return value anywhere
    beyond the caller's own stack — callers must not log it either.

    Cached in process memory for ten minutes: model keys are now decrypted on
    every gateway call, and the data key never changes (rotation only re-wraps
    it), so a cache hit is always the right key."""
    org_id = str(org_id)
    with _KEY_CACHE_LOCK:
        hit = _KEY_CACHE.get(org_id)
        if hit and hit[1] > time.time() - _KEY_CACHE_TTL:
            return hit[0]
    key, existed = _load_org_key(con, org_id)
    if existed:
        # Only a key read from a committed row is cached: one created in this
        # request's transaction could still be rolled back.
        with _KEY_CACHE_LOCK:
            _KEY_CACHE[org_id] = (key, time.time())
    return key


def _load_org_key(con, org_id: str):
    """(data key, safe to cache). A row created in the current transaction
    (created_at = now(), the transaction's start) is not safe to cache yet."""
    row = con.run(
        "select wrapped_key, created_at < now() from kryex.org_data_keys where org_id = :o",
        o=org_id,
    )
    provider = _provider()
    if row:
        return provider.unwrap(org_id, bytes(row[0][0])), bool(row[0][1])

    data_key = os.urandom(32)
    wrapped = provider.wrap(org_id, data_key)
    # ON CONFLICT: a concurrent request could race this same first-use
    # path for the same org; whichever insert wins, every caller must end
    # up using THAT key, not silently diverge onto their own unwrapped
    # key that was never persisted — so re-read after a conflict.
    con.run(
        """insert into kryex.org_data_keys (org_id, wrapped_key)
           values (:o, :w)
           on conflict (org_id) do nothing""",
        o=org_id, w=wrapped,
    )
    row = con.run(
        "select wrapped_key from kryex.org_data_keys where org_id = :o",
        o=org_id,
    )
    return provider.unwrap(org_id, bytes(row[0][0])), False


def rotate_org_key(con, org_id: str) -> None:
    """Re-wraps the org's EXISTING data key under the current master key.
    Does NOT touch any connection_credentials row — the data key itself
    is unchanged, only its wrapping is refreshed, which is the entire
    point of the two-tier design (a master-key rotation is O(orgs), never
    O(credentials))."""
    row = con.run(
        "select wrapped_key, key_version from kryex.org_data_keys where org_id = :o",
        o=org_id,
    )
    if not row:
        raise VaultError(f"org {org_id} has no data key to rotate")
    provider = _provider()
    data_key = provider.unwrap(org_id, bytes(row[0][0]))
    new_wrapped = provider.wrap(org_id, data_key)
    con.run(
        """update kryex.org_data_keys
           set wrapped_key = :w, key_version = key_version + 1
           where org_id = :o""",
        w=new_wrapped, o=org_id,
    )


# ── Per-person data key (migration 073) ───────────────────────────────────────
# The individual edition (docs/EDITIONS.md): a person's own secrets are encrypted with a key of their own, not the
# shared key of the free-users org. Same envelope as the org tier: the master key wraps it, with AAD "user:<id>", so
# a wrapped person key copied onto another person can't unwrap, and a secret sealed for one person never opens for
# another. Deleting the row (or the account: on delete cascade) makes that person's secrets unreadable for good.
def _user_scope(user_id: str) -> str:
    return f"user:{uuid.UUID(str(user_id))}"          # canonical form; a malformed id raises before any SQL


def get_or_create_user_key(con, user_id: str) -> bytes:
    """The person's unwrapped 32-byte data key, created and wrapped on first use. Cached like org keys (only a key
    read from a committed row). Never log or persist the return value."""
    scope = _user_scope(user_id)
    with _KEY_CACHE_LOCK:
        hit = _KEY_CACHE.get(scope)
        if hit and hit[1] > time.time() - _KEY_CACHE_TTL:
            return hit[0]
    uid = scope.split(":", 1)[1]
    provider = _provider()
    row = con.run("select wrapped_key, created_at < now() from kryex.user_data_keys where user_id = cast(:u as uuid)",
                  u=uid)
    if row:
        key, committed = provider.unwrap(scope, bytes(row[0][0])), bool(row[0][1])
    else:
        con.run("""insert into kryex.user_data_keys (user_id, wrapped_key) values (cast(:u as uuid), :w)
                   on conflict (user_id) do nothing""", u=uid, w=provider.wrap(scope, os.urandom(32)))
        row = con.run("select wrapped_key from kryex.user_data_keys where user_id = cast(:u as uuid)", u=uid)
        key, committed = provider.unwrap(scope, bytes(row[0][0])), False
    if committed:
        with _KEY_CACHE_LOCK:
            _KEY_CACHE[scope] = (key, time.time())
    return key


def encrypt_user_secret(con, user_id: str, plaintext: dict) -> tuple[bytes, str]:
    """A person's own secret under their own data key. Returns (enc_blob, wrap_key_id "user:<id>:v1")."""
    scope = _user_scope(user_id)
    aead = AESGCM(get_or_create_user_key(con, user_id))
    nonce = os.urandom(_NONCE_LEN)
    pt = json.dumps(plaintext, separators=(",", ":")).encode("utf-8")
    return nonce + aead.encrypt(nonce, pt, scope.encode("utf-8")), f"{scope}:v1"


def decrypt_user_secret(con, user_id: str, enc_blob: bytes) -> dict:
    """Inverse of encrypt_user_secret. VaultError on any failure (another person's blob, tampering, a destroyed key)."""
    scope = _user_scope(user_id)
    if not con.run("select 1 from kryex.user_data_keys where user_id = cast(:u as uuid)", u=scope.split(":", 1)[1]):
        raise VaultError("this person has no data key (never created, or destroyed)")
    aead = AESGCM(get_or_create_user_key(con, user_id))
    blob = bytes(enc_blob)
    try:
        pt = aead.decrypt(blob[:_NONCE_LEN], blob[_NONCE_LEN:], scope.encode("utf-8"))
    except Exception as e:
        raise VaultError(f"secret could not be decrypted: {e}")
    try:
        return json.loads(pt.decode("utf-8"))
    except Exception as e:
        raise VaultError(f"decrypted secret is not valid JSON: {e}")


def destroy_user_key(con, user_id: str) -> bool:
    """Crypto-shredding: delete the person's data key, so every secret sealed with it is unreadable from now on.
    Returns whether a key existed."""
    scope = _user_scope(user_id)
    with _KEY_CACHE_LOCK:
        _KEY_CACHE.pop(scope, None)
    return bool(con.run("delete from kryex.user_data_keys where user_id = cast(:u as uuid) returning user_id",
                        u=scope.split(":", 1)[1]))


# ── Per-credential encryption ─────────────────────────────────────────────────
def encrypt_secret(con, org_id: str, plaintext: dict) -> tuple[bytes, str]:
    """Encrypts a credential dict under the org's data key. Returns
    (enc_blob, wrap_key_id) for storage in connection_credentials.enc_blob
    / wrap_key_id. AAD = org_id, same reasoning as the master-key tier: a
    connection_credentials row copied into a different org's rows (bad
    migration, restored backup, bug) can never decrypt under that org's
    key — the ciphertext itself refuses to open."""
    data_key = get_or_create_org_key(con, org_id)
    aead = AESGCM(data_key)
    nonce = os.urandom(_NONCE_LEN)
    pt = json.dumps(plaintext, separators=(",", ":")).encode("utf-8")
    ct = aead.encrypt(nonce, pt, org_id.encode("utf-8"))
    wrap_key_id = f"org:{org_id}:v1"
    return nonce + ct, wrap_key_id


def decrypt_secret(con, org_id: str, enc_blob: bytes) -> dict:
    """Inverse of encrypt_secret. Raises VaultError (never a bare
    exception) on ANY failure — wrong org, corrupt blob, master key
    rotated out from under an old data key — so every caller fails
    closed with a clear, auditable reason rather than a stack trace or,
    worse, a silently wrong value."""
    data_key = get_or_create_org_key(con, org_id)
    aead = AESGCM(data_key)
    blob = bytes(enc_blob)
    nonce, ct = blob[:_NONCE_LEN], blob[_NONCE_LEN:]
    try:
        pt = aead.decrypt(nonce, ct, org_id.encode("utf-8"))
    except Exception as e:
        raise VaultError(f"credential could not be decrypted: {e}")
    try:
        return json.loads(pt.decode("utf-8"))
    except Exception as e:
        raise VaultError(f"decrypted credential is not valid JSON: {e}")


# ── Dual-read: prefer the vault, fall back to legacy plaintext ──────────────
def resolve_creds(con, connection_row: dict) -> dict:
    """connection_row must have at least {id, org_id, credentials}
    (credentials = the existing plaintext jsonb column, possibly {}).
    Not wired into any live call site yet — org_api.py / policy.py keep
    reading connections.credentials directly until the backfill (see
    scripts/migrate_plaintext_credentials.py) has actually run and this
    is deliberately switched over, so this function is dead code until
    then by design, not an oversight.

    Once wired: prefers a vault row if one exists (a DB connection only
    ever has one credential row — migration 027 dropped the tier concept
    entirely, this just takes whatever's there) and falls back to the
    legacy plaintext column untouched if no vault row exists for this
    connection yet, so a connection is never non-functional mid-migration."""
    row = con.run(
        "select enc_blob from kryex.connection_credentials where connection_id = :c limit 1",
        c=connection_row["id"],
    )
    if row:
        return decrypt_secret(con, connection_row["org_id"], row[0][0])
    return connection_row.get("credentials") or {}


# ── Sealed values: every stored secret, in place ─────────────────────────────
# A secret that lives in an ordinary column (a connection's password, a model's
# API key, a header value) is stored as "enc:v1:<base64>" -- the org's data key
# encrypting {"v": value}, AAD = org id. Column types don't change, a reader
# that opens values handles both forms, so nothing breaks while existing rows
# are converted (seal_existing below, run once at startup).
SEALED_PREFIX = "enc:v1:"
# Secret fields of kryex.connections.credentials, for every connection type.
SECRET_CRED_FIELDS = ("password", "client_secret", "token", "api_key", "app_key", "auth_header")


def is_sealed(v) -> bool:
    return isinstance(v, str) and v.startswith(SEALED_PREFIX)


def seal_value(con, org_id: str, value):
    """Encrypt one secret string; empty and already-sealed values pass through."""
    if not value or not isinstance(value, str) or is_sealed(value):
        return value
    blob, _ = encrypt_secret(con, str(org_id), {"v": value})
    return SEALED_PREFIX + base64.b64encode(blob).decode("ascii")


def open_value(con, org_id: str, value):
    """Inverse of seal_value; a plaintext (not yet converted) value passes through.
    Raises VaultError if a sealed value can't be opened -- never guesses."""
    if not is_sealed(value):
        return value
    try:
        blob = base64.b64decode(value[len(SEALED_PREFIX):])
    except Exception as e:
        raise VaultError(f"sealed value is not valid base64: {e}")
    return decrypt_secret(con, str(org_id), blob).get("v", "")


def seal_creds(con, org_id: str, creds: dict) -> dict:
    out = dict(creds or {})
    for k in SECRET_CRED_FIELDS:
        if out.get(k):
            out[k] = seal_value(con, org_id, out[k])
    return out


def open_creds(con, org_id: str, creds: dict) -> dict:
    out = dict(creds or {})
    for k in SECRET_CRED_FIELDS:
        if is_sealed(out.get(k)):
            out[k] = open_value(con, org_id, out[k])
    return out


def seal_headers(con, org_id: str, headers: dict) -> dict:
    return {k: seal_value(con, org_id, v) for k, v in (headers or {}).items()}


def open_headers(con, org_id: str, headers: dict) -> dict:
    return {k: open_value(con, org_id, v) for k, v in (headers or {}).items()}


def seal_existing(con) -> dict:
    """Convert every plaintext secret still stored in the clear: connection
    credentials and model API keys / header values. Idempotent (sealed values
    are skipped), so it is safe to run on every start. Also re-wraps any org
    data key still wrapped by a previous master key."""
    done = {"connections": 0, "models": 0, "rewrapped": 0, "failed": 0}
    rows = con.run("""select id::text, org_id::text, credentials from kryex.connections
                       where credentials ?| array['password','client_secret','token','api_key','app_key','auth_header']""")
    for cid, oid, creds in rows:
        creds = creds or {}
        if not any(creds.get(k) and not is_sealed(creds[k]) for k in SECRET_CRED_FIELDS):
            continue
        try:
            sealed = seal_creds(con, oid, creds)
        except VaultError:
            done["failed"] += 1          # that org's key can't be opened: leave the row, carry on
            continue
        con.run("update kryex.connections set credentials = cast(:c as jsonb) where id = cast(:i as uuid)",
                c=json.dumps(sealed), i=cid)
        done["connections"] += 1
    rows = con.run("""select key, org_id::text, api_key, extra_headers from kryex.gateway_models
                       where (api_key <> '' and api_key not like 'enc:v1:%') or extra_headers <> '{}'::jsonb""")
    for key, oid, api_key, hdrs in rows:
        org = oid or PLATFORM_ORG_ID
        hdrs = hdrs if isinstance(hdrs, dict) else (json.loads(hdrs) if hdrs else {})
        if is_sealed(api_key) and all(is_sealed(v) or not v for v in hdrs.values()):
            continue
        try:
            a, hh = seal_value(con, org, api_key), seal_headers(con, org, hdrs)
        except VaultError:
            done["failed"] += 1
            continue
        con.run("""update kryex.gateway_models set api_key = :a, extra_headers = cast(:h as jsonb)
                    where key = :k""", a=a, h=json.dumps(hh), k=key)
        done["models"] += 1
    provider = _provider()
    if isinstance(provider, EnvMasterKeyProvider) and provider._previous is not None:
        for oid, wrapped in con.run("select org_id::text, wrapped_key from kryex.org_data_keys"):
            if not provider.wrapped_by_current(oid, bytes(wrapped)):
                try:
                    rotate_org_key(con, oid)
                    done["rewrapped"] += 1
                except VaultError:
                    done["failed"] += 1
    return done


# Secrets that belong to no org (Kryex-wide models, platform OAuth apps) use
# the platform pseudo-org's data key -- same constant as oauth_broker.
PLATFORM_ORG_ID = "00000000-0000-0000-0000-00000000ffff"
_started = False


def _seal_enabled() -> bool:
    # Only on the real server (Railway / Cloud Run), or when explicitly asked. Never from a
    # local run or a test: one holding a throwaway master key would otherwise
    # seal real rows with a key that is then lost.
    flag = os.environ.get("KRYEX_SEAL_ON_START")
    return bool(os.environ.get("KRYEX_MASTER_KEY_B64")) and (flag == "1" or (flag is None and _deploy_env.on_server()))


def tick():
    """Convert any plaintext secrets left (and re-wrap org keys after a master-key rotation), one worker at
    a time. Idempotent. Run once after startup, or by Cloud Scheduler (app/background.py)."""
    import logging
    from .main import db
    if not _seal_enabled():
        return "disabled"
    log = logging.getLogger("kryex.vault")
    with db() as con:
        if not con.run("select pg_try_advisory_lock(hashtext('kryex-seal-existing'))")[0][0]:
            return "busy"
        try:
            n = seal_existing(con)
            if n["connections"] or n["models"] or n["rewrapped"] or n["failed"]:
                log.warning("vault: encrypted %s connection(s), %s model(s); re-wrapped %s org key(s); %s failed",
                            n["connections"], n["models"], n["rewrapped"], n["failed"])
            return n
        finally:
            con.run("select pg_advisory_unlock(hashtext('kryex-seal-existing'))")


def start():
    """FastAPI startup: convert existing plaintext secrets once, in the
    background, one worker at a time. Only where the master key is set."""
    global _started
    from . import background as _bg
    if _started or not _seal_enabled() or not _bg.threads_mode():   # cloud mode: Cloud Scheduler calls tick()
        return
    _started = True

    def run():
        import logging
        time.sleep(20)
        try:
            tick()
        except Exception as e:
            logging.getLogger("kryex.vault").warning("vault: converting stored secrets failed: %s", e)

    threading.Thread(target=run, daemon=True, name="kryex-seal-existing").start()
