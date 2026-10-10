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
            raise VaultError(f"master key could not unwrap org data key: {e}")


_provider_instance: MasterKeyProvider | None = None


def _provider() -> MasterKeyProvider:
    global _provider_instance
    if _provider_instance is None:
        _provider_instance = EnvMasterKeyProvider()
    return _provider_instance


# ── Per-org data key ──────────────────────────────────────────────────────────
def get_or_create_org_key(con, org_id: str) -> bytes:
    """Returns the org's unwrapped 32-byte data key, creating+wrapping a new
    one on first use. Never logs or persists the return value anywhere
    beyond the caller's own stack — callers must not log it either."""
    row = con.run(
        "select wrapped_key from kryex.org_data_keys where org_id = :o",
        o=org_id,
    )
    provider = _provider()
    if row:
        return provider.unwrap(org_id, bytes(row[0][0]))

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
    return provider.unwrap(org_id, bytes(row[0][0]))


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
