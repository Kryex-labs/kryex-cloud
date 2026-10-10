-- 025: Envelope-encryption vault for connection credentials.
--
-- Part 1 of the generic-MCP governance feature (see
-- for_ur_refrence/KRYEX-FULL-REPO-AND-RELEASE-ARCHITECTURE.md for the full
-- cross-repo plan). This migration ONLY adds the vault tables — it changes
-- NO existing behavior. kryex.connections.credentials (plaintext jsonb)
-- keeps working exactly as today; nothing reads these new tables yet.
--
-- Two-tier envelope: one random 32-byte data key per org, wrapped by a
-- single master key (env var today, KMS-pluggable later via
-- app/crypto_vault.py's MasterKeyProvider interface — storage here doesn't
-- care which). A connection's actual secret is encrypted under its org's
-- data key, never under the master key directly, so rotating the master
-- key later means re-wrapping N org data keys, not re-encrypting every
-- credential in the system.
create table if not exists kryex.org_data_keys (
    org_id      uuid primary key references kryex.orgs(id) on delete cascade,
    key_version int not null default 1,
    wrapped_key bytea not null,
    created_at  timestamptz not null default now()
);

-- One row per credential "tier" a connection has (a DB connection has
-- exactly one, tier='read', today; a generic MCP connection may have up to
-- three — read/write/admin — modeling the real-world case of an upstream
-- system issuing separately-scoped tokens). This is NOT a new grant
-- concept: grants still target kryex.connections / kryex.connection_tools
-- exactly as today. This table only answers "which secret do we present
-- upstream once a call is already allowed", nothing about who may call.
create table if not exists kryex.connection_credentials (
    id                uuid primary key default gen_random_uuid(),
    connection_id     uuid not null references kryex.connections(id) on delete cascade,
    tier              text not null check (tier in ('read', 'write', 'admin')),
    label             text not null default '',
    auth_header_name  text not null default 'Authorization',
    auth_scheme       text not null default 'Bearer',
    enc_blob          bytea not null,
    wrap_key_id       text not null,
    created_by        text not null default 'admin',
    created_at        timestamptz not null default now(),
    rotated_at        timestamptz,
    unique (connection_id, tier)
);

create index if not exists connection_credentials_connection_id_idx
    on kryex.connection_credentials (connection_id);
