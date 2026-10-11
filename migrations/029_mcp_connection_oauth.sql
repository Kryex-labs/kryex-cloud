-- OAuth support for generic MCP connections (Model A: one admin authorizes
-- once with their own identity at the provider; Kryex's EXISTING per-tool
-- grant/tier system then decides which of their team can use which tools --
-- same reuse-what-exists principle as every prior MCP milestone this
-- feature was built from). Model B (each individual user connecting their
-- own identity) is a later, separate milestone -- this schema deliberately
-- doesn't block it: connection_oauth is keyed by connection_id only for
-- now, but nothing here assumes a connection can only ever have ONE
-- identity attached to it forever.

alter table kryex.connections add column if not exists auth_mode text not null default 'headers'
    check (auth_mode in ('headers', 'oauth'));
-- 'headers' = today's static Request-headers credentials (connection_credentials),
-- 'oauth'   = this connection's real outbound Authorization header comes from
--             a live-refreshed OAuth token in connection_oauth instead.
-- Every existing connection defaults to 'headers' -- zero behavior change.

create table if not exists kryex.connection_oauth (
    id                   uuid primary key default gen_random_uuid(),
    connection_id        uuid not null unique references kryex.connections(id) on delete cascade,
    provider             text not null,            -- registry key, e.g. 'github', 'atlassian'
    client_mode          text not null check (client_mode in ('kryex_identity', 'own_client')),
    client_id            text,                      -- NULL when client_mode='kryex_identity' (Kryex's own app, from env)
    client_secret_enc    bytea,                     -- encrypted; NULL when client_mode='kryex_identity'
    client_secret_wrap_key_id text,
    scopes               text not null default '',
    token_enc            bytea,                     -- encrypted {access_token, refresh_token, token_type, expires_at}; NULL until authorized
    token_wrap_key_id    text,
    authorized_by        text,                      -- admin email who completed the provider's consent screen
    authorized_at        timestamptz,
    status                text not null default 'pending'
        check (status in ('pending', 'active', 'error', 'reauth_required')),
    last_error           text,
    created_at           timestamptz not null default now(),
    updated_at           timestamptz not null default now()
);

-- Short-lived, single-use, durable (survives a mid-flow Railway redeploy --
-- same real-world failure auth_pages.py's pending_auth_sessions table was
-- built to fix, not a hypothetical). Swept by age on every read.
create table if not exists kryex.mcp_oauth_states (
    state           text primary key,
    connection_id   uuid not null references kryex.connections(id) on delete cascade,
    org_id          uuid not null references kryex.orgs(id) on delete cascade,
    admin_email     text not null,
    code_verifier   text not null,
    created_at      timestamptz not null default now()
);
create index if not exists mcp_oauth_states_created_idx on kryex.mcp_oauth_states(created_at);
