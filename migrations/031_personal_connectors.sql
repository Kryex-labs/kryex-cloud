-- Personal connectors ("Model B"): a platform-defined catalog of MCP
-- connectors (GitHub first) that each END USER connects with their OWN
-- account from Kryex Code's Settings > Connectors. Every call then runs as
-- that user, so the provider's own audit trail shows the real person, not
-- one admin who authorized for everyone (Model A, kryex.connection_oauth,
-- which stays untouched and keeps working side by side).
--
-- Governance: the org can turn a connector off and block specific tools
-- (org_connector_policy); every call is audited. A user's data access is
-- whatever their own account can reach at the provider.

-- The catalog -- managed only by platform admins (Kryex staff).
create table if not exists kryex.connector_catalog (
    id               uuid primary key default gen_random_uuid(),
    slug             text not null unique,                 -- 'github' -- also the agent-facing name '@github'
    name             text not null,                        -- 'GitHub'
    tagline          text not null default '',             -- one line under the name
    description      text not null default '',             -- detail-page body
    provider         text not null,                        -- oauth_broker.OAUTH_PROVIDERS key
    endpoint         text not null,                        -- the MCP server URL
    transport        text not null default 'http',
    scopes           text not null default '',             -- blank = provider default_scopes
    category         text not null default '',
    made_by          text not null default '',
    made_by_url      text not null default '',
    docs_url         text not null default '',
    support_url      text not null default '',
    privacy_url      text not null default '',
    status           text not null default 'draft' check (status in ('draft', 'published')),
    -- Tool list cache: [{name, description, schema, op_class}] -- refreshed
    -- from the real server on every successful user connect (and on a
    -- platform admin's "refresh tools"), so the detail page and the agent
    -- always describe what the server actually exposes.
    tools            jsonb not null default '[]'::jsonb,
    tools_updated_at timestamptz,
    created_by       text not null default '',
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now()
);

-- One token per (user, connector). Encrypted under the user's org data key
-- (crypto_vault, AAD = org_id), same envelope scheme as every other secret.
create table if not exists kryex.user_connector_tokens (
    id                uuid primary key default gen_random_uuid(),
    user_id           uuid not null references kryex.profiles(user_id) on delete cascade,
    org_id            uuid not null references kryex.orgs(id) on delete cascade,
    connector_id      uuid not null references kryex.connector_catalog(id) on delete cascade,
    token_enc         bytea not null,
    token_wrap_key_id text not null,
    account_label     text not null default '',            -- e.g. the GitHub login, shown as "Connected as @x"
    status            text not null default 'active' check (status in ('active', 'reauth_required')),
    last_error        text,
    connected_at      timestamptz not null default now(),
    updated_at        timestamptz not null default now(),
    last_used_at      timestamptz,
    unique (user_id, connector_id)
);
create index if not exists user_connector_tokens_user_idx on kryex.user_connector_tokens (user_id);

-- In-flight personal OAuth flows. Separate from mcp_oauth_states (Model A,
-- keyed to an org connection + admin email); single-use, 15-minute TTL.
create table if not exists kryex.connector_oauth_states (
    state         text primary key,
    user_id       uuid not null references kryex.profiles(user_id) on delete cascade,
    org_id        uuid not null references kryex.orgs(id) on delete cascade,
    connector_id  uuid not null references kryex.connector_catalog(id) on delete cascade,
    code_verifier text not null,
    created_at    timestamptz not null default now()
);
create index if not exists connector_oauth_states_created_idx on kryex.connector_oauth_states (created_at);

-- Per-org policy. No row = enabled with nothing blocked (a published
-- connector is available to every org until its admins say otherwise).
create table if not exists kryex.org_connector_policy (
    org_id        uuid not null references kryex.orgs(id) on delete cascade,
    connector_id  uuid not null references kryex.connector_catalog(id) on delete cascade,
    enabled       boolean not null default true,
    denied_tools  text[] not null default '{}',
    updated_by    text not null default '',
    updated_at    timestamptz not null default now(),
    primary key (org_id, connector_id)
);

revoke all on kryex.connector_catalog, kryex.user_connector_tokens,
              kryex.connector_oauth_states, kryex.org_connector_policy
  from anon, authenticated;
