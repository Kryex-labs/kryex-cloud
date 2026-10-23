-- 057: usage of models people run with their OWN key, and an organization-wide web search key.
--
-- 1. kryex.own_key_usage -- Kryex Code calls a model configured with a person's own provider key
--    directly (the call never passes through Kryex Server). The desktop reports METADATA ONLY for each
--    call -- model, provider, token counts, duration, status and the cost the provider itself reported --
--    to POST /v1/usage/own-key. Never prompts, code, outputs or keys. (user_id, client_call_id) makes a
--    retried batch idempotent. Whether an org collects this is orgs.settings->'kryex_code'->
--    'own_key_usage_reporting' (absent = on); it is never collected for the free-users org.
--
-- 2. kryex.org_search_settings -- one web search key per org (Brave or Tavily), sealed with that org's
--    data key (crypto_vault.seal_value, "enc:v1:..."), used only by POST /v1/search so the key never
--    reaches employees' machines. kryex.org_search_usage counts searches per person per day (never the
--    query text).
--
-- Additive and idempotent. Apply with scripts/apply_migration.py.

create table if not exists kryex.own_key_usage (
    id                 bigserial primary key,
    user_id            uuid not null references kryex.profiles(user_id) on delete cascade,
    org_id             uuid,
    client_call_id     text not null,
    ts                 timestamptz not null,
    model              text not null,
    provider           text not null default '',
    tokens_in          int not null default 0,
    tokens_cached      int not null default 0,
    tokens_cache_write int not null default 0,
    tokens_out         int not null default 0,
    duration_ms        int not null default 0,
    status             text not null default 'ok',
    cost_usd           numeric(18, 10),
    cost_source        text,
    received_at        timestamptz not null default now(),
    constraint own_key_usage_call_uq unique (user_id, client_call_id),
    constraint own_key_usage_status_chk check (status in ('ok', 'error'))
);
create index if not exists own_key_usage_org_ts_idx on kryex.own_key_usage (org_id, ts);
create index if not exists own_key_usage_user_ts_idx on kryex.own_key_usage (user_id, ts);

create table if not exists kryex.org_search_settings (
    org_id     uuid primary key references kryex.orgs(id) on delete cascade,
    provider   text not null,
    api_key    text not null,
    enabled    boolean not null default true,
    updated_by text not null default '',
    updated_at timestamptz not null default now(),
    constraint org_search_settings_provider_chk check (provider in ('brave', 'tavily'))
);

create table if not exists kryex.org_search_usage (
    org_id   uuid not null,
    user_id  uuid not null references kryex.profiles(user_id) on delete cascade,
    day      date not null,
    searches int not null default 0,
    errors   int not null default 0,
    primary key (org_id, user_id, day)
);
