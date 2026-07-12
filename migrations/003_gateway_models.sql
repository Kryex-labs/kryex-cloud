-- 003: Admin-managed gateway model catalog + per-user access.
--
-- Access rule (enforced in the gateway):
--     usable(user, model)  =  model.enabled
--                             AND (model.open_to_all OR grant row exists)
-- `enabled` is the admin's global kill-switch per model; `open_to_all`
-- makes a model available to every active user without individual grants;
-- everything else is explicit per-user (the 20-pilot-users requirement).
--
-- NOTE (deliberate deviation from the architecture doc): upstream api_key
-- lives in THIS table, not the env secret store. Reason: the admin panel
-- must be able to add/rotate models at runtime without a redeploy. The
-- schema is service_role-only (001 revokes anon/authenticated), the API
-- never returns key material, and the admin endpoints mask it.

create table if not exists kryex.gateway_models (
    key            text primary key,          -- public id, e.g. 'kryex/mistral-7b'
    display_name   text not null,
    kind           text not null,             -- 'openai' | 'anthropic'
    base_url       text not null,
    upstream_model text not null,
    api_key        text not null,
    api_version    text not null default '',
    enabled        boolean not null default true,
    open_to_all    boolean not null default false,
    created_at     timestamptz not null default now()
);

create table if not exists kryex.user_model_access (
    user_id    uuid not null references kryex.profiles(user_id) on delete cascade,
    model_key  text not null references kryex.gateway_models(key) on delete cascade,
    granted_by text not null default 'admin',
    granted_at timestamptz not null default now(),
    primary key (user_id, model_key)
);

revoke all on all tables in schema kryex from anon, authenticated;
