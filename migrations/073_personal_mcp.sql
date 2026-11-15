-- 073: one data key per person + personal MCP servers (individual edition; docs/EDITIONS.md, app/personal_mcp.py).
--
-- user_data_keys: like org_data_keys (025), one random 32-byte key PER PERSON, wrapped by the master key with
--   AAD "user:<id>". A person's own secrets (their MCP servers' keys and tokens) are encrypted with it, so they never
--   open with anyone else's key, and deleting the key (or the account) makes them unreadable for good.
-- personal_mcp_servers: remote MCP servers a person added for themselves (https only, SSRF-checked on every call by
--   mcp_client). The credential (a header value) lives only in enc_blob; tools are a cache of the server's tools/list.
--   Only the individual edition may create or use them (app/editions.py); the server refuses everywhere else.

create table if not exists kryex.user_data_keys (
    user_id     uuid primary key references auth.users(id) on delete cascade,
    key_version int not null default 1,
    wrapped_key bytea not null,
    created_at  timestamptz not null default now()
);

create table if not exists kryex.personal_mcp_servers (
    id               uuid primary key default gen_random_uuid(),
    user_id          uuid not null references auth.users(id) on delete cascade,
    name             text not null check (char_length(name) between 1 and 60),
    url              text not null check (url like 'https://%' and char_length(url) <= 2000),
    auth_kind        text not null default 'none' check (auth_kind in ('none', 'header')),
    header_name      text not null default '' check (char_length(header_name) <= 100),
    enc_blob         bytea,
    wrap_key_id      text not null default '',
    status           text not null default 'active' check (status in ('active', 'disabled')),
    tools            jsonb not null default '[]'::jsonb,
    tools_fetched_at timestamptz,
    last_error       text not null default '',
    created_at       timestamptz not null default now(),
    updated_at       timestamptz not null default now(),
    unique (user_id, name),
    check ((auth_kind = 'none' and enc_blob is null) or (auth_kind = 'header' and enc_blob is not null and header_name <> ''))
);
create index if not exists personal_mcp_servers_user_idx on kryex.personal_mcp_servers(user_id);
