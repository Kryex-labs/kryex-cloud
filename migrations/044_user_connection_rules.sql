-- Rules for ONE person on ONE connection (Connections > Access > a person >
-- Rules), on top of the connection's org-wide rules (connections.rules,
-- migration 041). Same shape plus per-tool actions:
--   {"operations": {"schema": "block"}, "tables": [{"name": "payments", "rule": "ask_changes"}],
--    "tools": {"click": "ask"}}
-- Checked on every call; the stricter of the org's and the person's rule wins.
-- Additive only.
create table if not exists kryex.user_connection_rules (
    user_id        uuid not null references kryex.profiles(user_id) on delete cascade,
    connection_id  uuid not null references kryex.connections(id) on delete cascade,
    org_id         uuid not null references kryex.orgs(id) on delete cascade,
    rules          jsonb not null default '{}'::jsonb,
    updated_by     text not null default '',
    updated_at     timestamptz not null default now(),
    primary key (user_id, connection_id)
);
create index if not exists user_connection_rules_conn_idx on kryex.user_connection_rules (connection_id);

revoke all on kryex.user_connection_rules from anon, authenticated;
