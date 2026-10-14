-- Each person signs in to a data source with their own account (Connections,
-- auth method "user_oauth"; Databricks first). Additive only.

-- One person's sign-in to one connection. The token is encrypted under the
-- org's data key (crypto_vault.encrypt_secret); never stored in the clear.
create table if not exists kryex.user_connection_tokens (
    user_id        uuid not null references kryex.profiles(user_id) on delete cascade,
    connection_id  uuid not null references kryex.connections(id) on delete cascade,
    org_id         uuid not null references kryex.orgs(id) on delete cascade,
    token_enc      bytea not null,
    account_label  text not null default '',
    expires_at     timestamptz,
    status         text not null default 'active' check (status in ('active', 'reauth')),
    last_error     text not null default '',
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now(),
    primary key (user_id, connection_id)
);
create index if not exists user_connection_tokens_conn_idx on kryex.user_connection_tokens (connection_id);

-- A sign-in in progress: single use, 15 minutes.
create table if not exists kryex.connection_signin_states (
    state          text primary key,
    connection_id  uuid not null references kryex.connections(id) on delete cascade,
    user_id        uuid not null references kryex.profiles(user_id) on delete cascade,
    org_id         uuid not null references kryex.orgs(id) on delete cascade,
    code_verifier  text not null,
    created_at     timestamptz not null default now()
);

revoke all on kryex.user_connection_tokens, kryex.connection_signin_states from anon, authenticated;
