-- A person's own provider API keys saved to their Kryex account ("Save to my account: use it on web and desktop"),
-- app/chat/ownkey.py. The key itself is sealed with the person's own data key (app/crypto_vault.py
-- encrypt_user_secret: AES-GCM, the data key wrapped by the master key) and is never returned in full again; only a
-- hint (last 4 characters) is readable. Keys kept "only on this computer" never reach this table.
create table if not exists kryex.user_api_keys (
    id           uuid        primary key default gen_random_uuid(),
    user_id      uuid        not null,
    provider     text        not null,
    label        text        not null default '',
    sealed       bytea       not null,
    hint         text        not null default '',
    models       jsonb       not null default '[]'::jsonb,   -- the model ids the person uses with it
    created_at   timestamptz not null default now(),
    last_used_at timestamptz
);
create index if not exists user_api_keys_user on kryex.user_api_keys (user_id, created_at);

revoke all on kryex.user_api_keys from anon, authenticated;
