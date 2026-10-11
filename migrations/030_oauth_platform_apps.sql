-- Kryex's OWN OAuth app registration per provider ("kryex_identity" mode --
-- the zero-setup, one-click option an admin sees alongside "bring your own
-- client") moves from environment variables to here: at the scale this
-- feature targets -- potentially hundreds of connectors, the same order of
-- magnitude as Claude's own connector catalog -- a human editing Railway
-- env vars and redeploying per provider does not scale. This table is
-- managed by a platform admin (see platform_api.py's existing
-- platform_admin_auth, a strictly smaller/separate set of people than any
-- org's own console admins) and needs zero redeploy to add or rotate a
-- provider's credentials.
--
-- A reserved pseudo-org is the encryption scope: crypto_vault's existing
-- per-org envelope encryption needs a real kryex.orgs(id) row to key off
-- (org_data_keys has a real FK to it), but this credential isn't any one
-- customer's -- it's shared Kryex infrastructure used across every org
-- that picks "kryex_identity" for a connection. This row is never a real
-- tenant and must never be deleted.
insert into kryex.orgs (id, name, settings)
values ('00000000-0000-0000-0000-00000000ffff', '__kryex_platform__', '{}')
on conflict (id) do nothing;

create table if not exists kryex.oauth_platform_apps (
    provider                  text primary key,     -- registry key, e.g. 'github', 'atlassian'
    client_id                 text not null,
    client_secret_enc         bytea not null,
    client_secret_wrap_key_id text not null,
    scopes                    text not null default '',
    created_by                text not null,
    created_at                timestamptz not null default now(),
    updated_at                timestamptz not null default now()
);
