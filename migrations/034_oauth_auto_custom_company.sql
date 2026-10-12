-- Three more ways to sign in, for both org MCP servers (Model A) and
-- personal connectors (Model B). Existing rows keep working unchanged:
-- every new column defaults to today's behavior.
--
--   'mcp'    automatic MCP sign-in: the MCP server publishes its OAuth
--            metadata (RFC 9728 / RFC 8414) and Kryex registers itself as a
--            client (RFC 7591 dynamic client registration) -- no app to
--            create, no client ID to paste. Atlassian's remote MCP needs this.
--   'custom' any OAuth 2.0 provider by URL (authorize + token endpoints,
--            client ID/secret) -- self-hosted GitLab, Jira DC, in-house SSO.
--   company app: an org plugs its OWN OAuth app into a personal connector,
--            so its people sign in through it instead of Kryex's.

-- Kryex's registrations with MCP authorization servers. One per (issuer,
-- redirect URI), shared by every connector/connection on that server.
-- Secrets are sealed under the platform pseudo-org (migration 030).
create table if not exists kryex.oauth_dcr_clients (
    id                        uuid primary key default gen_random_uuid(),
    issuer                    text not null,
    redirect_uri              text not null,
    client_id                 text not null,
    client_secret_enc         bytea,
    client_secret_wrap_key_id text,
    token_auth_method         text not null default 'client_secret_post',
    metadata                  jsonb not null default '{}'::jsonb,
    created_at                timestamptz not null default now(),
    unique (issuer, redirect_uri)
);

-- Personal connectors: how people sign in.
--   oauth_config  mcp:    discovered {issuer, authorization_endpoint, token_endpoint,
--                         registration_endpoint, revocation_endpoint, resource, ...}
--                 custom: {authorize_url, token_url, revocation_url, token_auth_style}
--   oauth_client_*        optional pre-registered client (mcp servers without
--                         self-registration) or the custom provider's client
alter table kryex.connector_catalog add column if not exists auth_kind text not null default 'provider';
alter table kryex.connector_catalog drop constraint if exists connector_catalog_auth_kind_check;
alter table kryex.connector_catalog add constraint connector_catalog_auth_kind_check
    check (auth_kind in ('provider', 'mcp', 'custom'));
alter table kryex.connector_catalog add column if not exists oauth_config jsonb not null default '{}'::jsonb;
alter table kryex.connector_catalog add column if not exists oauth_client_id text not null default '';
alter table kryex.connector_catalog add column if not exists oauth_client_secret_enc bytea;
alter table kryex.connector_catalog add column if not exists oauth_client_secret_wrap_key_id text;

-- Which app issued a personal token ('' / 'platform' = Kryex's, 'org' = the
-- org's company app), so refresh and revoke use the same client.
alter table kryex.user_connector_tokens add column if not exists auth_ref text not null default '';
alter table kryex.connector_oauth_states add column if not exists auth_ref text not null default '';

-- Company app for a personal connector, per org.
create table if not exists kryex.org_connector_apps (
    org_id                    uuid not null references kryex.orgs(id) on delete cascade,
    connector_id              uuid not null references kryex.connector_catalog(id) on delete cascade,
    client_id                 text not null,
    client_secret_enc         bytea not null,
    client_secret_wrap_key_id text not null,
    scopes                    text not null default '',
    install_url               text not null default '',
    updated_by                text not null,
    created_at                timestamptz not null default now(),
    updated_at                timestamptz not null default now(),
    primary key (org_id, connector_id)
);

-- Org MCP servers (Model A): auto sign-in ('dcr' client) and custom providers.
alter table kryex.connection_oauth add column if not exists oauth_config jsonb not null default '{}'::jsonb;
alter table kryex.connection_oauth drop constraint if exists connection_oauth_client_mode_check;
alter table kryex.connection_oauth add constraint connection_oauth_client_mode_check
    check (client_mode in ('kryex_identity', 'own_client', 'dcr'));
