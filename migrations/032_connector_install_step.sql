-- Personal connectors whose provider app must ALSO be installed before it
-- can touch the user's resources (GitHub Apps: authorize = "act as me",
-- install = "on these repositories"). Without the install, writes fail with
-- GitHub's "Resource not accessible by integration". Connect now carries the
-- user through both steps, and the install state is tracked per user.

-- Where users install the provider app, e.g.
-- https://github.com/apps/kryex-code/installations/new . Blank = no install
-- step for this connector.
alter table kryex.connector_catalog add column if not exists install_url text not null default '';

-- 'n/a' (connector has no install step), 'unknown' (not checked yet),
-- 'installed', 'not_installed'. install_accounts: [{id, account, type,
-- repository_selection, manage_url}] as last reported by the provider.
alter table kryex.user_connector_tokens add column if not exists install_state text not null default 'unknown';
alter table kryex.user_connector_tokens add column if not exists install_accounts jsonb not null default '[]'::jsonb;
alter table kryex.user_connector_tokens add column if not exists install_checked_at timestamptz;

-- 'connect' (authorize, PKCE) or 'install' (provider's install page, which
-- redirects back with a code but no PKCE).
alter table kryex.connector_oauth_states add column if not exists purpose text not null default 'connect';
