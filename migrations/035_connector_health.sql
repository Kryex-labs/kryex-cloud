-- Connector health and self-diagnosis. Additive only; nothing changes for
-- existing rows until Kryex detects a problem.

-- Problems Kryex detects on its own for a catalog connector (a sign-in the
-- provider rejects right after issuing it, a provider that stops
-- answering, a failed automatic check). One OPEN incident per
-- (connector, code); repeats bump occurrences / last_seen / affected users.
create table if not exists kryex.connector_incidents (
    id              bigserial primary key,
    connector_id    uuid not null references kryex.connector_catalog(id) on delete cascade,
    code            text not null,
    title           text not null,
    detail          text not null default '',
    status          text not null default 'open' check (status in ('open', 'resolved')),
    first_seen      timestamptz not null default now(),
    last_seen       timestamptz not null default now(),
    occurrences     integer not null default 1,
    affected_users  uuid[] not null default '{}',
    notified_at     timestamptz,
    resolved_at     timestamptz,
    resolved_by     text
);
create unique index if not exists connector_incidents_open_uq
    on kryex.connector_incidents (connector_id, code) where status = 'open';

-- health:      last automatic check {checked_at, ok, problems[]}
-- user_help:   shown in Kryex Code when someone's sign-in stalls or fails
-- admin_setup: what an org admin must do at the provider (e.g. Atlassian's
--              domain allowlist), shown as a checklist on the org page
alter table kryex.connector_catalog add column if not exists health jsonb not null default '{}'::jsonb;
alter table kryex.connector_catalog add column if not exists user_help text not null default '';
alter table kryex.connector_catalog add column if not exists admin_setup text not null default '';

-- An org admin confirms they did the provider-side setup.
alter table kryex.org_connector_policy add column if not exists setup_done_at timestamptz;
alter table kryex.org_connector_policy add column if not exists setup_done_by text not null default '';

-- The last sign-in failure per person and connector, so Kryex Code shows
-- what went wrong instead of waiting. Cleared when they start a new sign-in.
create table if not exists kryex.connector_signin_failures (
    user_id       uuid not null references kryex.profiles(user_id) on delete cascade,
    connector_id  uuid not null references kryex.connector_catalog(id) on delete cascade,
    error         text not null,
    at            timestamptz not null default now(),
    primary key (user_id, connector_id)
);

-- Same rule as migration 031: none of these are for the public API roles
-- (034's two tables included -- oauth_dcr_clients holds sealed secrets).
revoke all on kryex.connector_incidents, kryex.connector_signin_failures,
              kryex.oauth_dcr_clients, kryex.org_connector_apps
  from anon, authenticated;
