-- Account blocks and per-person connector control. Additive only.

-- Identities that may not use Kryex at all: an email (any account signing
-- in with it, including a fresh signup after a delete) or an IP address.
-- Checked when a desktop exchanges its sign-in for a license and (email)
-- on every governed call. Kryex staff manage it from the Sign-ups page.
create table if not exists kryex.blocked_identities (
    id          bigserial primary key,
    kind        text not null check (kind in ('email', 'ip')),
    value       text not null,
    reason      text not null default '',
    created_by  text not null default '',
    created_at  timestamptz not null default now()
);
create unique index if not exists blocked_identities_uq on kryex.blocked_identities (kind, lower(value));

-- One person's access to one personal connector, on top of the org-wide
-- policy (org_connector_policy): turn the connector off for them, or block
-- specific tools for them. The stricter of the two always wins.
create table if not exists kryex.user_connector_policy (
    user_id        uuid not null references kryex.profiles(user_id) on delete cascade,
    connector_id   uuid not null references kryex.connector_catalog(id) on delete cascade,
    blocked        boolean not null default false,
    blocked_tools  text[] not null default '{}',
    updated_by     text not null default '',
    updated_at     timestamptz not null default now(),
    primary key (user_id, connector_id)
);

revoke all on kryex.blocked_identities, kryex.user_connector_policy from anon, authenticated;
revoke all on sequence kryex.blocked_identities_id_seq from anon, authenticated;
