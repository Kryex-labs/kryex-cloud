-- 070: Shared Kryex Code sessions.
--
-- A Kryex Code conversation lives on the person's machine. Sharing uploads a snapshot of it (messages, working notes,
-- plan, a little metadata) for named people only; each of them sees it in Kryex Code under "Shared with you" and
-- imports it as a new conversation of their own. There is no public or organization-wide link: a session can hold
-- file contents and command output, so it only ever goes to the emails the owner typed.
--
--   payload      gzipped JSON of what the desktop sent (payload_bytes = its size before gzip)
--   recipients   lowercased emails (1..20); a recipient opens it signed in to Kryex with that email
--   expires_at   default 30 days, at most 90; the organization's artifact link cap (orgs.settings.artifacts
--                .max_link_days) also caps it, re-checked on every import (app/session_shares.py)
--
-- session_share_imports: who imported which share, when, and how many times (the "imported" flag in their list).
--
-- Additive: two new tables.

create table if not exists kryex.session_shares (
    id                uuid primary key default gen_random_uuid(),
    token             text not null unique,
    org_id            uuid not null references kryex.orgs(id),
    owner_id          uuid not null,
    owner_email       text not null,
    title             text not null,
    model_label       text not null default '',
    message_count     integer not null default 0,
    payload           bytea not null,
    payload_bytes     integer not null,
    recipients        text[] not null,
    note              text not null default '',
    expires_at        timestamptz not null,
    revoked_at        timestamptz,
    revoked_by        text,
    import_count      integer not null default 0,
    last_imported_at  timestamptz,
    created_at        timestamptz not null default now()
);

alter table kryex.session_shares drop constraint if exists session_shares_recipients_check;
alter table kryex.session_shares add constraint session_shares_recipients_check
    check (cardinality(recipients) between 1 and 20);
alter table kryex.session_shares drop constraint if exists session_shares_note_check;
alter table kryex.session_shares add constraint session_shares_note_check check (char_length(note) <= 500);

create index if not exists session_shares_recipients_idx on kryex.session_shares using gin (recipients);
create index if not exists session_shares_owner_idx on kryex.session_shares (owner_id, created_at desc);
create index if not exists session_shares_org_idx on kryex.session_shares (org_id, created_at desc);

create table if not exists kryex.session_share_imports (
    share_id          uuid not null references kryex.session_shares(id) on delete cascade,
    email             text not null,
    user_id           uuid,
    first_imported_at timestamptz not null default now(),
    last_imported_at  timestamptz not null default now(),
    imports           integer not null default 1,
    primary key (share_id, email)
);

revoke all on kryex.session_shares from anon, authenticated;
revoke all on kryex.session_share_imports from anon, authenticated;
