-- 012: Team invites for the org-per-signup model.
--
-- PROBLEM
-- Every signup today lands in the one shared default org -- there is no
-- code path that creates a new org at all. Migration 013's worth of work
-- happens in app/tenancy.py, not here: a genuinely first-ever signup with
-- no pending invite gets a brand-new org and becomes its admin #0. This
-- table is the other half -- how a design partner's engineers land in
-- THEIR company's org instead of getting one of their own each.
--
-- WHY A SEPARATE TABLE, NOT A FLAG ON PROFILES
-- The invite has to exist BEFORE the invited person has a Supabase account
-- at all (that's the whole point -- an admin invites someone by email, who
-- doesn't have a profiles row yet to attach a flag to). email is the
-- primary key, not a surrogate id: exactly one org can be waiting for a
-- given email at a time, which matches the real-world case this models --
-- if two different orgs tried to invite the same email, the second invite
-- should simply replace the first, not create ambiguity about which one a
-- signup should honor.
--
-- Consumed (deleted) the moment the invited person completes signup --
-- see app/tenancy.py's join_org. This table only ever holds invites that
-- haven't been redeemed yet, by design; it is not an audit log of past
-- invites (kryex.audit_events already carries that).
--
-- STRICTLY ADDITIVE. Nothing existing reads from or depends on this table
-- yet -- verify_supabase_user starts consulting it in the same change that
-- adds this migration.

create table if not exists kryex.pending_org_invites (
    email       text primary key,
    org_id      uuid not null references kryex.orgs(id) on delete cascade,
    invited_by  uuid not null references auth.users(id),
    created_at  timestamptz not null default now()
);

create index if not exists pending_org_invites_org_idx
    on kryex.pending_org_invites (org_id);

comment on table kryex.pending_org_invites is
    'An email invited to join an existing org as an engineer (not a
    console admin). Consumed and deleted the moment that email completes
    Supabase signup and lands in the org. Not an audit trail -- see
    kryex.audit_events for history.';
