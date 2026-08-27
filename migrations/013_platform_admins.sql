-- 013: Platform admins (Kryex Labs internal) + invite-only signup.
--
-- PROBLEM
-- Migration 012 made a genuinely first-ever signup with no pending invite
-- auto-create its own brand-new org. That's the right default for pure
-- self-serve SaaS, but wrong for how this product is actually being run
-- today: a small number of named design partners, onboarded by hand, not
-- strangers signing up cold. A stranger completing Supabase signup should
-- get NO access, not a free org of their own.
--
-- WHAT THIS ADDS
-- kryex.platform_admins -- Kryex Labs staff (today: just the founder),
-- distinct from kryex.admins (a console admin for ONE org) the same way
-- kryex.admins is already distinct from kryex.profiles (an engineer). A
-- platform admin has no org_id at all -- their authority spans every org,
-- which is exactly the "who gets to exist as a tenant at all" decision
-- this table gates. Same soft-delete convention as kryex.admins
-- (status/revoked_at, never hard-deleted, for the same reason: this table
-- exists to answer "who has ever had platform-level access").
--
-- pending_org_invites gains a `role` column ('member' | 'admin'). A
-- platform admin onboarding a new tenant creates the org immediately (see
-- app/tenancy.py's create_org) with role='admin' -- that invited person
-- becomes admin #0 of a PRE-EXISTING org on signup, instead of the old
-- behavior of inventing a new org for anyone who showed up. An org admin
-- inviting their own teammate still uses role='member', unchanged.
--
-- STRICTLY ADDITIVE to the schema. The BEHAVIOR change (deny-by-default on
-- an uninvited signup) lands in the same application change as this
-- migration -- see app/main.py's verify_supabase_user and
-- app/tenancy.py's pending_invite/join_org_as_admin.

create table if not exists kryex.platform_admins (
    id          uuid primary key default gen_random_uuid(),
    user_id     uuid not null references auth.users(id),
    email       text not null,
    added_by    uuid references auth.users(id),   -- null for the bootstrap platform admin
    status      text not null default 'active',   -- 'active' | 'revoked'
    created_at  timestamptz not null default now(),
    revoked_at  timestamptz
);

create unique index if not exists platform_admins_user_active_idx
    on kryex.platform_admins (user_id) where status <> 'revoked';

comment on table kryex.platform_admins is
    'Kryex Labs staff who can create new tenants (orgs) and see the tenant '
    'list, distinct from kryex.admins (a console admin scoped to ONE '
    'org). Bootstrapped via scripts/bootstrap_platform_admin.py, the same '
    'way kryex.admins admin #0 is bootstrapped via the legacy token.';

alter table kryex.pending_org_invites add column if not exists
    role text not null default 'member';   -- 'member' | 'admin'

comment on column kryex.pending_org_invites.role is
    'member: joins the org as an ordinary engineer (kryex.profiles only). '
    'admin: becomes that org''s admin #0 on signup (kryex.profiles plus a '
    'kryex.admins row), used by the platform-admin tenant-onboarding '
    'flow, where the org already exists but has no admin yet.';
