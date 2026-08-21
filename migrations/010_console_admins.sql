-- 010: Real per-admin accounts for the kryex-admin console.
--
-- PROBLEM
-- Every admin who has ever used kryex-admin shares ONE secret (the
-- ADMIN_TOKEN env var). Every audit event this console writes hardcodes the
-- actor as the literal string "admin" -- there is no way to tell which
-- human performed any action, ever. This is the load-bearing gap for both
-- basic accountability (a SOC 2 review's first question: "can two admins be
-- told apart, and can one be revoked without rotating the token for
-- everyone?") and for SSO (Okta/Azure AD), which needs somewhere to map an
-- identity-provider login onto.
--
-- WHAT THIS ADDS
-- One table mapping a real Supabase account to "is a console admin for this
-- org." Kept separate from kryex.profiles on purpose: profiles means "an
-- engineer with a license," admins means "a console operator" -- different
-- lifecycle, different scoping, and a person can be one, the other, both,
-- or neither. Reusing profiles would conflate two different concerns and
-- would be the architectural outlier against this codebase's own
-- precedent (migration 006's roles/grants/role_bindings are already
-- separate join tables, not flags bolted onto a base entity).
--
-- (user_id, org_id) is the uniqueness key, not user_id alone -- a person
-- administering more than one org (an MSP, an agency, internal ops wearing
-- multiple hats) is a real, cheap-to-support case and capping someone at
-- exactly one org ever would be a real limitation to bake in this early.
--
-- status exists because inviting someone by email creates the row before
-- they've accepted / set a password -- 'invited' flips to 'active' on their
-- first successful Supabase-authenticated admin_auth call. Soft-deleted via
-- revoked_at/status='revoked' rather than a hard delete: this table exists
-- to answer "who has ever had admin access," and hard-deleting a former
-- admin's row would quietly destroy the exact history this build exists to
-- create.
--
-- STRICTLY ADDITIVE. The legacy ADMIN_TOKEN keeps working unchanged and
-- indefinitely as a break-glass credential -- nothing existing reads from
-- or depends on this table yet; admin_api.py's admin_auth is what starts
-- consulting it, in the same change that adds this migration.

create table if not exists kryex.admins (
    id          uuid primary key default gen_random_uuid(),
    user_id     uuid not null references auth.users(id),
    org_id      uuid not null references kryex.orgs(id),
    email       text not null,                       -- denormalized for display only; auth.users is the source of truth
    added_by    uuid references auth.users(id),       -- null for the bootstrap admin (added via the legacy token)
    status      text not null default 'invited',      -- 'invited' | 'active' | 'revoked'
    created_at  timestamptz not null default now(),
    revoked_at  timestamptz
);

create unique index if not exists admins_user_org_active_idx
    on kryex.admins (user_id, org_id) where status <> 'revoked';

create index if not exists admins_org_idx
    on kryex.admins (org_id);

comment on table kryex.admins is
    'Console admins, distinct from kryex.profiles (engineers with a '
    'license). A row here means this Supabase account may authenticate to '
    'the kryex-admin console for this org. status tracks invited, active, '
    'and revoked. Revoked rows are kept for history, never hard-deleted.';
