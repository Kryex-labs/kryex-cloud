-- 048: how long an SSO sign-in stays valid before the person must sign in
-- through the identity provider again (so someone disabled there loses
-- Kryex access within this time). Additive only.
alter table kryex.sso_configs
    add column if not exists session_max_hours integer not null default 168;
