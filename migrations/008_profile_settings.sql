-- 008: Per-user Kryex Code settings.
--
-- The permission floor was org-wide only: one setting for everyone. Real orgs
-- need exceptions in both directions — a contractor held to Manual while the
-- rest of the team runs Auto, or one platform engineer allowed Bypass on a
-- machine nobody else touches.
--
-- Stored on the profile rather than as a grant row because it is not access to
-- a RESOURCE. Grants answer "may this principal reach that connection";
-- this answers "may this person let the agent act unattended", which has no
-- resource on the other side of it. Forcing it into the grants table would
-- mean inventing a fake resource_kind and teaching resolve() to special-case
-- it — a worse fit than one jsonb column.
--
-- Shape:
--   profiles.settings = {"kryex_code": {"min_permission_mode": "manual"}}
--
-- STRICTLY ADDITIVE AND IDEMPOTENT. The column is nullable and defaults to an
-- empty object, so every existing row behaves exactly as before: no per-user
-- override, org policy alone applies.

alter table kryex.profiles
    add column if not exists settings jsonb not null default '{}'::jsonb;

comment on column kryex.profiles.settings is 'Per-user product settings. kryex_code.min_permission_mode holds an individual permission floor. The effective floor is the STRICTER of this and the org-wide setting, so a per-user value can tighten but never loosen what the organization requires.';
