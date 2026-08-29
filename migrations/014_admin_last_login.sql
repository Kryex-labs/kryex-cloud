-- 014: Track when a console admin last actually signed in.
--
-- PROBLEM
-- kryex-admin's new Account page shows "last login" -- there was nowhere
-- to read that from. created_at (already on kryex.admins) is when the
-- row was first created (invited or bootstrapped), not when this person
-- last actually authenticated -- those can differ by months for anyone
-- who signed in more than once.
--
-- WHAT THIS ADDS
-- One nullable timestamp, updated ONLY from the real password-login
-- endpoint (admin_session in app/admin_api.py) -- not from every
-- Bearer-authenticated request (that path, _verify_admin_bearer, runs on
-- EVERY gated API call, and writing here on every one of those would be
-- real, unnecessary write amplification for a field that means "when did
-- you last sign in," not "when did you last do anything").
--
-- Nullable and NOT backfilled: an admin who has never completed a real
-- password login (still mid-invite, or has only ever used the legacy
-- break-glass token) genuinely has no last-login to report -- NULL is the
-- honest value, not a fabricated one.
--
-- STRICTLY ADDITIVE. Nothing existing reads from or depends on this
-- column yet; admin_session starts writing to it in the same change that
-- adds this migration.

alter table kryex.admins add column if not exists
    last_login_at timestamptz;

comment on column kryex.admins.last_login_at is
    'When this admin last completed a real password login via
    POST /admin/session -- NULL if they never have (still mid-invite, or
    have only ever used the legacy break-glass token). Not updated by
    every authenticated request, only by an actual sign-in.';
