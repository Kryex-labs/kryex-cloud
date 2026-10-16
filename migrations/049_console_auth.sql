-- 049: admin console sign-in methods -- organization SSO, "Continue with
-- Google" (invited admins only), and authenticator-app codes (TOTP) for
-- password sign-ins. See app/console_auth.py. Additive only.

-- How each console session was created. Enforced on EVERY admin request
-- (admin_api._verify_admin_bearer), not just at the login page -- tokens
-- obtained straight from the identity service, around this console's login,
-- carry no row here and so can't satisfy a two-step or SSO requirement.
create table if not exists kryex.admin_sessions (
    session_id  text primary key,
    user_id     uuid not null,
    method      text not null check (method in ('password', 'password_mfa', 'google', 'sso')),
    created_at  timestamptz not null default now()
);
create index if not exists admin_sessions_user_idx on kryex.admin_sessions(user_id);

-- Authenticator-app two-step verification for one person (console admin or
-- Kryex Labs platform staff). secret is sealed (crypto_vault); recovery
-- codes are stored only as SHA-256 hashes, each usable once.
create table if not exists kryex.admin_mfa (
    user_id         uuid primary key,
    secret          text not null,
    enabled         boolean not null default false,
    last_step       bigint not null default 0,
    recovery_hashes jsonb not null default '[]'::jsonb,
    created_at      timestamptz not null default now(),
    enabled_at      timestamptz
);

-- A password sign-in waiting for its authenticator code (5-minute life,
-- single use, a few attempts), and a console-bound SSO / Google sign-in
-- waiting to be exchanged by the console.
create table if not exists kryex.admin_login_tickets (
    ticket      text primary key,
    kind        text not null check (kind in ('mfa', 'console_oauth')),
    user_id     uuid,
    method      text not null default '',
    payload     jsonb not null default '{}'::jsonb,
    attempts    integer not null default 0,
    created_at  timestamptz not null default now()
);

-- "Require SSO for the admin console", with named break-glass admins who
-- keep password (+ authenticator) access so a broken provider can't lock
-- the organization out of its own console.
alter table kryex.sso_configs add column if not exists console_require_sso boolean not null default false;
alter table kryex.sso_configs add column if not exists console_breakglass jsonb not null default '[]'::jsonb;

revoke all on kryex.admin_sessions, kryex.admin_mfa, kryex.admin_login_tickets from anon, authenticated;
