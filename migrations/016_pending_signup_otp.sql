-- Same fix as 015_pending_auth_sessions.sql, same reason: main.py's
-- _pending_signup_otp was still a plain in-memory dict, wiped by every
-- Railway redeploy regardless of TTL. Moving it here before it bites the
-- same way _oauth_store did.
create table if not exists kryex.pending_signup_otp (
    email       text primary key,
    otp         text not null,
    created_at  timestamptz not null default now()
);

revoke all on kryex.pending_signup_otp from anon, authenticated;
