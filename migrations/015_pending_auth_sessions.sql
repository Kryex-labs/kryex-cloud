-- Replaces auth_pages.py's in-memory _oauth_store with a durable table.
-- Real live bug: an in-memory dict is wiped by every Railway redeploy
-- (which happens on every push, including the ones that shipped this same
-- flow) -- a user mid-way through browser sign-in (waiting on an email,
-- typing a code) got "Sign-in session expired" not because their code was
-- wrong or their TTL genuinely lapsed, but because the process restarted
-- underneath them and the whole store vanished. This table survives that.
create table if not exists kryex.pending_auth_sessions (
    state       text primary key,
    tokens      jsonb,
    created_at  timestamptz not null default now()
);

revoke all on kryex.pending_auth_sessions from anon, authenticated;
