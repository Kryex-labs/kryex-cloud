-- 076: a pending sign-in (state) is tied to whoever started it (app/auth_pages.py).
-- 2026-11-15 audit: anyone could mint a state, get a victim to finish a sign-in (a link to the sign-in page, or a
-- genuine reset email) and collect the victim's session by polling.
--   creator_net    network (/24, /64) that started the sign-in; a browser on another network must confirm first,
--                  and the session is only stored from the creator's or the confirmed network
--   confirmed_net  network whose browser confirmed "yes, I started this"
--   poll_key_hash  sha256 of a secret only the starting app knows (newer apps): required to collect the session
-- Rows from before this (all three empty) keep the old behaviour until they expire (minutes).
alter table kryex.pending_auth_sessions add column if not exists creator_net   text not null default '';
alter table kryex.pending_auth_sessions add column if not exists confirmed_net text not null default '';
alter table kryex.pending_auth_sessions add column if not exists poll_key_hash text not null default '';
