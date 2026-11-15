-- 082: which app started a personal connector sign-in: 'desktop' (Kryex Code on a computer) or 'web' (a Kryex web
-- cloud machine, app.kryexlabs.com). The page GitHub/Google/... return to uses it to send the person back to the
-- right place: the desktop app (kryex://) or their browser tab -- never the desktop app for a web sign-in.
-- Safe to re-run.
alter table kryex.connector_oauth_states add column if not exists client text not null default 'desktop';
