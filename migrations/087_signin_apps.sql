-- 087: which Kryex app a person signs in from, recorded the moment a sign-in completes (app/auth_pages.py,
-- app/client_filter.py). Before this, Kryex Cloud learned a web user existed only once their cloud machine had started
-- and their browser connected to it: someone whose machine never started (seen 2026-11-17) left no trace at all, and the
-- staff sign-up email could not say where a person came from.
--   pending_auth_sessions.app  set when a sign-in starts: 'web' (app.kryexlabs.com), 'site' (the www site's sign-in,
--                              e.g. the shared-artifact viewer), 'desktop' (the Kryex Code app). A label for staff
--                              views only: nothing is ever allowed or refused because of it.
--   signin_apps                one row per (person, app): first / last sign-in, how many. Written only after the
--                              session's token is verified with Supabase Auth. Gone with the account.
-- Backfilled from what Kryex already knows: devices (desktop app / web machine) and web presence. Safe to re-run.
alter table kryex.pending_auth_sessions add column if not exists app text;

create table if not exists kryex.signin_apps (
    user_id   uuid not null references auth.users(id) on delete cascade,
    app       text not null check (app in ('web', 'desktop', 'site')),
    first_at  timestamptz not null default now(),
    last_at   timestamptz not null default now(),
    signins   integer not null default 1,
    primary key (user_id, app)
);
create index if not exists signin_apps_first_idx on kryex.signin_apps (first_at);

insert into kryex.signin_apps (user_id, app, first_at, last_at, signins)
select d.user_id, case when d.app_version = 'web' then 'web' else 'desktop' end,
       min(coalesce(d.first_seen_at, d.last_seen_at, now())), max(coalesce(d.last_seen_at, d.first_seen_at, now())), 0
  from kryex.devices d
 where exists (select 1 from auth.users u where u.id = d.user_id)
 group by 1, 2
on conflict (user_id, app) do nothing;

insert into kryex.signin_apps (user_id, app, first_at, last_at, signins)
select w.user_id, 'web', min(w.seen_at), max(w.seen_at), 0
  from kryex.web_presence w
 group by 1
on conflict (user_id, app) do nothing;

revoke all on kryex.signin_apps from anon, authenticated;
