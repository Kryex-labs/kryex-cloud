-- 083: the session list of a person's Kryex web cloud machine, so the Kryex Code desktop app can list their cloud
-- sessions without waking the machine (app/web_desktop.py). One row per person: id, title, Chat/Code, repo,
-- updated_at, status per session -- never content. Written only by the machine (machine credential), read only with
-- that person's desktop licence. Gone with the account. Safe to re-run.
create table if not exists kryex.web_session_summaries (
    user_id     uuid primary key references auth.users(id) on delete cascade,
    device_id   text not null,
    sessions    jsonb not null default '[]'::jsonb,
    updated_at  timestamptz not null default now()
);
