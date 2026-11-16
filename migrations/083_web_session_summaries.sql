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

-- Computers allowed to open the person's cloud machine (Kryex Code desktop). Default: none. A computer's first attempt
-- records it as 'requested' (and emails the person); only the person's browser (broker-signed routes) can allow
-- it, or deny/remove it: 'denied' is kept, so it never comes back as a new request. Every pass is
-- refused for a computer that isn't 'allowed'. mint_hour / mint_count: the per-computer pass rate limit.
create table if not exists kryex.web_desktop_pairs (
    user_id       uuid not null references auth.users(id) on delete cascade,
    device_id     text not null,
    status        text not null default 'requested' check (status in ('requested', 'allowed', 'denied')),
    name          text not null default '',
    platform      text not null default '',
    first_ip      text not null default '',
    last_ip       text not null default '',
    place         text not null default '',          -- approximate city/region (load balancer geo header)
    requested_at  timestamptz not null default now(),
    allowed_at    timestamptz,
    last_used_at  timestamptz,
    notified_at   timestamptz,
    mint_hour     bigint not null default 0,
    mint_count    integer not null default 0,
    primary key (user_id, device_id)
);
