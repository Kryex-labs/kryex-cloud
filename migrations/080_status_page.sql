-- 080: The public status page (kryexlabs.com/status; app/status_page.py).
-- What's working, what isn't, and everything that happened: components with a 90-day history, incidents and
-- maintenance with their updates, and the people who asked to be emailed about them.
--
--   status_components   each part of Kryex the page shows. check_url is probed every few minutes by the
--                       status-probe job (null = no URL probe: 'accounts' and 'models' are judged in code).
--                       manual_state lets staff pin a state (e.g. a broken desktop release) until cleared.
--   status_days         per component per UTC day: how many probes ran and how many failed -> the 90-day bars.
--   status_incidents    incidents and maintenance: title, impact, status, which components, when.
--   status_updates      the timeline of each incident ("Investigating", "Identified", ... "Resolved").
--   status_subscribers  email subscriptions: double opt-in (confirmed_at), one-click unsubscribe (unsub_token).
-- Safe to re-run. Service-role only, like every kryex table.

create table if not exists kryex.status_components (
    id              text primary key,
    name            text not null,
    description     text not null default '',
    sort            integer not null default 0,
    visible         boolean not null default true,
    check_url       text,
    manual_state    text check (manual_state in ('operational', 'degraded', 'partial_outage', 'major_outage', 'maintenance')),
    last_state      text not null default 'operational',
    fail_streak     integer not null default 0,
    last_checked_at timestamptz,
    last_latency_ms integer,
    last_error      text not null default ''
);

create table if not exists kryex.status_days (
    component_id text not null references kryex.status_components(id) on delete cascade,
    day          date not null,
    checks       integer not null default 0,
    failures     integer not null default 0,
    primary key (component_id, day)
);

create table if not exists kryex.status_incidents (
    id              bigserial primary key,
    kind            text not null default 'incident' check (kind in ('incident', 'maintenance')),
    title           text not null,
    impact          text not null default 'minor' check (impact in ('none', 'minor', 'major', 'critical')),
    status          text not null default 'investigating'
                    check (status in ('investigating', 'identified', 'monitoring', 'resolved',
                                      'scheduled', 'in_progress', 'completed')),
    components      text[] not null default '{}',
    started_at      timestamptz not null default now(),
    resolved_at     timestamptz,
    scheduled_for   timestamptz,
    scheduled_until timestamptz,
    created_by      text not null default '',
    created_at      timestamptz not null default now()
);
create index if not exists status_incidents_started_idx on kryex.status_incidents (started_at desc);

create table if not exists kryex.status_updates (
    id          bigserial primary key,
    incident_id bigint not null references kryex.status_incidents(id) on delete cascade,
    status      text not null,
    body        text not null,
    created_at  timestamptz not null default now(),
    created_by  text not null default '',
    notified_at timestamptz
);
create index if not exists status_updates_incident_idx on kryex.status_updates (incident_id, created_at);

create table if not exists kryex.status_subscribers (
    id              bigserial primary key,
    email           text not null unique,
    confirm_token   text not null unique,
    unsub_token     text not null unique,
    confirmed_at    timestamptz,
    confirm_sent_at timestamptz,
    created_at      timestamptz not null default now()
);

-- What the page shows. 'web' (Kryex Code on the web, app.kryexlabs.com) is hidden until it launches.
insert into kryex.status_components (id, name, description, sort, visible, check_url) values
    ('website',  'Website',                 'kryexlabs.com, the docs and the downloads page',            10, true,  'https://www.kryexlabs.com/'),
    ('desktop',  'Kryex Code desktop app',  'Installers, updates and the published app releases',          20, true,  null),
    ('accounts', 'Sign-in & accounts',      'Signing in, licenses and your Kryex account',                 30, true,  null),
    ('models',   'Kryex models',            'The Kryex-hosted models in Kryex Code',                       40, true,  null),
    ('admin',    'Kryex Admin',             'The admin console for organizations',                         50, true,  'https://kryex-admin.vercel.app/login'),
    ('web',      'Kryex Code on the web',   'app.kryexlabs.com',                                           60, false, 'https://app.kryexlabs.com/')
on conflict (id) do nothing;

revoke all on kryex.status_components, kryex.status_days, kryex.status_incidents, kryex.status_updates,
              kryex.status_subscribers from anon, authenticated;
revoke all on sequence kryex.status_incidents_id_seq, kryex.status_updates_id_seq, kryex.status_subscribers_id_seq
       from anon, authenticated;
