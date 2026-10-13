-- Model-call doctor (app/model_health.py): problems Kryex detects on its own
-- with a Kryex-managed model (the provider rejects Kryex's key, the model was
-- retired, the account ran out of credits, requests keep being refused,
-- the provider is down). One OPEN incident per (model, kind); repeats bump
-- occurrences / last_seen / affected users. Staff get one email per incident.
-- Additive only.
create table if not exists kryex.model_incidents (
    id              bigserial primary key,
    model_key       text not null,
    kind            text not null,
    title           text not null,
    detail          text not null default '',
    upstream_status integer,
    status          text not null default 'open' check (status in ('open', 'resolved')),
    first_seen      timestamptz not null default now(),
    last_seen       timestamptz not null default now(),
    occurrences     integer not null default 1,
    affected_users  uuid[] not null default '{}',
    notified_at     timestamptz,
    resolved_at     timestamptz,
    resolved_by     text
);
create unique index if not exists model_incidents_open_uq
    on kryex.model_incidents (model_key, kind) where status = 'open';
create index if not exists model_incidents_seen_idx on kryex.model_incidents (last_seen desc);

revoke all on kryex.model_incidents from anon, authenticated;
revoke all on sequence kryex.model_incidents_id_seq from anon, authenticated;
