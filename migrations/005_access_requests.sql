-- User-initiated "please grant me more access" requests, raised from the
-- extension when a chat call hits a quota 429 (either the tier-wide daily
-- cap or a per-model admin override). Admin sees these under the Manage
-- Models page and can jump straight to that user/model to resolve it.
create table kryex.access_requests (
    id            bigint generated always as identity primary key,
    user_id       uuid not null references kryex.profiles(user_id) on delete cascade,
    model_key     text not null references kryex.gateway_models(key) on delete cascade,
    status        text not null default 'pending',   -- pending | granted | dismissed
    created_at    timestamptz not null default now(),
    resolved_at   timestamptz,
    resolved_by   text
);
create index access_requests_user_idx on kryex.access_requests(user_id);
create index access_requests_status_idx on kryex.access_requests(status, created_at);

-- Only one OPEN request per (user, model) at a time — clicking "request
-- access" again while one is already pending is a no-op, not a duplicate.
create unique index access_requests_one_pending_idx
    on kryex.access_requests(user_id, model_key) where status = 'pending';

revoke all on kryex.access_requests from anon, authenticated;
