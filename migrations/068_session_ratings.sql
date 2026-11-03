-- 068: "How is Kryex doing this session?" -- one-click session ratings from Kryex Code (app/ratings_api.py).
--
-- One row per rating. The person's own words ("tell us more") are added to the same row; a fuller report sent from
-- there (screenshot, logs) is a normal kryex.feedback row linked by feedback_id. What the app sends is small and
-- plain (model, effort, app version, time and time zone); who, which device and from where are filled in by the
-- server from the licence and the request, never trusted from the client. Conversation content is never stored here.
-- Only Kryex Labs staff (platform admins) read these, through /platform/ratings.
--
-- Additive: one new table, its indexes, nothing existing changes.

create table if not exists kryex.session_ratings (
    id            bigserial primary key,
    created_at    timestamptz not null default now(),       -- exact server time (UTC)
    user_id       uuid,
    email         text not null default '',
    org_id        uuid,
    rating        text not null check (rating in ('bad', 'fine', 'good')),
    conv_id       text not null default '',                 -- the app's own session id (no content)
    reply_count   integer not null default 0,               -- replies in the session when it was rated
    trigger       text not null default 'replies',          -- 'replies' | 'error' | 'stopped'
    model         text not null default '',
    provider      text not null default '',
    effort        text not null default '',
    app_version   text not null default '',
    platform      text not null default '',
    device_id     text not null default '',
    device_label  text not null default '',
    ip            text not null default '',
    client_time   text not null default '',                 -- the person's clock, ISO with their UTC offset
    time_zone     text not null default '',                 -- IANA name, e.g. Asia/Kolkata
    locale        text not null default '',
    comment       text not null default '',
    comment_at    timestamptz,
    feedback_id   bigint references kryex.feedback(id) on delete set null,
    client_id     text,                                     -- the app's id for this rating: a retry is not a 2nd row
    context       jsonb not null default '{}'::jsonb
);

create unique index if not exists session_ratings_client_idx on kryex.session_ratings (user_id, client_id) where client_id is not null;
create index if not exists session_ratings_created_idx on kryex.session_ratings (created_at desc);
create index if not exists session_ratings_rating_idx  on kryex.session_ratings (rating, created_at desc);
create index if not exists session_ratings_user_idx    on kryex.session_ratings (user_id, created_at desc);

revoke all on kryex.session_ratings from anon, authenticated;
revoke all on sequence kryex.session_ratings_id_seq from anon, authenticated;
