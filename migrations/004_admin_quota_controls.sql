-- Per-user, per-model quota overrides set by admin — display name says it all:
-- when a row exists here for (user_id, model_key), it REPLACES the tier-based
-- global daily quota for that specific model. No row = unchanged existing
-- behavior (global QUOTA_CLASSES[tier], midnight UTC reset via quota_counters).
--
-- reset_hours makes the reset window admin-configurable per user (e.g. 3h,
-- 4h, 24h) instead of the hardcoded midnight-UTC calendar day. window_start /
-- tokens_used track the current rolling window; the gateway resets them
-- lazily (on the next check/record) once the window has elapsed — no cron
-- job needed, same pattern the existing day-keyed quota_counters table uses.
create table kryex.user_model_quota (
    user_id       uuid not null references kryex.profiles(user_id) on delete cascade,
    model_key     text not null references kryex.gateway_models(key) on delete cascade,
    limit_tokens  bigint not null,              -- 0 = unlimited
    reset_hours   int not null default 24,
    window_start  timestamptz not null default now(),
    tokens_used   bigint not null default 0,
    updated_by    text not null default 'admin',
    updated_at    timestamptz not null default now(),
    primary key (user_id, model_key)
);
create index user_model_quota_user_idx on kryex.user_model_quota(user_id);

revoke all on kryex.user_model_quota from anon, authenticated;
