-- 020: token limits you can actually configure.
--
-- Until now the only limits were (a) a fixed per-tier daily pool (free 100k, pro 1M, in code) and
-- (b) per-user-per-model overrides. Neither was editable as a default, and the pool was charged for
-- every model, so heavy use of one expensive model could lock a user out of the cheap ones.
--
-- Three layers now, most specific wins:
--   1. user_model_quota (existing)      one user, one model
--   2. gateway_models.default_*          every user of the org, one model     (new)
--   3. the overall pool                  models with neither of the above     (new, editable)
--        user_pool_quota                 one user
--        org_pool_default                the org's default for a tier (free/pro/enterprise)
--        (no row)                        1,000,000 tokens per day (enterprise: unlimited)
-- A model governed by layer 1 or 2 does NOT draw from the pool, and the pool is only charged for
-- the models it governs, so the limits are independent of each other.
--
-- Everything is additive; nothing existing changes shape. limit 0 = unlimited.

alter table kryex.gateway_models
    add column if not exists default_limit_tokens bigint,
    add column if not exists default_reset_hours   int;

create table if not exists kryex.org_pool_default (
    org_id       uuid not null references kryex.orgs(id) on delete cascade,
    tier         text not null check (tier in ('free','pro','enterprise')),
    limit_tokens bigint not null check (limit_tokens >= 0),
    reset_mode   text not null default 'daily' check (reset_mode in ('daily','rolling')),
    reset_hours  int  not null default 24 check (reset_hours >= 1),
    updated_at   timestamptz not null default now(),
    primary key (org_id, tier)
);

create table if not exists kryex.user_pool_quota (
    user_id      uuid primary key references kryex.profiles(user_id) on delete cascade,
    limit_tokens bigint not null check (limit_tokens >= 0),
    reset_mode   text not null default 'daily' check (reset_mode in ('daily','rolling')),
    reset_hours  int  not null default 24 check (reset_hours >= 1),
    updated_at   timestamptz not null default now()
);

-- What each user has spent in the current window of the overall pool, and of each model that has an
-- org default. Windows are reset lazily on the next call, like user_model_quota.
create table if not exists kryex.user_pool_usage (
    user_id      uuid primary key references kryex.profiles(user_id) on delete cascade,
    window_start timestamptz not null default now(),
    tokens_used  bigint not null default 0
);

create table if not exists kryex.user_model_window (
    user_id      uuid not null references kryex.profiles(user_id) on delete cascade,
    model_key    text not null references kryex.gateway_models(key) on delete cascade,
    window_start timestamptz not null default now(),
    tokens_used  bigint not null default 0,
    primary key (user_id, model_key)
);

revoke all on kryex.org_pool_default, kryex.user_pool_quota, kryex.user_pool_usage, kryex.user_model_window
    from anon, authenticated;
