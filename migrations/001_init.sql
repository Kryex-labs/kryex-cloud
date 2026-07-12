-- Kryex Cloud · 001_init
-- All Kryex tables live in their own schema, cleanly separated from
-- Supabase's `auth` and `public`. Identity is OWNED by Supabase Auth
-- (auth.users); kryex.profiles is our per-user row keyed by that id.
-- NOTE vs the architecture doc: no refresh_tokens table — Supabase Auth
-- owns session refresh; our license JWTs are short-lived and reissued
-- against a live Supabase session, so storing our own refresh tokens
-- would duplicate (worse) what the identity layer already does.

create schema if not exists kryex;

create table if not exists kryex.profiles (
    user_id     uuid primary key references auth.users(id) on delete cascade,
    email       text not null,
    status      text not null default 'active',        -- active | suspended
    created_at  timestamptz not null default now()
);

create table if not exists kryex.entitlements (
    id          bigint generated always as identity primary key,
    user_id     uuid not null references kryex.profiles(user_id) on delete cascade,
    tier        text not null,                          -- free | pro | enterprise
    source      text not null,                          -- coupon | billing | manual
    starts_at   timestamptz not null default now(),
    ends_at     timestamptz,                            -- null = no expiry
    created_at  timestamptz not null default now()
);
create index if not exists entitlements_user_idx on kryex.entitlements(user_id, ends_at);

create table if not exists kryex.coupons (
    code                 text primary key,              -- KRYEX-XXXX-XXXX
    entitlement_template text not null,                 -- e.g. pro_1yr_free
    minted_by            text not null default 'admin',
    minted_at            timestamptz not null default now(),
    redeemed_by          uuid references kryex.profiles(user_id),
    redeemed_at          timestamptz
);

create table if not exists kryex.gateway_usage (
    id          bigint generated always as identity primary key,
    user_id     uuid not null references kryex.profiles(user_id) on delete cascade,
    ts          timestamptz not null default now(),
    model       text not null,
    tokens_in   integer not null default 0,
    tokens_out  integer not null default 0,
    duration_ms integer not null default 0,
    status      text not null default 'ok'              -- ok | quota | upstream_error
);
create index if not exists gateway_usage_user_ts_idx on kryex.gateway_usage(user_id, ts);

create table if not exists kryex.quota_counters (
    user_id     uuid not null references kryex.profiles(user_id) on delete cascade,
    day         date not null,
    tokens_used bigint not null default 0,
    primary key (user_id, day)
);

create table if not exists kryex.telemetry_events (
    id             bigint generated always as identity primary key,
    user_id        uuid references kryex.profiles(user_id) on delete set null,
    ts             timestamptz not null default now(),
    event          text not null,                       -- enum-validated in API
    model_id       text,
    tokens_in      integer,
    tokens_out     integer,
    duration_ms    integer,
    error_category text,
    ext_version    text,
    vs_version     text
);
create index if not exists telemetry_events_ts_idx on kryex.telemetry_events(ts);

-- Lock the schema down: only the service key (service_role) may touch it.
-- The extension NEVER talks to these tables directly — always via our API.
revoke all on schema kryex from anon, authenticated;
revoke all on all tables in schema kryex from anon, authenticated;
alter default privileges in schema kryex revoke all on tables from anon, authenticated;
