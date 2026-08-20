-- 007: Device binding and per-device revocation.
--
-- PROBLEM
-- A license JWT is a 24-hour bearer token with no binding to anything. Copied
-- to another machine it works there, as that user, until it expires. The only
-- existing revocation is account-level: license_user() re-checks
-- profiles.status on every call, so suspending a user takes effect on the very
-- next request — but that kills ALL of a person's devices, which is the wrong
-- instrument for "my laptop was stolen" or "I signed in on a shared machine".
--
-- WHAT THIS ADDS
-- A device registry, written once per license issuance (i.e. about once a day
-- per device), plus a revocation timestamp an admin or the user can set. A
-- token carrying a device_id whose row is revoked is rejected on its next call.
--
-- WHAT THIS DOES *NOT* CLAIM
-- This is binding by identifier, not cryptographic proof of possession. Someone
-- who copies BOTH the token and the device id can still present them together.
-- The honest value is visibility and revocability: you can SEE the devices
-- holding live tokens and kill one without disturbing the others. True
-- proof-of-possession needs mTLS or DPoP-style request signing, which is a much
-- larger change and is noted as future hardening rather than pretended here.
--
-- STRICTLY ADDITIVE AND IDEMPOTENT. Nothing existing changes behaviour:
--   * tokens minted before this carry no device_id and keep working
--   * a device_id with no row is treated as not-revoked (fail open on ABSENCE,
--     closed on explicit revocation) so a client that registers late is never
--     locked out by a race
--   * the whole file is safe to re-run

create table if not exists kryex.devices (
    id             bigint generated always as identity primary key,
    user_id        uuid not null references kryex.profiles(user_id) on delete cascade,
    device_id      text not null,            -- client-generated, stable, opaque
    label          text not null default '', -- "DESKTOP-7F2A · Windows" for the UI
    platform       text not null default '',
    app_version    text not null default '',
    first_seen_at  timestamptz not null default now(),
    last_seen_at   timestamptz not null default now(),
    last_ip        text,
    revoked_at     timestamptz,
    revoked_by     text,
    unique (user_id, device_id)
);

-- The hot path joins on (user_id, device_id) and only cares about live rows.
create index if not exists devices_user_idx
    on kryex.devices(user_id);
create index if not exists devices_active_idx
    on kryex.devices(user_id, device_id) where revoked_at is null;

comment on table kryex.devices is
    'Devices holding issued licenses. Written at /license/exchange (~once per '
    'day per device), read on every gateway call as part of the existing '
    'profile-status lookup. Revoking a row invalidates that device''s token on '
    'its next request without touching the user''s other devices.';
