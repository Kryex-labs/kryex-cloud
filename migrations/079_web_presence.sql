-- 079: Kryex Code on the web (app.kryexlabs.com, app/web_client.py).
-- Each person's cloud machine shares ONE outbound address (our Cloud NAT), so the free plan's network rules judge the
-- network of the person's BROWSER instead. The kryex-web broker (the only public entry, the one that sees the browser)
-- reports it, signed, while the browser is connected: POST /web/presence.
--   ip       the browser's real address, as the broker saw it
--   seen_at  last report; free models on a web machine need it within 30 minutes, a licence within 24 hours
-- One row per (person, machine); gone with the account. Safe to re-run.
create table if not exists kryex.web_presence (
    -- auth.users, not kryex.profiles: the broker reports the browser BEFORE the first licence exchange creates the profile
    user_id    uuid not null references auth.users(id) on delete cascade,
    device_id  text not null,
    ip         text not null,
    seen_at    timestamptz not null default now(),
    primary key (user_id, device_id)
);
