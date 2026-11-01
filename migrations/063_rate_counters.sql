-- 063: rate counters for Kryex's free-plan guard (app/free_guard.py).
--
-- One row per (key, time bucket): how many requests a free account made to Kryex's free models in a minute or an
-- hour, how many of those were refused for coming too fast, and how many sign-ins an IP started. Shared by every
-- Cloud Run instance, so the limits hold however many instances are running. Rows older than a day are deleted by
-- the guard itself as it goes.
--
-- Additive: one new table, nothing else changes.

create table if not exists kryex.rate_counters (
    key     text not null,
    bucket  timestamptz not null,
    n       integer not null default 0,
    primary key (key, bucket)
);

create index if not exists rate_counters_bucket_idx on kryex.rate_counters (bucket);

revoke all on kryex.rate_counters from anon, authenticated;
