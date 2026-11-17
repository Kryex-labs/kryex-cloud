-- 086: which Kryex app a record came from, so the Kryex Admin console can show the desktop app and Kryex on the web
-- (app.kryexlabs.com) apart (app/client_filter.py). Recorded from the licence the call came with: claim client "web"
-- = a Kryex web cloud machine, anything else = the Kryex Code desktop app. NULL = recorded before this migration: the
-- console labels those rows by the person's devices and marks the numbers "estimated before <first recorded day>".
--   gateway_usage.client    desktop | web         (every model call through Kryex Server)
--   gateway_usage.surface   chat | code | NULL    (only when the app says which mode the call came from)
--   own_key_usage.client    desktop | web         (own-key calls the app reports)
--   feedback.client         desktop | web
--   artifact_shares.client  desktop | web
-- Nullable, no default, no rewrite of existing rows: adding them is instant on a large table. Safe to re-run.
alter table kryex.gateway_usage add column if not exists client text;
alter table kryex.gateway_usage add column if not exists surface text;
alter table kryex.own_key_usage add column if not exists client text;
alter table kryex.feedback add column if not exists client text;
alter table kryex.artifact_shares add column if not exists client text;

-- "Recorded since": the first call that carries a client (min over a small partial index, not a table scan).
create index if not exists gateway_usage_client_ts on kryex.gateway_usage (ts) where client is not null;
