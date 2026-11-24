-- 095: why an own-key call failed, for Kryex Admin > Own models (Kryex Labs staff). Deepak, 2026-11-25: "when any user
-- connects their own API key ... how the health, any issue". The provider's short reason (status, kind, its message,
-- at most 300 characters; never the prompt, the reply or a key) on a FAILED call only. Additive + idempotent.
alter table kryex.own_key_usage add column if not exists error text;
create index if not exists own_key_usage_ts_idx on kryex.own_key_usage (ts);
