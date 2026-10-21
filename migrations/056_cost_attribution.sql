-- 056: split the provider's real bill across the people who caused it, from the provider's own numbers.
--
-- Anthropic bills per day, model, token type (fresh input, cache reads, 5-minute cache writes, 1-hour
-- cache writes, output) and context tier (0-200k / 200k-1M). Its usage report counts the same tokens
-- per API key. So for every (day, model, tier, token type):
--
--     rate = what Anthropic billed / tokens Anthropic counted          (the price actually charged)
--
-- and each Kryex call costs its own recorded tokens x those rates. Anthropic usage on keys that are not
-- Kryex Server's is reported as "other usage on this account", never pushed onto Kryex users.
--
--   gateway_usage.tokens_cache_write_1h   1-hour cache writes of the call (the rest of tokens_cache_write
--                                         are 5-minute writes); NULL on calls recorded before this
--   provider_costs.band                   context tier of a billed line
--   provider_usage                        tokens per (day, model, tier, API key), as the provider counted
--   provider_api_keys                     the provider account's keys, and which Kryex models use each
--
-- gateway_usage.cost_source gains 'anthropic_bill' (exact split) and 'anthropic_bill_blended' (a call
-- recorded before 1-hour writes were tracked: its cache writes use the day's blended write rate).
--
-- Additive and idempotent. Apply with scripts/apply_migration.py.

alter table kryex.gateway_usage add column if not exists tokens_cache_write_1h integer;

alter table kryex.provider_costs add column if not exists band text;

create table if not exists kryex.provider_usage (
    provider      text not null,
    day           date not null,
    model         text not null,
    band          text not null,                 -- 0-200k | 200k-1M
    api_key_id    text not null default '',      -- '' = no key (Console / playground)
    uncached      bigint not null default 0,
    cache_read    bigint not null default 0,
    write_5m      bigint not null default 0,
    write_1h      bigint not null default 0,
    output        bigint not null default 0,
    web_search    integer not null default 0,
    fetched_at    timestamptz not null default now(),
    primary key (provider, day, model, band, api_key_id)
);
create index if not exists provider_usage_day_idx on kryex.provider_usage (day);

create table if not exists kryex.provider_api_keys (
    provider      text not null,
    api_key_id    text not null,
    name          text not null default '',
    hint          text not null default '',      -- the provider's own redacted hint, e.g. sk-ant-api03-R2D...igAA
    status        text not null default '',
    kryex_models  text[] not null default '{}',  -- Kryex model keys whose stored key is this one
    fetched_at    timestamptz not null default now(),
    primary key (provider, api_key_id)
);

revoke all on kryex.provider_usage from anon, authenticated;
revoke all on kryex.provider_api_keys from anon, authenticated;
