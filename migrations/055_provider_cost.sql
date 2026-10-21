-- 055: real money, only as the provider reports it.
--
-- Two sources, never mixed and never estimated:
--
--   1. Per request -- gateway_usage.cost_usd. Written only when the upstream's own response says what
--      it charged for that call. Today that is OpenRouter: every response carries usage.cost (credits,
--      1 credit = 1 USD), already net of prompt-cache discounts. cost_source names who said so. NULL
--      means "the provider did not tell us", never zero.
--
--   2. Per day -- kryex.provider_costs. The provider's own bill, pulled from its billing API. Today
--      that is Anthropic's Admin cost report (daily buckets, per model and token type, in cents).
--      One row per (provider, day, line) exactly as billed; a refresh replaces a day's rows whole.
--
-- Providers that report neither (Azure, AWS Bedrock, Mistral) get no money figure at all.
--
-- Additive and idempotent; the code checks for these columns/tables before using them.
-- Apply with scripts/apply_migration.py.

alter table kryex.gateway_usage add column if not exists cost_usd numeric(18, 10);
alter table kryex.gateway_usage add column if not exists cost_source text;

-- Model health / Spend filter by time first; every other index here leads with user or model.
create index if not exists gateway_usage_ts_idx on kryex.gateway_usage (ts);

create table if not exists kryex.provider_costs (
    provider      text not null,                 -- 'anthropic'
    day           date not null,                 -- UTC day the provider billed it on
    line          text not null,                 -- stable key of the billed line within the day
    workspace_id  text,                          -- provider workspace (null = default workspace)
    model         text,                          -- upstream model id as billed, when the line has one
    cost_type     text,                          -- tokens | web_search | code_execution | ...
    token_type    text,                          -- uncached_input_tokens | cache_read_input_tokens | ...
    description   text not null default '',
    amount_usd    numeric(18, 10) not null,
    fetched_at    timestamptz not null default now(),
    primary key (provider, day, line)
);
create index if not exists provider_costs_day_idx on kryex.provider_costs (day);

-- When each provider's bill was last pulled, and what went wrong if it failed.
create table if not exists kryex.provider_cost_sync (
    provider      text primary key,
    last_ok       timestamptz,
    last_error    text,
    last_error_at timestamptz,
    covered_from  date,
    covered_to    date
);

revoke all on kryex.provider_costs from anon, authenticated;
revoke all on kryex.provider_cost_sync from anon, authenticated;
