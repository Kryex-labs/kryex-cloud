-- 019: what a call's prompt was made of, measured at the gateway.
--
-- The desktop app shows, per model, how much of the prompt is "System tools", "System prompt" and
-- "MCP tools" (an estimate: characters / 4, the same discipline as every other token number there).
-- The cloud only ever recorded total tokens in and out, so an admin could not see that split for the
-- models Kryex serves. The gateway sees the whole request, so it now records the split per call.
--
-- All three are estimates in tokens, and NULL for every call made before this migration (unknown, never
-- guessed). A NULL is simply left out of the averages the console shows.
--
-- The index serves the console's per-model usage view (one model over a date range).

alter table kryex.gateway_usage
    add column if not exists sys_prompt_tokens integer,
    add column if not exists sys_tools_tokens  integer,
    add column if not exists mcp_tools_tokens  integer;

create index if not exists gateway_usage_model_ts_idx on kryex.gateway_usage (model, ts);
