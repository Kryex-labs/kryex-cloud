-- Prompt-cache WRITES per call, next to the cache reads (tokens_cached, migration 022).
-- Anthropic bills a cache write at 1.25x (5-minute) or 2x (1-hour) the base input
-- price and a cache read at 0.05-0.1x, so real spend needs both numbers. Nullable:
-- providers that don't report writes (OpenAI-style) leave it empty.
alter table kryex.gateway_usage add column if not exists tokens_cache_write integer;
