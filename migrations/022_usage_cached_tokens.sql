-- 022: cached prompt tokens per call.
--
-- Providers that cache a repeated prompt prefix (Bedrock's OpenAI-compatible endpoint does, for several models)
-- report how many of the prompt tokens were served from cache. Recording it per call lets the cache-hit ratio,
-- and so the real spend, be measured instead of assumed. NULL = the provider did not say (never guessed).
-- Additive and instant: one nullable column, no rewrite.

alter table kryex.gateway_usage
    add column if not exists tokens_cached integer;
