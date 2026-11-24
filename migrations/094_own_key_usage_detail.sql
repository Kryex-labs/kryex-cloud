-- Own-key usage for everyone (Deepak, 2026-11-24: "save all data in our server so we can keep track"): what each call
-- made with a person's own model key cost, and where it came from, so Settings > Usage can show money by session and
-- by prompt (the cost breakdown) on every device. Additive only: new nullable columns + two indexes.
--   calc_cost_usd / calc_source  the list-price figure when the provider reported no cost ("list_price")
--   conv_id / turn_id            which conversation and turn (random ids, no content)
--   kind                         reply | subagent | title | compression | next_prompt ...
--   surface                      code | chat
--   key_id                       the kryex.user_api_keys row the key is saved under (null: only on that computer)
alter table kryex.own_key_usage add column if not exists calc_cost_usd numeric(18, 10);
alter table kryex.own_key_usage add column if not exists calc_source text;
alter table kryex.own_key_usage add column if not exists conv_id text;
alter table kryex.own_key_usage add column if not exists turn_id text;
alter table kryex.own_key_usage add column if not exists kind text;
alter table kryex.own_key_usage add column if not exists surface text;
alter table kryex.own_key_usage add column if not exists key_id uuid;
create index if not exists own_key_usage_user_ts_idx on kryex.own_key_usage (user_id, ts);
create index if not exists own_key_usage_user_conv_idx on kryex.own_key_usage (user_id, conv_id) where conv_id is not null;

-- Keys kept for the person's own computers (Deepak, 2026-11-24: "keep all in the cloud ... keep encrypted"): a desktop
-- connection Kryex's servers never call (a custom address: Ollama, LM Studio, a company proxy, Azure, Bedrock, Vertex
-- ...), provider "custom". kind (the desktop's provider id) and host (the address's host[:port] -- never its path or
-- query, which can carry a token) are readable for the lists; everything else, secrets included, stays sealed.
alter table kryex.user_api_keys add column if not exists kind text;
alter table kryex.user_api_keys add column if not exists host text;
