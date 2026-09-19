-- 017: OPTIONAL per-model limits (an override -- normally leave both empty).
--
-- The desktop app learns a model's real context window by itself, exactly as
-- it does for models a user configures locally: it starts from a guess, grows
-- as conversations grow, and compresses and remembers the real limit when the
-- provider rejects a prompt that is too big. Nothing needs to be entered here
-- when a model is added, the same as adding an API key in the app.
--
-- These columns exist only for a case where the number is known for certain
-- (for example a self-hosted model started with a fixed maximum length) and
-- should be treated as fact from the first message. Both are nullable: null
-- means unknown, which is the behaviour before this migration. A value set
-- here is treated by the app as certain and stops it learning for that model,
-- so only set one you are sure of. Clear it to return to learning.
--
--     POST /admin/models/limits  {key, context_window, max_output_tokens}
-- or directly:
--     update kryex.gateway_models
--        set context_window = 200000, max_output_tokens = 32000
--      where key = 'kryex/opus-4.5';

alter table kryex.gateway_models
    add column if not exists context_window     integer,
    add column if not exists max_output_tokens  integer;
