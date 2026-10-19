-- 052: OPTIONAL per-model effort settings (an override -- normally leave both empty).
--
-- Effort levels (app/effort_caps.py) are what a person picks to make a model think
-- more or less before answering: off, low, medium, high, xhigh ("Extra"), max, or
-- "on" for models that can only switch thinking on or off. Which levels a model
-- offers is worked out from the model itself; nothing needs to be entered here.
--
-- These two columns let an admin narrow it for ONE model:
--   effort_levels   the levels members may use on this model, low -> high.
--                   null (the default) = every level the model offers.
--   effort_default  the level a member gets when they haven't picked one.
--                   '' (the default) = automatic: the model's own default, moved
--                   into the allowed levels if it falls outside them.
-- The org-wide and per-person effort policy (orgs/profiles settings->kryex_code->
-- effort_levels) still applies on top of this, per person. Kryex's own free models
-- are held to Off, Low and Medium unless Kryex staff set levels here.
--
--     POST /admin/models/effort  {key, levels, default}
-- or directly:
--     update kryex.gateway_models
--        set effort_levels = array['low','medium','high'], effort_default = 'medium'
--      where key = 'kryex/opus-5.5';
--
-- Nothing reads these columns positionally: the code checks they exist first, so a
-- database without this migration keeps working (just without per-model settings).

alter table kryex.gateway_models add column if not exists effort_levels text[];
alter table kryex.gateway_models add column if not exists effort_default text not null default '';
