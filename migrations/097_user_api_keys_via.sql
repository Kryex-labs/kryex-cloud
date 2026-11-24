-- 097: how each own key reached the account, for Kryex Admin > Own models (Deepak, 2026-11-25: "is that Kryex's direct
-- Connect OpenRouter or they adding their manual API key -- that should be mentioned"). Additive + idempotent.
--   connect_web      Kryex's Connect OpenRouter sign-in on the web (POST /v1/chat/keys/openrouter: Kryex made the key)
--   connect_desktop  Kryex's Connect OpenRouter sign-in in the desktop app (the app saves the key it was given)
--   pasted           a key the person typed / pasted in Settings > Models
--   desktop          a key the desktop app copied up from its own model list
alter table kryex.user_api_keys add column if not exists via text;
-- Rows made before this column: every OpenRouter row with Connect's label came from Connect OpenRouter on the web --
-- checked one by one on 2026-11-25 against the request that created it (POST /v1/chat/keys/openrouter). The rest: pasted.
update kryex.user_api_keys set via = 'connect_web'
 where via is null and provider = 'openrouter'
   and label in ('OpenRouter', 'OpenRouter · connected on the web');
update kryex.user_api_keys set via = 'pasted' where via is null;
