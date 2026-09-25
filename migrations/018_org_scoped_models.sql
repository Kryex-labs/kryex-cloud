-- 018: models belong to a tenant (org), and carry what the LLM config page edits.
--
-- Until now the model catalog was ONE global list: a model marked open_to_all was visible to
-- every user in every org, and nothing tied a model to the org that configured it. With more
-- than one tenant that cannot stay. Now every model has an owning org; open_to_all means
-- "everyone in the OWNING org". An explicit per-user grant (user_model_access) is still always
-- honoured, so access an admin already gave someone does not silently disappear.
--
-- All columns are additive. Old code ignores them, so this is safe to apply BEFORE the new
-- gateway code is deployed. org_id is nullable: NULL keeps the old "shared across all orgs"
-- behaviour for any row that has not been assigned an owner.
--
--   org_id         the owning tenant (kryex.orgs.id)
--   provider       what the admin picked on the config page (openrouter, azure-openai, ...);
--                  kind stays the wire protocol the gateway uses
--   extra_headers  custom request headers sent upstream on every call (APIM, corporate gateways)
--   inputs         what the model accepts: text, image, or image+pdf. Empty = unknown, and clients
--                  keep their own best guess exactly as before

alter table kryex.gateway_models
    add column if not exists org_id        uuid references kryex.orgs(id),
    add column if not exists provider      text  not null default '',
    add column if not exists extra_headers jsonb not null default '{}'::jsonb,
    add column if not exists inputs        text  not null default '';

create index if not exists gateway_models_org_idx on kryex.gateway_models (org_id);
