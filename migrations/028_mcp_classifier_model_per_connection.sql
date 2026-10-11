-- Lets an admin pick a specific classifier model PER mcp connection (the new
-- registration wizard's "select a model for grouping" step), instead of only
-- the one org-wide orgs.settings.mcp_classifier.model_key. _get_classifier_cfg
-- in org_api.py prefers this column when set, falling back to the org-wide
-- setting, falling back to the deterministic floor -- exactly the same
-- degrade-safe chain that already existed, just with one more preference
-- ahead of it. Purely additive, null-default, zero behavior change for any
-- connection that doesn't set it.
alter table kryex.connections add column if not exists classifier_model_key text;
