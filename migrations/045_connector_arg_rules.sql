-- Argument rules on personal connectors (app/arg_rules.py): allow / ask /
-- block a tool call by what's in its arguments -- org-wide and per person,
-- the stricter wins. Connections and MCP servers keep theirs in
-- connections.rules.args / user_connection_rules.rules.args. Additive only.
alter table kryex.org_connector_policy  add column if not exists arg_rules jsonb not null default '[]'::jsonb;
alter table kryex.user_connector_policy add column if not exists arg_rules jsonb not null default '[]'::jsonb;
