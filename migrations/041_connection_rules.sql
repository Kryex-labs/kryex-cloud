-- Admin rules per connection (Connections page > Tools). Additive only.
--   {"operations": {"delete": "block", "schema": "ask", ...},   -- SQL operations: allow (default) | ask | block
--    "tables": [{"name": "payments", "rule": "read_only"}]}     -- blocked | read_only | ask_changes
-- A ceiling over every grant: a rule can hold or block a call a grant would
-- allow, never allow one a grant would not. Checked server-side on every call
-- (policy.evaluate_sql_rules). Tool-shaped connections keep using the
-- per-tool connection_tools.org_policy (migration 037).
alter table kryex.connections add column if not exists rules jsonb not null default '{}'::jsonb;
