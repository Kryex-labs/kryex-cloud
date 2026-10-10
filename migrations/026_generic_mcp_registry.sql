-- 026: Generic-MCP connection registry columns.
--
-- Part 2 of the generic-MCP governance feature (025 built the credential
-- vault; this adds the columns an admin-registered, introspectable generic
-- MCP connection needs). STRICTLY ADDITIVE, same discipline as 025 —
-- existing connection types (postgres/mysql/.../browser_mcp/web_research)
-- are completely unaffected; every new column has a safe default.
alter table kryex.connections add column if not exists transport text
    not null default 'http' check (transport in ('http', 'sse'));
alter table kryex.connections add column if not exists allow_insecure_transport
    boolean not null default false;
alter table kryex.connections add column if not exists discovery_status text
    not null default 'pending' check (discovery_status in ('pending', 'ok', 'error'));
alter table kryex.connections add column if not exists discovery_error text;

-- schema_hash is the Flow-C drift signal: recomputed every discovery run,
-- a change forces the tool back to 'quarantined' (existing column)
-- regardless of any prior approval. suggested_op_class/classifier_reason
-- are the LLM-or-floor recommendation, kept separate from the existing
-- op_class column (which stays the ADMIN-APPROVED, enforced tier) so an
-- admin override is distinguishable from the model's guess in the audit
-- trail, not overwritten by it.
alter table kryex.connection_tools add column if not exists schema_hash text not null default '';
alter table kryex.connection_tools add column if not exists suggested_op_class text
    check (suggested_op_class in ('read', 'write', 'admin'));
alter table kryex.connection_tools add column if not exists classifier_reason text not null default '';
alter table kryex.connection_tools add column if not exists approved_by text;
alter table kryex.connection_tools add column if not exists approved_at timestamptz;
