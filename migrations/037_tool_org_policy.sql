-- Org-wide policy per tool on an org MCP server: a ceiling no individual or
-- group grant can exceed.
--   allowed   grants decide (today's behaviour; the default)
--   approval  every call is held for an admin, even when a grant allows it
--   blocked   nobody can call it, whatever their grants say
-- Groups (kryex.groups / group_members, migration 006) get console
-- management in this release; the policy engine already resolves them.
alter table kryex.connection_tools add column if not exists org_policy text not null default 'allowed';
alter table kryex.connection_tools drop constraint if exists connection_tools_org_policy_check;
alter table kryex.connection_tools add constraint connection_tools_org_policy_check
    check (org_policy in ('allowed', 'approval', 'blocked'));
