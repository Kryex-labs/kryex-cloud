-- 006: Organization structure, RBAC with scoped delegation, MCP connection
-- registry, generalized approvals, and the unified audit spine.
--
-- This is the schema for Architecture Specification v1.0 (Sections 5, 6, 11).
-- STRICTLY ADDITIVE: nothing existing changes behavior. profiles gains one
-- nullable org_id column (backfilled to a seeded default org). The existing
-- model-access tables (gateway_models, user_model_access, user_model_quota,
-- access_requests) keep working exactly as today; the new grants/approvals
-- tables are the general mechanism that tool access uses from day one and
-- model access migrates onto later.
--
-- Design invariants encoded here:
--   * default DENY: no grant row = no access
--   * grants are the single atomic policy unit:
--       (principal x resource x capability x scope x conditions)
--   * managers act only through delegations with per-connection ceilings
--   * every policy mutation and runtime decision lands in audit_events

-- ── Organizations & scopes ───────────────────────────────────────────────────
-- Single-tenant deployments still carry an org row so the model is identical
-- everywhere (self-hosted installs are one org; nothing multi-tenant leaks
-- into runtime paths).
create table if not exists kryex.orgs (
    id          uuid primary key default gen_random_uuid(),
    name        text not null,
    settings    jsonb not null default '{}',
    created_at  timestamptz not null default now()
);

-- Hierarchical containers: org > dept > team > project. Grants and role
-- bindings attach at any level and inherit downward (resolution walks the
-- parent chain; most-specific wins).
create table if not exists kryex.scopes (
    id          uuid primary key default gen_random_uuid(),
    org_id      uuid not null references kryex.orgs(id) on delete cascade,
    parent_id   uuid references kryex.scopes(id) on delete cascade,
    kind        text not null check (kind in ('org','dept','team','project')),
    name        text not null,
    created_at  timestamptz not null default now(),
    unique (org_id, parent_id, name)
);
create index if not exists scopes_org_idx on kryex.scopes(org_id);
create index if not exists scopes_parent_idx on kryex.scopes(parent_id);

-- profiles joins the org world via one nullable column. NULL is tolerated
-- everywhere (pre-006 rows behave as before) but the backfill below sets
-- every existing profile to the default org.
alter table kryex.profiles add column if not exists
    org_id uuid references kryex.orgs(id);

-- ── Groups (mirrored from the IdP, or local) ────────────────────────────────
create table if not exists kryex.groups (
    id           uuid primary key default gen_random_uuid(),
    org_id       uuid not null references kryex.orgs(id) on delete cascade,
    source       text not null default 'local' check (source in ('idp','local')),
    external_id  text,                        -- IdP object id when source='idp'
    name         text not null,
    created_at   timestamptz not null default now(),
    unique (org_id, name)
);
create index if not exists groups_org_idx on kryex.groups(org_id);

create table if not exists kryex.group_members (
    group_id  uuid not null references kryex.groups(id) on delete cascade,
    user_id   uuid not null references kryex.profiles(user_id) on delete cascade,
    added_at  timestamptz not null default now(),
    primary key (group_id, user_id)
);
create index if not exists group_members_user_idx on kryex.group_members(user_id);

-- ── Roles & bindings ─────────────────────────────────────────────────────────
-- Built-ins are seeded below with org_id NULL (global); customer-defined
-- roles carry their org_id. permissions is a flat capability-string array
-- consumed by the control-plane API (e.g. 'connections.manage',
-- 'grants.write', 'audit.read') — deliberately jsonb so adding permissions
-- never needs a migration.
create table if not exists kryex.roles (
    id           uuid primary key default gen_random_uuid(),
    org_id       uuid references kryex.orgs(id) on delete cascade,  -- null = built-in
    name         text not null,
    description  text not null default '',
    permissions  jsonb not null default '[]',
    is_builtin   boolean not null default false,
    created_at   timestamptz not null default now()
);
create unique index if not exists roles_builtin_name_idx
    on kryex.roles(name) where org_id is null;
create unique index if not exists roles_org_name_idx
    on kryex.roles(org_id, name) where org_id is not null;

create table if not exists kryex.role_bindings (
    id             bigint generated always as identity primary key,
    principal_kind text not null check (principal_kind in ('user','group')),
    principal_id   uuid not null,       -- profiles.user_id or groups.id
    role_id        uuid not null references kryex.roles(id) on delete cascade,
    scope_id       uuid not null references kryex.scopes(id) on delete cascade,
    created_by     text not null default 'admin',
    created_at     timestamptz not null default now(),
    unique (principal_kind, principal_id, role_id, scope_id)
);
create index if not exists role_bindings_principal_idx
    on kryex.role_bindings(principal_kind, principal_id);

-- ── Connection registry (admin-configured MCP servers) ──────────────────────
-- NOTE (same deliberate deviation as 003 gateway_models.api_key): connection
-- credentials live in this table so the admin panel can register/rotate at
-- runtime without a redeploy. The schema is service_role-only, admin
-- endpoints mask secret material, and vault_ref exists so a real KMS/Vault
-- can take over without a schema change (credentials then stays empty).
create table if not exists kryex.connections (
    id                   uuid primary key default gen_random_uuid(),
    org_id               uuid not null references kryex.orgs(id) on delete cascade,
    type                 text not null,   -- postgres_mcp | mssql_mcp | azure_devops_mcp | generic_mcp | builtin
    name                 text not null,
    description          text not null default '',
    endpoint             text not null default '',
    credentials          jsonb not null default '{}',
    vault_ref            text,
    status               text not null default 'active' check (status in ('active','disabled')),
    created_by           text not null default 'admin',
    created_at           timestamptz not null default now(),
    last_introspected_at timestamptz,
    unique (org_id, name)
);
create index if not exists connections_org_idx on kryex.connections(org_id);

-- Tools discovered from each connection via MCP tools/list. Schema drift
-- safety: a refresh that finds a NEW or CHANGED tool writes/updates the row
-- with status='quarantined' — quarantined tools resolve as capability NONE
-- until an admin re-approves them, so an upstream MCP update can never
-- silently widen access.
create table if not exists kryex.connection_tools (
    id             bigint generated always as identity primary key,
    connection_id  uuid not null references kryex.connections(id) on delete cascade,
    tool_name      text not null,
    description    text not null default '',
    schema_json    jsonb not null default '{}',
    op_class       text not null default 'unknown'
                   check (op_class in ('read','write','admin','unknown')),
    status         text not null default 'quarantined'
                   check (status in ('active','quarantined')),
    first_seen_at  timestamptz not null default now(),
    updated_at     timestamptz not null default now(),
    unique (connection_id, tool_name)
);

-- ── Grants: the atomic policy unit ──────────────────────────────────────────
-- capability ladder: none < read < write < admin  (PDP compares ordinally).
-- resource addressing:
--   resource_kind='connection' resource_id=connections.id::text  (whole connection)
--   resource_kind='tool'       resource_id=connection_tools.id::text
--   resource_kind='tool_class' resource_id='<connection_id>:<op_class>'
--   resource_kind='model'      resource_id=gateway_models.key   (future migration)
-- Revocation is soft (revoked_at) so the audit story stays intact; the PDP
-- only reads rows where revoked_at is null.
create table if not exists kryex.grants (
    id             bigint generated always as identity primary key,
    org_id         uuid not null references kryex.orgs(id) on delete cascade,
    principal_kind text not null check (principal_kind in ('user','group','role')),
    principal_id   uuid not null,
    resource_kind  text not null check (resource_kind in ('connection','tool','tool_class','model')),
    resource_id    text not null,
    capability     text not null check (capability in ('none','read','write','admin')),
    approve_first  boolean not null default false,
    scope_id       uuid references kryex.scopes(id) on delete cascade,
    conditions     jsonb not null default '{}',
    delegation_id  bigint,                       -- fk added after delegations exists
    created_by     text not null default 'admin',
    created_at     timestamptz not null default now(),
    revoked_at     timestamptz,
    revoked_by     text
);
create index if not exists grants_active_principal_idx
    on kryex.grants(principal_kind, principal_id) where revoked_at is null;
create index if not exists grants_active_resource_idx
    on kryex.grants(resource_kind, resource_id) where revoked_at is null;

-- ── Delegations: bounded slices of administration ───────────────────────────
-- ceilings = {"<connection_id>": "read" | "write" | "admin", ...}
-- A delegated manager may create/revoke grants ONLY: (a) inside scope_id's
-- subtree, (b) at or below the ceiling for that connection, (c) never for
-- themselves. All three are enforced in the control-plane API and every
-- resulting grant row carries delegation_id for the audit chain.
create table if not exists kryex.delegations (
    id           bigint generated always as identity primary key,
    org_id       uuid not null references kryex.orgs(id) on delete cascade,
    grantor      text not null,                  -- admin identity or user uuid
    grantee_kind text not null check (grantee_kind in ('user','group')),
    grantee_id   uuid not null,
    scope_id     uuid not null references kryex.scopes(id) on delete cascade,
    ceilings     jsonb not null default '{}',
    redelegable  boolean not null default false,
    expires_at   timestamptz,
    created_at   timestamptz not null default now(),
    revoked_at   timestamptz,
    revoked_by   text
);
create index if not exists delegations_grantee_idx
    on kryex.delegations(grantee_kind, grantee_id) where revoked_at is null;

alter table kryex.grants
    drop constraint if exists grants_delegation_fk;
alter table kryex.grants
    add constraint grants_delegation_fk
    foreign key (delegation_id) references kryex.delegations(id);

-- ── Generalized approvals ────────────────────────────────────────────────────
-- kind='access_request'  : "give me capability X on resource Y" (the tool
--                          counterpart of the existing model access_requests
--                          table, which stays untouched for models)
-- kind='action_approval' : an approve-first tool call held by the proxy,
--                          waiting for a human decision
-- subject carries the full context as jsonb: {resource_kind, resource_id,
-- capability} for requests; {tool, op_class, args_hash, session_id, grant_id}
-- for held actions.
create table if not exists kryex.approvals (
    id           bigint generated always as identity primary key,
    org_id       uuid not null references kryex.orgs(id) on delete cascade,
    kind         text not null check (kind in ('access_request','action_approval')),
    subject      jsonb not null,
    requested_by uuid not null references kryex.profiles(user_id) on delete cascade,
    route_scope  uuid references kryex.scopes(id),
    status       text not null default 'pending'
                 check (status in ('pending','approved','denied','expired')),
    decided_by   text,
    decided_at   timestamptz,
    expires_at   timestamptz,
    created_at   timestamptz not null default now()
);
create index if not exists approvals_status_idx on kryex.approvals(status, created_at);
create index if not exists approvals_user_idx on kryex.approvals(requested_by);

-- ── Unified audit spine ──────────────────────────────────────────────────────
-- Every decision in the system lands here: auth events, policy mutations
-- (with delegation chain), tool-call decisions, approvals, manifest issues.
-- hash chaining is computed app-side per session_id (hash over payload +
-- prev_hash) so an auditor can detect tampering; events without a session
-- chain per-org. Append-only by convention AND by privilege: nothing ever
-- updates or deletes rows here (no updated_at on purpose).
create table if not exists kryex.audit_events (
    id          bigint generated always as identity primary key,
    org_id      uuid not null references kryex.orgs(id) on delete cascade,
    ts          timestamptz not null default now(),
    actor_kind  text not null check (actor_kind in ('user','admin','system','agent')),
    actor_id    text not null,
    kind        text not null,            -- e.g. 'tool.decision', 'grant.created'
    scope_id    uuid references kryex.scopes(id),
    session_id  text,
    payload     jsonb not null default '{}',
    prev_hash   text,
    hash        text
);
create index if not exists audit_events_org_ts_idx on kryex.audit_events(org_id, ts);
create index if not exists audit_events_kind_idx on kryex.audit_events(kind, ts);
create index if not exists audit_events_session_idx on kryex.audit_events(session_id);

-- ── Manifest cache ───────────────────────────────────────────────────────────
-- Bumped on any grant/tool/connection change affecting the user; live agent
-- sessions compare versions per turn and refetch when stale.
create table if not exists kryex.manifest_versions (
    user_id      uuid primary key references kryex.profiles(user_id) on delete cascade,
    version      bigint not null default 1,
    computed_at  timestamptz not null default now()
);

-- ── Signed policy bundles (local terminal enforcement, Phase 3) ─────────────
-- Created now so the local runtime contract is stable; unused until B12.
create table if not exists kryex.policy_bundles (
    scope_id   uuid not null references kryex.scopes(id) on delete cascade,
    version    int not null,
    rules      jsonb not null default '{}',
    signature  text not null default '',
    issued_at  timestamptz not null default now(),
    expires_at timestamptz,
    primary key (scope_id, version)
);

-- ── Seeds ────────────────────────────────────────────────────────────────────
-- One default org + its root scope; every existing profile joins it. Guarded
-- so re-running the migration is a no-op.
insert into kryex.orgs (id, name)
    select '00000000-0000-0000-0000-000000000001', 'Default Organization'
    where not exists (select 1 from kryex.orgs
                      where id = '00000000-0000-0000-0000-000000000001');

insert into kryex.scopes (id, org_id, parent_id, kind, name)
    select '00000000-0000-0000-0000-000000000002',
           '00000000-0000-0000-0000-000000000001', null, 'org', 'root'
    where not exists (select 1 from kryex.scopes
                      where id = '00000000-0000-0000-0000-000000000002');

update kryex.profiles
    set org_id = '00000000-0000-0000-0000-000000000001'
    where org_id is null;

-- Built-in roles (org_id NULL = global, available to every deployment).
insert into kryex.roles (org_id, name, description, permissions, is_builtin)
select null, r.name, r.description, cast(r.permissions as jsonb), true
from (values
    ('org_admin',    'Full control: connections, policy, delegations, users',
     '["*"]'),
    ('policy_admin', 'Writes policy and manages connections — no user administration',
     '["connections.manage","grants.write","delegations.read","audit.read"]'),
    ('team_admin',   'Delegated manager: grants within scope and ceiling only',
     '["grants.write.delegated","approvals.decide.scoped","audit.read.scoped"]'),
    ('developer',    'Uses the agent under granted access — can raise access requests',
     '["manifest.read","approvals.request"]'),
    ('auditor',      'Reads every event and policy — can change nothing',
     '["audit.read","grants.read","delegations.read","connections.read"]')
) as r(name, description, permissions)
where not exists (select 1 from kryex.roles b where b.org_id is null and b.name = r.name);

-- Same posture as every prior migration: service-role only.
revoke all on all tables in schema kryex from anon, authenticated;
