-- 050: organization instructions and organization skills for Kryex Code.
--
-- Instructions: one text per org, given to every member's agent on every turn
-- (above the person's own instructions). Skills: named, reusable procedures an
-- admin writes once and every member's agent can use — for everyone, or for
-- chosen groups only. Both reach the desktop through the per-user manifest
-- (policy.build_manifest); a save bumps the members' manifest versions so live
-- sessions pick the change up on their next turn.
--
-- History: every save also writes an audit event carrying the full saved text
-- (kind org_instructions.updated / org_skill.*), so earlier versions can be
-- listed and restored from the hash-chained, append-only audit log.

create table if not exists kryex.org_instructions (
    org_id      uuid primary key references kryex.orgs(id) on delete cascade,
    content     text not null default '',
    version     integer not null default 1,
    updated_by  text not null default '',
    updated_at  timestamptz not null default now()
);

create table if not exists kryex.org_skills (
    id           uuid primary key default gen_random_uuid(),
    org_id       uuid not null references kryex.orgs(id) on delete cascade,
    name         text not null,
    description  text not null default '',        -- when the agent should use it
    content      text not null,                   -- the instructions themselves (markdown)
    enabled      boolean not null default true,
    audience     text not null default 'everyone' check (audience in ('everyone', 'groups')),
    group_ids    uuid[] not null default '{}',
    version      integer not null default 1,
    created_by   text not null default '',
    created_at   timestamptz not null default now(),
    updated_by   text not null default '',
    updated_at   timestamptz not null default now(),
    check (char_length(name) between 1 and 64),
    check (char_length(content) between 1 and 20000)
);
create unique index if not exists org_skills_org_name_uq on kryex.org_skills (org_id, lower(name));
create index if not exists org_skills_org_idx on kryex.org_skills (org_id);
