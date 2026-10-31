-- 062: Kryex Artifacts — shared artifacts.
--
-- A Kryex Code artifact (a live HTML report / dashboard the agent built) lives on the person's machine. Sharing it
-- uploads a snapshot of one version here; the link shows that snapshot until the owner updates or revokes it.
--
--   access  private  only the owner (kept so a share can be narrowed back without losing its link)
--           people   the listed emails, after they sign in with that email
--           org      anyone signed in to the owner's organization (never offered in the free-users org)
--           public   anyone with the link
--
-- The organization's sharing policy (orgs.settings.artifacts — app/artifacts.py) is checked again on every view,
-- so turning public links off in Kryex Admin stops existing public links too.
--
-- Additive: one new table.

create table if not exists kryex.artifact_shares (
    id                uuid primary key default gen_random_uuid(),
    token             text not null unique,
    org_id            uuid not null references kryex.orgs(id),
    owner_id          uuid not null,
    owner_email       text not null,
    local_artifact_id text not null,
    title             text not null,
    access            text not null default 'private',
    emails            text[] not null default '{}',
    html              text not null,
    html_chars        integer not null,
    version           integer not null default 1,
    views             integer not null default 0,
    last_viewed_at    timestamptz,
    revoked_at        timestamptz,
    revoked_by        text,
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now()
);

alter table kryex.artifact_shares drop constraint if exists artifact_shares_access_check;
alter table kryex.artifact_shares add constraint artifact_shares_access_check
    check (access in ('private', 'people', 'org', 'public'));

-- One live share per artifact per owner (re-sharing updates it; a revoked one stays for the record).
create unique index if not exists artifact_shares_live_uq
    on kryex.artifact_shares (owner_id, local_artifact_id) where revoked_at is null;
create index if not exists artifact_shares_org_idx on kryex.artifact_shares (org_id, updated_at desc);

revoke all on kryex.artifact_shares from anon, authenticated;
