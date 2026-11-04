-- 071: Design-partner groups (Kryex Labs staff).
--
-- A named set of accounts that belong to one partner company ("Takumi"), so every admin page (Users, Access &
-- quotas, Usage, Insights, Sign-ups) can be filtered to them. Grouping changes nothing about anyone's access.
--
--   partner_groups.email_domains   accounts with an email at one of these domains are in the group
--   partner_groups.ips             networks known to be theirs: added by staff, and learned from the domain
--                                  accounts' devices (app/partner_groups.py remembers every one it sees)
--   partner_groups.auto_tier       'pro' : a domain account gets this plan once, the first time it is found
--
--   partner_group_members.how      email | device | network | manual
--                                  device  = signed in on a computer a domain account also uses (their Gmail)
--                                  network = last seen on one of the group's networks
--   linked_to                      the domain account it was linked through (who owns that Gmail)
--   excluded                       staff took it out: never re-added by the refresh
--   tier_granted_at                when auto_tier was considered for it (once, so staff changes stick)
--
-- Additive: two new tables and one seeded group.

create table if not exists kryex.partner_groups (
    id             uuid primary key default gen_random_uuid(),
    slug           text not null unique,
    name           text not null,
    email_domains  text[] not null default '{}',
    ips            text[] not null default '{}',
    auto_tier      text,
    note           text not null default '',
    created_by     text not null default '',
    created_at     timestamptz not null default now(),
    updated_at     timestamptz not null default now()
);

alter table kryex.partner_groups drop constraint if exists partner_groups_auto_tier_check;
alter table kryex.partner_groups add constraint partner_groups_auto_tier_check
    check (auto_tier is null or auto_tier in ('pro', 'enterprise'));

create table if not exists kryex.partner_group_members (
    group_id         uuid not null references kryex.partner_groups(id) on delete cascade,
    user_id          uuid not null,
    how              text not null,
    linked_to        uuid,
    detail           text not null default '',
    excluded         boolean not null default false,
    excluded_by      text,
    tier_granted_at  timestamptz,
    added_by         text not null default 'auto',
    added_at         timestamptz not null default now(),
    primary key (group_id, user_id)
);

alter table kryex.partner_group_members drop constraint if exists partner_group_members_how_check;
alter table kryex.partner_group_members add constraint partner_group_members_how_check
    check (how in ('email', 'device', 'network', 'manual'));

create index if not exists partner_group_members_user_idx on kryex.partner_group_members (user_id);

revoke all on kryex.partner_groups from anon, authenticated;
revoke all on kryex.partner_group_members from anon, authenticated;

insert into kryex.partner_groups (slug, name, email_domains, auto_tier, note, created_by)
values ('takumi', 'Takumi', array['takumi.co.in'], 'pro', 'Design partner since 2026-11-04', 'migration 071')
on conflict (slug) do nothing;
