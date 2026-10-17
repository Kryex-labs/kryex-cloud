-- 051: which organization skills agents actually use, and people suggesting their own skills to the org.
--
-- Usage: one row each time a member's agent loads an organization skill (load_skill) or the member
-- attaches one to a message (/skill). Personal skills are never reported. The desktop de-duplicates
-- and the server ignores a repeat of the same person + skill + kind within 10 minutes, so a busy
-- conversation counts once, not once per turn.
--
-- Suggestions: a member offers one of their personal skills to the organization. An admin approves it
-- (it becomes an organization skill, editable first) or declines it with an optional reason; the
-- member can withdraw it while it's pending. One pending suggestion per person per skill name.

create table if not exists kryex.org_skill_usage (
    id        bigint generated always as identity primary key,
    org_id    uuid not null references kryex.orgs(id) on delete cascade,
    skill_id  uuid not null references kryex.org_skills(id) on delete cascade,
    user_id   uuid not null references kryex.profiles(user_id) on delete cascade,
    how       text not null check (how in ('loaded', 'attached')),
    used_at   timestamptz not null default now()
);
create index if not exists org_skill_usage_org_time_idx on kryex.org_skill_usage (org_id, used_at);
create index if not exists org_skill_usage_dedupe_idx on kryex.org_skill_usage (user_id, skill_id, how, used_at);

create table if not exists kryex.org_skill_suggestions (
    id              uuid primary key default gen_random_uuid(),
    org_id          uuid not null references kryex.orgs(id) on delete cascade,
    user_id         uuid not null references kryex.profiles(user_id) on delete cascade,
    email           text not null default '',
    name            text not null,
    description     text not null default '',
    content         text not null,
    note            text not null default '',          -- why they think the org should have it
    status          text not null default 'pending' check (status in ('pending', 'approved', 'declined', 'withdrawn')),
    decided_by      text not null default '',
    decided_at      timestamptz,
    decline_reason  text not null default '',
    skill_id        uuid references kryex.org_skills(id) on delete set null,   -- the org skill it became
    created_at      timestamptz not null default now(),
    check (char_length(name) between 1 and 64),
    check (char_length(content) between 1 and 20000)
);
create index if not exists org_skill_suggestions_org_idx on kryex.org_skill_suggestions (org_id, status, created_at);
create unique index if not exists org_skill_suggestions_one_pending
    on kryex.org_skill_suggestions (user_id, lower(name)) where status = 'pending';
