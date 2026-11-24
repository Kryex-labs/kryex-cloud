-- (numbered 096: 095 is own_key_errors, added the same day)
-- Skills in Kryex Chat (Deepak, 2026-11-25: "make sure the skills carry to the web too"): a person's own skills --
-- reusable instructions Kryex loads when a task calls for them ("remember this as a skill", or Settings > Skills).
-- Kept with the account so Chat on any device has them. Same limits as Kryex Code's own skills: name 80, trigger
-- 200, content 6000 characters; names are unique per person (case-insensitive). Additive only.
create table if not exists kryex.user_skills (
    id            text        primary key check (id ~ '^s_[0-9a-f]{12}$'),
    user_id       uuid        not null,
    name          text        not null check (length(name) between 1 and 80),
    trigger       text        not null default '' check (length(trigger) <= 200),
    content       text        not null check (length(content) between 1 and 6000),
    enabled       boolean     not null default true,
    uses          integer     not null default 0,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    last_used_at  timestamptz
);
create unique index if not exists user_skills_name on kryex.user_skills (user_id, lower(name));
create index if not exists user_skills_user on kryex.user_skills (user_id, updated_at desc);
revoke all on kryex.user_skills from anon, authenticated;
