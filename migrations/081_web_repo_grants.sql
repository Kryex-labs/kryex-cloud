-- 081: GitHub repos a Kryex web cloud machine may use (app/web_github.py).
-- A machine runs untrusted code (the agent, install scripts of whatever it clones), so it can reach ONLY the repos the
-- person allowed for THAT machine, from their browser (the Code tab), never from the machine itself. Kryex Cloud's git
-- proxy refuses everything else. A repo the machine asked for and was refused is recorded as 'requested', so the
-- browser can ask the person "Allow this machine to use owner/repo?".
--   status        'allowed' | 'requested'
--   can_push      push allowed (read-only by default)
--   allow_delete  branch/tag deletion allowed when pushing (off by default)
-- One row per (person, machine, repo); deleting the row revokes it at once. Gone with the account. Safe to re-run.
create table if not exists kryex.web_repo_grants (
    user_id       uuid not null references auth.users(id) on delete cascade,
    device_id     text not null,
    repo          text not null,                 -- "owner/name", lower-case
    status        text not null default 'allowed' check (status in ('allowed', 'requested')),
    can_push      boolean not null default false,
    allow_delete  boolean not null default false,
    created_at    timestamptz not null default now(),
    updated_at    timestamptz not null default now(),
    primary key (user_id, device_id, repo)
);
