-- 023: in-app "report a problem / idea" from the desktop app.
--
-- One row per report, plus its attachments (screenshots, a redacted log excerpt) in a child table so the list view never
-- has to read the big binary columns. Only Kryex Labs staff (platform admins) can read these, through /platform/feedback.
--
-- Additive: two new tables and indexes, nothing existing is touched.

create table if not exists kryex.feedback (
    id           bigserial primary key,
    created_at   timestamptz not null default now(),
    user_id      uuid,
    email        text not null default '',
    kind         text not null default 'bug',        -- 'bug' | 'idea' | 'confusing' | 'other'
    message      text not null,
    app_version  text not null default '',
    platform     text not null default '',
    context      jsonb not null default '{}'::jsonb,  -- small diagnostics: model, provider, workspace kind, backend state...
    status       text not null default 'new',         -- 'new' | 'seen' | 'resolved' | 'wontfix'
    admin_note   text not null default ''
);

create index if not exists feedback_status_created_idx on kryex.feedback (status, created_at desc);
create index if not exists feedback_user_created_idx   on kryex.feedback (user_id, created_at desc);

create table if not exists kryex.feedback_files (
    id           bigserial primary key,
    feedback_id  bigint not null references kryex.feedback(id) on delete cascade,
    role         text not null,                       -- 'screenshot' | 'image' | 'logs'
    name         text not null default '',
    content_type text not null default '',
    size         integer not null default 0,
    data         bytea not null
);

create index if not exists feedback_files_fb_idx on kryex.feedback_files (feedback_id);
