-- Kryex Chat v2 (app/chat/*): chats run on the shared chat service, never on a per-person machine. Conversation
-- content, artifacts and attached files live in Cloud Storage (app/chat/store.py); only this small index is kept in
-- the database (titles, dates, flags), so the database stays small.
create table if not exists kryex.chat_conversations (
    id                text        primary key check (id ~ '^[A-Za-z0-9_-]{1,64}$'),   -- the app's own id (c + 32 hex)
    user_id           uuid        not null,
    org_id            uuid,
    title             text        not null default '',
    model_key         text        not null default '',
    created_at        timestamptz not null default now(),
    updated_at        timestamptz not null default now(),
    pinned            boolean     not null default false,
    archived          boolean     not null default false,
    deleted_at        timestamptz,
    message_count     integer     not null default 0,
    origin            text        not null default 'chat',   -- chat | web_machine | desktop (an earlier chat brought over)
    legacy_ref        text        not null default '',       -- web_machine: that machine conversation's id
    running_until     timestamptz,                           -- a turn holds the conversation until then (a lease)
    stop_requested_at timestamptz,                           -- Stop pressed (any instance sees it)
    steer             jsonb       not null default '[]'::jsonb, -- "Send now" messages the running turn hasn't read yet
    approvals         jsonb       not null default '{}'::jsonb, -- approval cards the running turn waits on, and answers
    title_source      text        not null default '',       -- provisional | auto | user | fork (like Kryex Code's)
    forked_from       jsonb,                                 -- {conv_id, msg_id, title} of the chat it was forked from
    nest_parent       text        not null default ''        -- where the person put it in the sidebar tree
);
create index if not exists chat_conversations_user
    on kryex.chat_conversations (user_id, updated_at desc) where deleted_at is null;
create unique index if not exists chat_conversations_legacy
    on kryex.chat_conversations (user_id, legacy_ref) where legacy_ref <> '';

-- Web searches a person ran from Chat today, for the daily allowance on Kryex's own search key.
create table if not exists kryex.chat_search_usage (
    user_id uuid    not null,
    day     date    not null,
    count   integer not null default 0,
    primary key (user_id, day)
);

revoke all on kryex.chat_conversations from anon, authenticated;
revoke all on kryex.chat_search_usage from anon, authenticated;
