-- Search and reference chats (Kryex Chat memory, app/chat/memory.py): what the person and Kryex said in each chat, so
-- Kryex can find relevant details from past chats when the person asks ("what did we decide about the pricing page?").
-- One row per message (the person's words and Kryex's final answer, at most 4,000 characters each), always read with
-- the person's own user_id: one person's chats are never searched for another. A deleted chat's rows go with it
-- (rpc.sessions_delete); the person's switch "Search and reference chats" (off) stops both writing and searching.
create table if not exists kryex.chat_search (
    user_id  uuid        not null,
    conv_id  text        not null,
    msg_id   text        not null,
    role     text        not null,                       -- user | assistant
    ts       timestamptz not null default now(),
    title    text        not null default '',
    body     text        not null,
    tsv      tsvector    generated always as (to_tsvector('simple', coalesce(title, '') || ' ' || body)) stored,
    primary key (user_id, conv_id, msg_id)
);
create index if not exists chat_search_tsv on kryex.chat_search using gin (tsv);
create index if not exists chat_search_user_ts on kryex.chat_search (user_id, ts desc);

revoke all on kryex.chat_search from anon, authenticated;
