-- 084: "What are you building with Kryex Code?" -- a short form sent by email to active free-plan users
-- (app/checkins.py). Each person gets a personal link (only its sha256 is stored). Kryex keeps the free models running
-- at its own cost; a person who hasn't answered by the deadline has the free models paused (their own models and keys
-- keep working) and answering later turns them back on.
--   campaign     which ask this was (e.g. 'building-2026-11')
--   answers      {building, links[], age, review, quote_ok, quote_name}
--   paused_at    when the free models were paused for not answering (null = not paused)
create table if not exists kryex.user_checkins (
    id           uuid primary key default gen_random_uuid(),
    campaign     text not null,
    user_id      uuid not null references auth.users(id) on delete cascade,
    email        text not null,
    token_hash   text not null unique,
    sent_at      timestamptz not null default now(),
    deadline     timestamptz not null,
    answered_at  timestamptz,
    answers      jsonb,
    paused_at    timestamptz,
    unique (campaign, user_id)
);
create index if not exists user_checkins_due_idx on kryex.user_checkins (deadline) where answered_at is null and paused_at is null;
