-- 058: staff replies to in-app feedback, sent by email from the console's Feedback page.
--
-- One row per reply: who sent it, to whom, the exact subject and words, and whether the email went out. The report page
-- shows this history, so nobody answers the same person twice without seeing the first answer.
--
-- Additive: one new table and an index, nothing existing is touched.

create table if not exists kryex.feedback_replies (
    id           bigserial primary key,
    feedback_id  bigint not null references kryex.feedback(id) on delete cascade,
    created_at   timestamptz not null default now(),
    sent_by      text not null default '',              -- the staff member's email
    to_email     text not null,
    subject      text not null,
    message      text not null,
    status       text not null default 'sending',       -- 'sending' | 'sent' | 'failed'
    error        text not null default ''
);

create index if not exists feedback_replies_fb_idx on kryex.feedback_replies (feedback_id, created_at);
