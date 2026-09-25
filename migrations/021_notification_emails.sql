-- 021: notification emails (welcome, new-device sign-in, request decisions, plan / account changes, admin alerts).
--
-- email_log is what keeps these from ever becoming spam:
--   * a (recipient, kind, ref) row is CLAIMED before sending, so the same event can never send twice (ref = the device id,
--     the request id, ...); a failed send releases the claim so the next natural moment retries;
--   * per-recipient counts over the last day give every kind a hard daily cap.
-- profiles.welcome_sent_at marks who has had their welcome email. Everyone who exists today is marked as welcomed (they
-- signed up before this shipped), so only genuinely new accounts get one.
--
-- Additive and instant: a nullable column, one small table, one backfill over a handful of rows.

create table if not exists kryex.email_log (
    id         bigint generated always as identity primary key,
    to_email   text not null,
    kind       text not null,
    ref        text not null default '',
    status     text not null default 'claimed' check (status in ('claimed', 'sent')),
    created_at timestamptz not null default now()
);

create unique index if not exists email_log_dedupe_idx on kryex.email_log (to_email, kind, ref) where ref <> '';
create index if not exists email_log_recent_idx on kryex.email_log (to_email, kind, created_at);

revoke all on kryex.email_log from anon, authenticated;

alter table kryex.profiles add column if not exists welcome_sent_at timestamptz;

update kryex.profiles set welcome_sent_at = coalesce(created_at, now()) where welcome_sent_at is null;
