-- 054: "more usage" requests that actually raise the limit.
--
-- Until now a person who hit a token limit and clicked "Request more access" created a plain
-- kryex.access_requests row -- the same row a request for a model they DON'T have creates. The
-- admin's "Grant" then granted model access the person already had, the request was marked
-- granted, the person was emailed "You now have access to it." -- and their limit never moved.
--
-- Now every request says what it is for:
--   kind = 'access'      "let me use this model"                (answered by /admin/access/grant)
--   kind = 'more_usage'  "I need more of a model I already use" (answered by
--                        POST /admin/access-requests/decide: extra for this period, a raised
--                        per-person limit, or a decline with a reason)
-- and keeps the person's note and the decision, so Kryex Code can show exactly what was decided.
--
-- kryex.user_quota_bonus: extra tokens an admin gave for the CURRENT window only. quota.states()
-- adds unexpired rows to the limit that governs the model (model_key null = the person's overall
-- pool); a row expires when that window resets, so it never carries over.
--
-- Additive and idempotent. The code checks this migration is there before using it, so a
-- database without it keeps working exactly as before. Apply with scripts/apply_migration.py.

alter table kryex.access_requests add column if not exists kind text not null default 'access';
alter table kryex.access_requests add column if not exists note text not null default '';
alter table kryex.access_requests add column if not exists decided_mode text;        -- access | extra | raise | decline
alter table kryex.access_requests add column if not exists decided_amount bigint;    -- extra: tokens added; raise: the new limit (0 = no limit)
alter table kryex.access_requests add column if not exists decided_until timestamptz; -- extra: when it expires (the window's reset)
alter table kryex.access_requests add column if not exists decline_reason text;

alter table kryex.access_requests drop constraint if exists access_requests_kind_chk;
alter table kryex.access_requests add constraint access_requests_kind_chk check (kind in ('access', 'more_usage'));
alter table kryex.access_requests drop constraint if exists access_requests_note_len_chk;
alter table kryex.access_requests add constraint access_requests_note_len_chk check (char_length(note) <= 500);

-- One OPEN request per (person, model, kind): asking for more of a model while an access request
-- for it is open (or the other way round) are different questions for the admin.
drop index if exists kryex.access_requests_one_pending_idx;
create unique index if not exists access_requests_one_pending_kind_idx
    on kryex.access_requests (user_id, model_key, kind) where status = 'pending';

-- Requests still waiting from before this migration were almost all raised from a spent limit.
-- Where the person can already use the model, it is a request for more usage.
update kryex.access_requests r
   set kind = 'more_usage'
 where r.status = 'pending' and r.kind = 'access'
   and exists (select 1 from kryex.gateway_models m
                 join kryex.profiles p on p.user_id = r.user_id
                where m.key = r.model_key and m.enabled
                  and (exists (select 1 from kryex.user_model_access a
                                where a.model_key = m.key and a.user_id = r.user_id)
                       or (m.open_to_all
                           and (m.org_id is null
                                or m.org_id = coalesce(p.org_id, cast('00000000-0000-0000-0000-000000000001' as uuid))))));

create table if not exists kryex.user_quota_bonus (
    id           bigint generated always as identity primary key,
    user_id      uuid not null references kryex.profiles(user_id) on delete cascade,
    model_key    text references kryex.gateway_models(key) on delete cascade,   -- null = the overall pool
    bonus_tokens bigint not null check (bonus_tokens > 0),
    expires_at   timestamptz not null,
    request_id   bigint references kryex.access_requests(id) on delete set null,
    granted_by   text not null default '',
    created_at   timestamptz not null default now()
);
create index if not exists user_quota_bonus_user_idx on kryex.user_quota_bonus (user_id, expires_at);

revoke all on kryex.user_quota_bonus from anon, authenticated;
