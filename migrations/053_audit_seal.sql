-- 053: tamper-evident audit log (app/audit_seal.py).
--
-- Every audit event is SEALED into one hash chain per organization: a gap-free sequence
-- number (seq), the previous event's seal (seal_prev) and this event's seal (seal_hash) =
-- SHA-256 over ALL of the event's stored fields plus seal_prev. Change, insert, reorder or
-- delete any sealed event and every seal after it stops matching -- app/audit_seal.verify()
-- and scripts/verify_audit_export.py both find the first broken link.
--
-- Writes stay a single fast INSERT; a sealer (Cloud Scheduler every minute in the cloud, a
-- background thread every few seconds when self-hosted, and on every read of the log) seals
-- what is new, in one batch, under an advisory lock so only one sealer ever runs.
--
-- kryex.audit_checkpoints: the chain head (org, seq, seal) signed with the server's own
-- RS256 key at regular intervals. Someone with database-owner access could recompute a
-- whole fake chain, but not the signatures, and the checkpoints are also exported with the
-- log -- so a rewrite is caught against any checkpoint held outside the database.
--
-- The append-only trigger from 036 is replaced: a row may be UPDATED exactly once, to add
-- its seal, and only if nothing else in the row changes. Sealed rows are immutable.
--
-- NOTE: apply with scripts/apply_migration_whole.py (function bodies contain semicolons).

alter table kryex.audit_events add column if not exists seq bigint;
alter table kryex.audit_events add column if not exists seal_prev text;
alter table kryex.audit_events add column if not exists seal_hash text;
alter table kryex.audit_events add column if not exists sealed_at timestamptz;

create unique index if not exists audit_events_org_seq_uq on kryex.audit_events (org_id, seq) where seq is not null;
create index if not exists audit_events_unsealed_idx on kryex.audit_events (id) where seq is null;

create or replace function kryex.audit_events_append_only() returns trigger
language plpgsql as $fn$
begin
  if coalesce(current_setting('kryex.audit_purge', true), '') = 'on' then
    if tg_op = 'DELETE' then return old; end if;
    if tg_op = 'TRUNCATE' then return null; end if;
    return new;
  end if;
  -- The one allowed update: sealing an unsealed row, changing nothing but the seal columns.
  if tg_op = 'UPDATE'
     and old.seq is null and new.seq is not null and new.seal_hash is not null
     and new.id = old.id and new.org_id = old.org_id and new.ts = old.ts
     and new.actor_kind = old.actor_kind and new.actor_id = old.actor_id and new.kind = old.kind
     and new.scope_id is not distinct from old.scope_id
     and new.session_id is not distinct from old.session_id
     and new.payload = old.payload
     and new.prev_hash is not distinct from old.prev_hash
     and new.hash is not distinct from old.hash then
    return new;
  end if;
  raise exception 'kryex.audit_events is append-only: % refused (only adding a seal to an unsealed row is allowed; set kryex.audit_purge only for an approved retention/offboarding purge)', tg_op
    using errcode = '42501';
end
$fn$;

drop trigger if exists audit_events_append_only on kryex.audit_events;
create trigger audit_events_append_only
  before update or delete on kryex.audit_events
  for each row execute function kryex.audit_events_append_only();

drop trigger if exists audit_events_no_truncate on kryex.audit_events;
create trigger audit_events_no_truncate
  before truncate on kryex.audit_events
  for each statement execute function kryex.audit_events_append_only();

create table if not exists kryex.audit_checkpoints (
    id          bigint generated always as identity primary key,
    org_id      uuid not null references kryex.orgs(id),
    seq         bigint not null,
    row_id      bigint not null,
    head_hash   text not null,
    created_at  timestamptz not null default now(),
    token       text not null          -- RS256 JWT over {org, seq, row, head, iat}
);
create index if not exists audit_checkpoints_org_idx on kryex.audit_checkpoints (org_id, seq);
-- Same rule as audit_events: deleting an org cascades, and the append-only trigger lets that
-- cascade through only on the deliberate purge path (kryex.audit_purge = on).
alter table kryex.audit_checkpoints drop constraint if exists audit_checkpoints_org_id_fkey;
alter table kryex.audit_checkpoints add constraint audit_checkpoints_org_id_fkey
  foreign key (org_id) references kryex.orgs(id) on delete cascade;

create or replace function kryex.audit_checkpoints_append_only() returns trigger
language plpgsql as $fn$
begin
  if coalesce(current_setting('kryex.audit_purge', true), '') = 'on' then
    if tg_op = 'DELETE' then return old; end if;
    if tg_op = 'TRUNCATE' then return null; end if;
    return new;
  end if;
  raise exception 'kryex.audit_checkpoints is append-only: % refused', tg_op using errcode = '42501';
end
$fn$;

drop trigger if exists audit_checkpoints_append_only on kryex.audit_checkpoints;
create trigger audit_checkpoints_append_only
  before update or delete on kryex.audit_checkpoints
  for each row execute function kryex.audit_checkpoints_append_only();

drop trigger if exists audit_checkpoints_no_truncate on kryex.audit_checkpoints;
create trigger audit_checkpoints_no_truncate
  before truncate on kryex.audit_checkpoints
  for each statement execute function kryex.audit_checkpoints_append_only();

revoke all on kryex.audit_checkpoints from anon, authenticated;
