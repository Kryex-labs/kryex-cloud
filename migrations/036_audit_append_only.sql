-- The audit log is append-only, enforced by the DATABASE, not just by the
-- application having no code path that edits it. The app connects as the
-- table's owner, so a REVOKE alone wouldn't hold (an owner can re-grant
-- itself); a trigger refuses every UPDATE, DELETE and TRUNCATE instead.
--
-- This also closes the "deleting an org silently deletes its audit
-- history" gap: audit_events.org_id cascades from kryex.orgs, so an org
-- delete now fails while the org has audit history. Removing audit rows is
-- possible ONLY through a deliberate offboarding / retention step that sets
-- the session flag first, after the history has been exported:
--     select set_config('kryex.audit_purge', 'on', false);
--
-- NOTE: apply this file with scripts/apply_migration_whole.py (the function
-- body contains semicolons, which the standard splitter would cut).

create or replace function kryex.audit_events_append_only() returns trigger
language plpgsql as $fn$
begin
  if coalesce(current_setting('kryex.audit_purge', true), '') = 'on' then
    if tg_op = 'DELETE' then return old; end if;
    if tg_op = 'TRUNCATE' then return null; end if;
    return new;
  end if;
  raise exception 'kryex.audit_events is append-only: % refused (set kryex.audit_purge only for an approved retention/offboarding purge)', tg_op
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
