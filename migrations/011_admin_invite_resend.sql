-- 011: Track when an admin invite link was actually last issued, separate
-- from when the row was first created.
--
-- PROBLEM
-- Once an admin invite hit the "invited" state, there was no way back if
-- the email never arrived (Supabase's own mailer is unreliable -- see
-- migration-adjacent code comments in admin_api.py). Re-inviting the same
-- email just hit the row's ON CONFLICT and quietly did nothing useful, and
-- the console had no way to show "this link is stale, try again."
--
-- WHAT THIS ADDS
-- invite_sent_at, separate from created_at: created_at answers "when was
-- this person first added," invite_sent_at answers "when was a link last
-- actually issued to them" -- updated on every resend, not just the first
-- invite. Lets the admin console show "link sent 3 hours ago" and offer a
-- real Resend action instead of a dead end.
--
-- STRICTLY ADDITIVE. Backfilled from created_at for existing rows so
-- nothing reads as NULL that shouldn't.

alter table kryex.admins
    add column if not exists invite_sent_at timestamptz;

update kryex.admins set invite_sent_at = created_at where invite_sent_at is null;

comment on column kryex.admins.invite_sent_at is
    'When an invite link was last issued to this email, distinct from '
    'created_at, updated on every resend, not just the first invite.';
