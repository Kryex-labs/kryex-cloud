-- 059: "My reports" in the desktop app: people see their own feedback, its status and Kryex's replies.
--
-- status_changed_at: when staff last changed a report's status (so the app can say "Fixed 2h ago" and notify once);
-- user_seen_at:      when the person last opened that report in the app (what counts as a new reply / status for them).
--
-- Additive: two nullable columns on a small table, nothing existing changes meaning.

alter table kryex.feedback add column if not exists status_changed_at timestamptz;
alter table kryex.feedback add column if not exists user_seen_at timestamptz;
