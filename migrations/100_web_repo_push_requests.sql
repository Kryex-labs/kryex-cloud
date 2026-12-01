-- 100: a cloud machine asking to PUSH to a repo (app/web_github.py), so the person is asked "Allow with pushing".
-- Until now only a repo the machine couldn't use at all was recorded ('requested'); a push to a repo it may only read
-- was refused and nothing was recorded, so nobody was asked and the agent said it couldn't push (2026-12-01).
--   push_requested_at  when the machine last tried to push here without push access: set on an 'allowed' read-only
--                      grant (the person sees "wants to push to owner/repo") and on a 'requested' row (the ask was a
--                      push, so the prompt offers "Allow with pushing" first). Cleared when the person answers.
-- Additive, nullable, safe to re-run.
alter table kryex.web_repo_grants add column if not exists push_requested_at timestamptz;
