-- 072: A design partner's own plan (app/partner_groups.py, app/auto_usage.py).
--
-- partner_groups.quota = {"models": {"<model key>": {"limit": base tokens per 24 h, "amount": one top-up,
--                                                   "per_day": top-ups a day, "max": most a day with top-ups}}}
--   * the work accounts (email / manual members) get "limit" as their own limit on that model, kept by the refresh;
--     a limit staff set by hand on someone stays theirs (Kryex Admin > Design partners > Apply to everyone replaces it)
--   * "Ask for more" in Kryex Code is answered on the spot by these rules (not the free plan's), up to "max" a day
-- partner_groups.free_plan_exempt: the work accounts skip the free plan's safety rules (pace, flood, the plan-wide
--   pause on top models), and their work email is never judged by the free plan's first-sign-in rules. The plan's own
--   daily maximums still bound what they use.
--
-- Takumi (design partner, 2026-11-04): Sonnet 5.5 and Opus 5.5 start at 4M a day, five top-ups of 4.2M up to 25M;
-- Haiku 5.5 starts at 100M, five top-ups of 20M up to 200M.
--
-- Additive: two columns and one update of the Takumi row (only while it has no plan yet).

alter table kryex.partner_groups add column if not exists quota jsonb not null default '{}'::jsonb;
alter table kryex.partner_groups add column if not exists free_plan_exempt boolean not null default false;

update kryex.partner_groups
   set quota = '{"models": {"kryex/claude-sonnet-5-5": {"limit": 4000000, "amount": 4200000, "per_day": 5, "max": 25000000}, "kryex/claude-opus-5-5": {"limit": 4000000, "amount": 4200000, "per_day": 5, "max": 25000000}, "kryex/claude-haiku-5-5": {"limit": 100000000, "amount": 20000000, "per_day": 5, "max": 200000000}}}'::jsonb,
       free_plan_exempt = true,
       updated_at = now()
 where slug = 'takumi' and quota = '{}'::jsonb;
