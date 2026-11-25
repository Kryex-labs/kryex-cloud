-- Free credit: Kryex's free models measured in dollars, not tokens (app/free_credit.py).
--
-- The rule lives in the free-users org's settings: orgs.settings.free_credit = {daily_usd, hours, models}
-- (Kryex Admin > Access & quotas > Free credit). This table keeps each person's running window: when it opened
-- and what their calls on those models have cost in it (the provider's billed amount, to the millionth of a dollar).
-- A window is `hours` long from the first call in it; the first call after it ends opens a new one at zero.
create table if not exists kryex.user_credit_window (
    user_id      uuid primary key,
    window_start timestamptz not null,
    used_usd     numeric(14, 6) not null default 0
);
