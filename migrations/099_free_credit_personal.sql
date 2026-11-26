-- Free credit, per person (app/free_credit.py; Kryex Admin > Access & quotas > a person > Free usage).
--
-- extra_usd: dollars staff added to this person's CURRENT window ("give $0.15 more today"); it ends with the window.
-- user_credit_override: this person's own daily amount instead of the one everyone gets (none = the everyone amount).
alter table kryex.user_credit_window add column if not exists extra_usd numeric(14, 6) not null default 0;

create table if not exists kryex.user_credit_override (
    user_id    uuid primary key,
    daily_usd  numeric(10, 4) not null,
    updated_by text not null default '',
    updated_at timestamptz not null default now()
);
