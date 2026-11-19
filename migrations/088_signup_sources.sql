-- 088: where new people come from (app/signup_sources.py) -- for Kryex Labs staff's Sign-ups page and the new sign-up
-- email. Before this, staff saw which Kryex app someone signed up in (migration 087) but not how they found Kryex
-- (a Google search, a ChatGPT / Claude answer, a post) nor, for sign-ups on the web, roughly where they are.
--   pending_auth_sessions.source  set when the person's browser reaches the sign-in page (/auth/login): the first-visit
--                                 note the Kryex website left in the kx_src cookie (referring site, campaign tags,
--                                 landing page) plus the approximate place from the load balancer's geo header.
--   signup_sources                one row per NEW account (created in the last day when its first sign-in completes),
--                                 written only after Supabase Auth has vouched for the session. Gone with the account.
-- Staff views only: nothing is ever allowed or refused because of it. Safe to re-run.
alter table kryex.pending_auth_sessions add column if not exists source jsonb;

create table if not exists kryex.signup_sources (
    user_id        uuid primary key references auth.users(id) on delete cascade,
    source         text not null default 'unknown',   -- classified: google, chatgpt, claude, ... direct, other, unknown
    referrer       text not null default '',          -- the referring site's host only, never a full URL
    utm_source     text not null default '',
    utm_medium     text not null default '',
    utm_campaign   text not null default '',
    landing        text not null default '',          -- the first page they saw on Kryex (path only)
    place          text not null default '',          -- approximate, from the load balancer: "Region, City"
    app            text not null default '',          -- web | desktop | site (migration 087's label)
    first_visit_at timestamptz,                        -- when the website first saw them, if it did
    recorded_at    timestamptz not null default now()
);
create index if not exists signup_sources_source_idx on kryex.signup_sources (source);
create index if not exists signup_sources_recorded_idx on kryex.signup_sources (recorded_at);
