-- 089: website analytics for Kryex Labs staff (app/site_analytics.py): every page view and Download click on
-- kryexlabs.com, so the console's Analytics page can show live visitors, where visitors come from, countries, pages,
-- downloads and how many became sign-ups. Kept (not rolled up) so any past range can be filtered later.
--   visitor   a hash that changes every day (IP + browser + a daily secret): counts unique visitors without a cookie
--             and can't follow anyone across days. The IP itself is never stored.
--   vid       the kx_vid first-party cookie, only where analytics is allowed (asked first in the EU / UK / Switzerland):
--             ties visits together over time and, at sign-up, to the account (signup_sources.visitor).
-- Staff views only. Safe to re-run.
create table if not exists kryex.site_events (
    id           bigserial primary key,
    ts           timestamptz not null default now(),
    kind         text not null check (kind in ('view', 'download')),
    path         text not null default '',
    referrer     text not null default '',      -- host only
    source       text not null default 'direct', -- classified (app/signup_sources.classify)
    utm_source   text not null default '',
    utm_medium   text not null default '',
    utm_campaign text not null default '',
    country      text not null default '',      -- ISO code from the edge (Vercel)
    region       text not null default '',
    city         text not null default '',
    device       text not null default '',      -- desktop | mobile | tablet
    platform     text not null default '',      -- downloads: windows | mac
    visitor      text not null default '',      -- daily rotating hash, never an IP
    vid          text not null default ''       -- kx_vid cookie where allowed
);
create index if not exists site_events_ts_idx on kryex.site_events (ts);
create index if not exists site_events_vid_idx on kryex.site_events (vid) where vid <> '';
create index if not exists site_events_kind_ts_idx on kryex.site_events (kind, ts);

alter table kryex.signup_sources add column if not exists visitor text not null default '';
