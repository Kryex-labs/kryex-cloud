-- 075: when each email domain was registered (public RDAP records), cached so it's looked up once.
-- app/domain_age.py: a brand-new domain (default under 90 days) doesn't get Kryex's free models at a first sign-in --
-- 2026-11-15 an attacker bought cheap new domains to mint accounts (luna-ai.shop) and used a free subdomain service
-- (yetianyi.cc.cd). registered_at null = unknown (no RDAP for that TLD, or the lookup failed): never held against anyone.
create table if not exists kryex.email_domain_ages (
    domain        text primary key,
    registered_at timestamptz,
    source        text not null default '',
    checked_at    timestamptz not null default now()
);
