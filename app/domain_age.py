"""How old an email domain is -- for Kryex's free models at a first sign-in (app/free_access.py, reason new_domain).

Abusers buy a $1 domain (luna-ai.shop, 2026-11-15) or take a free subdomain (yetianyi.cc.cd) and mint accounts on it.
A real person's address is on a big mail provider or on a company domain that has existed for a while. So:
  * a domain registered less than `new_domain_days` (90) ago        -> no free models (new_domain)
  * an address on a free subdomain / free domain service (FREE_DOMAIN_SERVICES) -> no free models (free_domain)
The account itself always works (own model or key); staff can trust a domain (Free plan safety: trusted_email_domains)
or switch the free models on for a person.

Registration dates come from public RDAP (the official successor to WHOIS) via rdap.org, cached in
kryex.email_domain_ages (migration 075): looked up once per domain, refreshed after REFRESH_DAYS. Unknown (a TLD
without RDAP, a timeout) counts as "not new" -- an outage must never take free models away from real people.
"""
import logging
import re
from datetime import datetime, timezone

import requests

log = logging.getLogger("kryex.domain_age")

RDAP_URL = "https://rdap.org/domain/{}"
TIMEOUT_S = 5
REFRESH_DAYS = 30
UNKNOWN_RETRY_DAYS = 1
_DOMAIN_RE = re.compile(r"^(?=.{4,253}$)([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")

# Services that hand out subdomains or domains for free -- addresses on them are what account farms use.
FREE_DOMAIN_SERVICES = frozenset({
    "cc.cd", "us.kg", "xx.kg", "dpdns.org", "qzz.io", "eu.org", "pp.ua", "nom.za", "ddns.net", "duckdns.org",
    "freedns.afraid.org", "mooo.com", "chickenkiller.com", "tk", "ml", "ga", "cf", "gq",
})


def free_domain_service(domain: str) -> str:
    """The free domain service `domain` sits on ('' if none): x.cc.cd -> cc.cd, something.tk -> tk."""
    d = (domain or "").strip(".").lower()
    for svc in FREE_DOMAIN_SERVICES:
        if d == svc or d.endswith("." + svc):
            return svc
    return ""


def _fetch_registered(domain: str, fetch=None):
    """Registration datetime from RDAP, or None when unknown. Never raises."""
    try:
        if fetch:
            j = fetch(domain)
        else:
            r = requests.get(RDAP_URL.format(domain), timeout=TIMEOUT_S, headers={"Accept": "application/rdap+json"})
            if r.status_code != 200:
                return None
            j = r.json()
        for ev in (j or {}).get("events") or []:
            if str(ev.get("eventAction", "")).lower() == "registration" and ev.get("eventDate"):
                d = datetime.fromisoformat(str(ev["eventDate"]).replace("Z", "+00:00"))
                return d if d.tzinfo else d.replace(tzinfo=timezone.utc)
    except Exception as e:
        log.info("RDAP lookup for %s failed: %s", domain, e)
    return None


def registered_at(con, domain: str, allow_fetch: bool = True, fetch=None):
    """When `domain` was registered (cached), or None when unknown. With allow_fetch=False only the cache is read
    (inside the first-sign-in lock nothing may wait on the network). Never raises."""
    d = (domain or "").strip(".").lower()
    if not _DOMAIN_RE.match(d):
        return None
    try:
        r = con.run("""select registered_at, checked_at > now() - make_interval(days => case when registered_at is null
                           then cast(:u as int) else cast(:f as int) end) from kryex.email_domain_ages where domain = :d""",
                    d=d, u=UNKNOWN_RETRY_DAYS, f=REFRESH_DAYS)
        if r and (r[0][1] or not allow_fetch):
            return r[0][0]
        if not allow_fetch:
            return None
        when = _fetch_registered(d, fetch)
        con.run("""insert into kryex.email_domain_ages (domain, registered_at, source, checked_at)
                   values (:d, :w, 'rdap', now())
                   on conflict (domain) do update set registered_at = excluded.registered_at, source = 'rdap',
                                                      checked_at = now()""", d=d, w=when)
        return when
    except Exception as e:
        log.info("domain age of %s not read: %s", d, e)
        return None


def age_days(con, domain: str, allow_fetch: bool = True, fetch=None):
    when = registered_at(con, domain, allow_fetch, fetch)
    if when is None:
        return None
    return (datetime.now(timezone.utc) - when).days
