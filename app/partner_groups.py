"""Design-partner groups (Kryex Labs staff): the accounts that belong to one partner company ("Takumi"), so every
admin page can be filtered to them. Migration 071.

Who is in a group -- refresh(), every 2 minutes from the sign-up job (app/signups.py tick) and whenever staff open
the groups:
  * email    the account's email domain is one of the group's domains          john@takumi.co.in
  * device   the account signed in on a computer a domain account also uses    their personal Gmail
  * network  the account was last seen on one of the group's networks          a colleague still on Gmail
  * manual   staff added it
A group's networks are the ones staff added plus every IP seen on its domain accounts' devices (remembered, so an
office stays known after a laptop moves on). Device and network links go one step from a domain account, never
further. Membership is sticky -- once found, an account stays (IPs change) -- until staff exclude it, and an excluded
account is never re-added.

auto_tier ('pro'): a domain account gets that plan once, the first time it is found (tier_granted_at), and only if
its plan is lower. Nothing else about its access changes, staff changes afterwards stick, and no email is sent.

Grouping itself changes nothing about anyone's access. Never raises from refresh(): a problem means "try next time".
"""
from __future__ import annotations

import ipaddress
import logging
import re
import time
import uuid

log = logging.getLogger("kryex.partner_groups")

_RANK = {"free": 1, "pro": 2, "enterprise": 3}
_DOMAIN_RE = re.compile(r"^(?=.{3,253}$)([a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_SLUG_RE = re.compile(r"[^a-z0-9]+")


def _ready(con) -> bool:
    """Checked, not assumed: without migration 071 everything here is a no-op (a query against a missing table would
    abort the caller's transaction)."""
    r = con.run("select to_regclass('kryex.partner_group_members') is not null")
    return bool(r and r[0][0])


def clean_domains(raw) -> list:
    out = []
    for d in raw or []:
        d = str(d or "").strip().lower().lstrip("@")
        if d and _DOMAIN_RE.match(d) and d not in out:
            out.append(d)
    return out[:20]


def clean_ips(raw) -> list:
    out = []
    for ip in raw or []:
        try:
            s = str(ipaddress.ip_address(str(ip or "").strip()))
        except ValueError:
            continue
        if s not in out:
            out.append(s)
    return out[:500]


def slug_for(name: str) -> str:
    return _SLUG_RE.sub("-", (name or "").strip().lower()).strip("-")[:40] or "partner"


def _refresh_group(con, gid: str, domains: list, auto_tier: str | None) -> dict:
    found = {"email": 0, "device": 0, "network": 0, "pro": 0}
    if domains:
        # 1. Accounts at the partner's domains. An account first linked by device/network that turns out to be a
        #    domain account is upgraded to 'email' (unless staff excluded it).
        r = con.run("""
            insert into kryex.partner_group_members (group_id, user_id, how)
            select cast(:g as uuid), p.user_id, 'email'
              from kryex.profiles p
             where lower(split_part(coalesce(p.email, ''), '@', 2)) = any(cast(:d as text[]))
            on conflict (group_id, user_id) do update set how = 'email', linked_to = null, detail = ''
             where kryex.partner_group_members.how <> 'email' and not kryex.partner_group_members.excluded
            returning 1""", g=gid, d=domains)
        found["email"] = len(r)
    # 2. Remember every network a domain account has been seen on.
    con.run("""
        update kryex.partner_groups g
           set ips = (select coalesce(array_agg(distinct ip order by ip), '{}')
                        from (select unnest(g.ips) as ip
                              union
                              select d.last_ip
                                from kryex.devices d
                                join kryex.partner_group_members m on m.user_id = d.user_id
                               where m.group_id = g.id and m.how = 'email' and not m.excluded
                                 and coalesce(d.last_ip, '') <> '') x)
         where g.id = cast(:g as uuid)""", g=gid)
    # 3. Other accounts on a domain account's computer: whose Gmail it is = linked_to.
    r = con.run("""
        insert into kryex.partner_group_members (group_id, user_id, how, linked_to, detail)
        select distinct on (o.user_id) cast(:g as uuid), o.user_id, 'device', m.user_id, coalesce(o.label, '')
          from kryex.partner_group_members m
          join kryex.devices mine on mine.user_id = m.user_id
          join kryex.devices o on o.device_id = mine.device_id and o.user_id <> m.user_id
         where m.group_id = cast(:g as uuid) and m.how = 'email' and not m.excluded
         order by o.user_id, m.added_at
        on conflict (group_id, user_id) do nothing
        returning 1""", g=gid)
    found["device"] = len(r)
    # 4. Accounts last seen on one of the group's networks; linked to a domain account seen there when there is one.
    r = con.run("""
        insert into kryex.partner_group_members (group_id, user_id, how, linked_to, detail)
        select distinct on (d.user_id) cast(:g as uuid), d.user_id, 'network',
               (select m.user_id from kryex.partner_group_members m join kryex.devices md on md.user_id = m.user_id
                 where m.group_id = cast(:g as uuid) and m.how = 'email' and not m.excluded and md.last_ip = d.last_ip
                 order by m.added_at limit 1),
               d.last_ip
          from kryex.devices d
          join kryex.partner_groups g on g.id = cast(:g as uuid)
         where d.last_ip = any(g.ips)
         order by d.user_id, d.last_seen_at desc nulls last
        on conflict (group_id, user_id) do nothing
        returning 1""", g=gid)
    found["network"] = len(r)
    # 5. The partner's plan, once per domain account, only ever upward.
    if auto_tier in ("pro", "enterprise"):
        # Claimed first (one statement), so two refreshes running at once can't both grant the same account.
        due = con.run("""
            update kryex.partner_group_members m set tier_granted_at = now()
              from kryex.profiles p
             where p.user_id = m.user_id and m.group_id = cast(:g as uuid) and m.how = 'email' and not m.excluded
               and m.tier_granted_at is null
            returning m.user_id::text""", g=gid)
        for (uid,) in due:
            tier = _current_tier(con, uid)
            if _RANK.get(tier, 1) < _RANK[auto_tier]:
                con.run("""insert into kryex.entitlements (user_id, tier, source, ends_at)
                           values (cast(:u as uuid), :t, 'partner', null)""", u=uid, t=auto_tier)
                found["pro"] += 1
                try:
                    from . import policy as _policy
                    _policy.audit_event(con, "system", "partner_groups", "partner.tier_granted",
                                        {"user_id": uid, "tier": auto_tier, "group_id": gid, "was": tier},
                                        org_id=_policy.FREE_ORG)
                except Exception:
                    pass
    return found


def _current_tier(con, uid: str) -> str:
    r = con.run("""select tier from kryex.entitlements
                    where user_id = cast(:u as uuid) and starts_at <= now() and (ends_at is null or ends_at > now())
                    order by case tier when 'enterprise' then 3 when 'pro' then 2 else 1 end desc limit 1""", u=uid)
    return r[0][0] if r else "free"


def refresh(con) -> dict:
    """Bring every group up to date. Returns what was added, by group slug. Never raises."""
    out = {}
    try:
        if not _ready(con):
            return {"skipped": "migration 071 not applied"}
        for gid, slug, domains, auto_tier in con.run(
                "select id::text, slug, email_domains, auto_tier from kryex.partner_groups order by created_at"):
            try:
                found = _refresh_group(con, gid, list(domains or []), auto_tier)
                if any(found.values()):
                    out[slug] = found
                    log.info("partner group %s: %s", slug, found)
            except Exception as e:
                log.warning("partner group %s not refreshed: %s", slug, e)
    except Exception as e:
        log.warning("partner groups not refreshed: %s", e)
    return out


_last_refresh = 0.0


def refresh_if_stale(con, max_age_s: float = 30.0) -> dict:
    """For the console: refresh at most every max_age_s per instance (the sign-up job keeps it current anyway), so
    opening a page never waits on it twice in a row."""
    global _last_refresh
    now = time.monotonic()
    if now - _last_refresh < max_age_s:
        return {}
    _last_refresh = now
    return refresh(con)


def tick() -> dict:
    """Called from the sign-up job every 2 minutes, on its own connection."""
    from .main import db
    with db() as con:
        return refresh(con)


def payload(con) -> dict:
    """Every group with its members, for the admin console filter and the Sign-ups page."""
    if not _ready(con):
        return {"groups": [], "ready": False}
    groups = []
    for gid, slug, name, domains, ips, auto_tier, note, created_at in con.run(
            """select id::text, slug, name, email_domains, ips, auto_tier, note, created_at::text
                 from kryex.partner_groups order by created_at"""):
        members = []
        for r in con.run("""
                select m.user_id::text, coalesce(p.email, ''), m.how, m.linked_to::text, coalesce(lp.email, ''), m.detail,
                       m.excluded, m.added_at::text, m.added_by, coalesce(p.status, ''),
                       coalesce((select e.tier from kryex.entitlements e
                                  where e.user_id = m.user_id and e.starts_at <= now() and (e.ends_at is null or e.ends_at > now())
                                  order by case e.tier when 'enterprise' then 3 when 'pro' then 2 else 1 end desc limit 1), 'free'),
                       (select max(d.last_seen_at)::text from kryex.devices d where d.user_id = m.user_id),
                       (select d.last_ip from kryex.devices d where d.user_id = m.user_id
                         order by d.last_seen_at desc nulls last limit 1)
                  from kryex.partner_group_members m
                  left join kryex.profiles p on p.user_id = m.user_id
                  left join kryex.profiles lp on lp.user_id = m.linked_to
                 where m.group_id = cast(:g as uuid)
                 order by case m.how when 'email' then 0 when 'manual' then 1 when 'device' then 2 else 3 end, lower(p.email)""",
                         g=gid):
            members.append({"user_id": r[0], "email": r[1], "how": r[2], "linked_to": r[3] or "",
                            "linked_email": r[4], "detail": r[5], "excluded": bool(r[6]), "added_at": r[7],
                            "added_by": r[8], "status": r[9], "tier": r[10], "last_seen": r[11] or "",
                            "last_ip": r[12] or ""})
        groups.append({"id": gid, "slug": slug, "name": name, "email_domains": list(domains or []),
                       "ips": list(ips or []), "auto_tier": auto_tier or "", "note": note, "created_at": created_at,
                       "members": members, "count": sum(1 for m in members if not m["excluded"])})
    return {"groups": groups, "ready": True}


def member_ids(con, group: str) -> list:
    """Live member user_ids of a group (by id or slug) -- the server-side filter for Usage and Insights.
    Unknown group = no one (an empty filter result, never "everyone")."""
    if not group or not _ready(con):
        return []
    try:
        uuid.UUID(group)
        r = con.run("""select user_id::text from kryex.partner_group_members
                        where group_id = cast(:g as uuid) and not excluded""", g=group)
    except ValueError:
        r = con.run("""select m.user_id::text from kryex.partner_group_members m join kryex.partner_groups g on g.id = m.group_id
                        where g.slug = :s and not m.excluded""", s=group.strip().lower())
    return [x[0] for x in r]
