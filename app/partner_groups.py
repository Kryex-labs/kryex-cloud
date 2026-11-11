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

The partner's plan (migration 072, partner_groups.quota / free_plan_exempt) -- only when staff set one:
  * every work account (email / manual member) gets the plan's "limit" as its own limit on each model in it, as a
    per-person override tagged updated_by 'partner:<slug>' (a fresh window when it is first set, so nobody is cut off
    mid-work). The refresh keeps those rows in line with the plan and removes them when the person leaves the group
    or the model leaves the plan. A limit staff set by hand (updated_by 'admin') is never touched, except by
    apply_plan_to_all() -- the "Apply to everyone" button.
  * app/auto_usage.py answers their "Ask for more" with the plan's top-ups (amount, per_day), never past "max" a day,
    and not paused by the free plan's budget.
  * free_plan_exempt: app/free_guard.py leaves their calls alone and app/free_access.py never withholds the free models
    from a work email at first sign-in. The plan's daily maximums still bound what they use.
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
        plans = _plan_ready(con)
        plan_col = "quota" if plans else "'{}'::jsonb"
        for gid, slug, domains, auto_tier, plan in con.run(
                f"""select id::text, slug, email_domains, auto_tier, {plan_col}
                      from kryex.partner_groups order by created_at"""):
            try:
                found = _refresh_group(con, gid, list(domains or []), auto_tier)
                if plans:
                    found["plan"] = _apply_plan(con, gid, slug, clean_plan(plan))
                    found["answered"] = _answer_pending(con, gid, clean_plan(plan))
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
    plans = _plan_ready(con)
    plan_cols = "quota, free_plan_exempt" if plans else "'{}'::jsonb, false"
    for gid, slug, name, domains, ips, auto_tier, note, created_at, plan, exempt in con.run(
            f"""select id::text, slug, name, email_domains, ips, auto_tier, note, created_at::text, {plan_cols}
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
                       "members": members, "count": sum(1 for m in members if not m["excluded"]),
                       "plan": clean_plan(plan), "free_plan_exempt": bool(exempt), "plans": plans})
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


# ── The partner's plan (migration 072) ────────────────────────────────────────
WORK = ["email", "manual"]
PLAN_FIELDS = {"limit": (1_000, 10**12), "amount": (1_000, 10**12), "per_day": (0, 20), "max": (0, 10**12)}
_PLAN_COLS = {"ok": False}
_MEMBER_CACHE: dict = {}             # user_id -> (expires monotonic, plan dict | None)
_MEMBER_TTL_S = 60.0


def _plan_ready(con) -> bool:
    """Migration 072 applied (checked, not assumed; remembered once true)."""
    if _PLAN_COLS["ok"]:
        return True
    try:
        r = con.run("""select 1 from information_schema.columns
                        where table_schema = 'kryex' and table_name = 'partner_groups' and column_name = 'free_plan_exempt'""")
        _PLAN_COLS["ok"] = bool(r)
    except Exception:
        return False
    return _PLAN_COLS["ok"]


def clean_plan(raw) -> dict:
    """{"models": {key: {limit, amount, per_day, max}}}, numbers clamped; max is 0 (no daily maximum) or at least limit."""
    if isinstance(raw, str):
        try:
            import json as _json
            raw = _json.loads(raw)
        except Exception:
            raw = {}
    models = raw.get("models") if isinstance(raw, dict) else None
    out = {}
    if isinstance(models, dict):
        for key, rule in list(models.items())[:50]:
            if not isinstance(key, str) or not key.strip() or not isinstance(rule, dict):
                continue
            r = {}
            for f, (lo, hi) in PLAN_FIELDS.items():
                try:
                    r[f] = max(lo, min(hi, int(rule.get(f) or 0)))
                except (TypeError, ValueError):
                    r[f] = lo
            if r["max"] and r["max"] < r["limit"]:
                r["max"] = r["limit"]
            out[key.strip()[:200]] = r
    return {"models": out}


def _bump(con, users) -> None:
    _MEMBER_CACHE.clear()
    _PERSONAL_CACHE.clear()
    try:
        from . import policy as _policy
        _policy.bump_manifests(con, users)          # their apps re-read their limits now
    except Exception:
        pass


def _apply_plan(con, gid: str, slug: str, plan: dict) -> int:
    """Keep the plan's own per-person limits in line with the plan. Returns how many people changed."""
    tag = f"partner:{slug}"
    models = plan.get("models") or {}
    touched = set()
    for key, rule in models.items():
        # A work account with no limit of its own on this model gets the plan's, in a fresh window (nobody is cut off).
        for (uid,) in con.run("""
                insert into kryex.user_model_quota (user_id, model_key, limit_tokens, reset_hours, window_start,
                                                    tokens_used, updated_by)
                select m.user_id, :k, :l, 24, now(), 0, :tag
                  from kryex.partner_group_members m
                  join kryex.profiles p on p.user_id = m.user_id
                 where m.group_id = cast(:g as uuid) and m.how = any(cast(:w as text[])) and not m.excluded
                   and exists (select 1 from kryex.gateway_models gm where gm.key = :k)
                on conflict (user_id, model_key) do nothing
                returning user_id::text""", k=key, l=rule["limit"], tag=tag, g=gid, w=WORK):
            touched.add(uid)
        # The plan's own rows follow a changed plan (same window and usage; only the limit moves).
        for (uid,) in con.run("""
                update kryex.user_model_quota q set limit_tokens = :l, updated_at = now()
                  from kryex.partner_group_members m
                 where m.group_id = cast(:g as uuid) and m.user_id = q.user_id and m.how = any(cast(:w as text[]))
                   and not m.excluded and q.model_key = :k and q.updated_by = :tag and q.limit_tokens <> :l
                returning q.user_id::text""", l=rule["limit"], g=gid, w=WORK, k=key, tag=tag):
            touched.add(uid)
    # The plan's rows go when the person leaves the group (or stops being a work account) or the model leaves the plan.
    for (uid,) in con.run("""
            delete from kryex.user_model_quota q
             where q.updated_by = :tag
               and (not (q.model_key = any(cast(:ks as text[])))
                    or not exists (select 1 from kryex.partner_group_members m
                                    where m.group_id = cast(:g as uuid) and m.user_id = q.user_id
                                      and m.how = any(cast(:w as text[])) and not m.excluded))
            returning q.user_id::text""", tag=tag, ks=list(models) or [""], g=gid, w=WORK):
        touched.add(uid)
    if touched:
        _bump(con, touched)
    return len(touched)


def _answer_pending(con, gid: str, plan: dict) -> int:
    """Asks for more that work accounts left pending on a plan model (before the plan existed, or while it was used
    up) are answered by the plan now. Returns how many were granted."""
    keys = list((plan.get("models") or {}).keys())
    if not keys:
        return 0
    from . import auto_usage as _auto_usage, policy as _policy
    n = 0
    for uid, key, rid, org in con.run("""
            select r.user_id::text, r.model_key, r.id, coalesce(p.org_id, cast(:d as uuid))::text
              from kryex.access_requests r
              join kryex.partner_group_members m on m.user_id = r.user_id
              join kryex.profiles p on p.user_id = r.user_id
             where m.group_id = cast(:g as uuid) and m.how = any(cast(:w as text[])) and not m.excluded
               and r.status = 'pending' and r.kind = 'more_usage' and r.model_key = any(cast(:ks as text[]))
             order by r.created_at limit 50""", d=_policy.DEFAULT_ORG, g=gid, w=WORK, ks=keys):
        if _auto_usage.try_grant(con, uid, org, key, rid):
            n += 1
    return n


def end_plan(con, slug: str) -> int:
    """A deleted group: its plan's per-person limits go (people fall back to the model defaults). Plans given stay."""
    users = {r[0] for r in con.run("delete from kryex.user_model_quota where updated_by = :t returning user_id::text",
                                   t=f"partner:{slug}")}
    if users:
        _bump(con, users)
    return len(users)


def apply_plan_to_all(con, gid: str, actor: str) -> dict:
    """"Apply to everyone": every work account gets the plan's limit on every model in the plan, replacing a limit
    staff set by hand, in a fresh window. Returns {limits, people}."""
    if not _plan_ready(con):
        return {"limits": 0, "people": 0}
    r = con.run("select slug, quota from kryex.partner_groups where id = cast(:g as uuid)", g=gid)
    if not r:
        return {"limits": 0, "people": 0}
    slug, plan = r[0][0], clean_plan(r[0][1])
    n, users = 0, set()
    for key, rule in plan["models"].items():
        for (uid,) in con.run("""
                insert into kryex.user_model_quota (user_id, model_key, limit_tokens, reset_hours, window_start,
                                                    tokens_used, updated_by)
                select m.user_id, :k, :l, 24, now(), 0, :tag
                  from kryex.partner_group_members m
                  join kryex.profiles p on p.user_id = m.user_id
                 where m.group_id = cast(:g as uuid) and m.how = any(cast(:w as text[])) and not m.excluded
                   and exists (select 1 from kryex.gateway_models gm where gm.key = :k)
                on conflict (user_id, model_key) do update
                   set limit_tokens = excluded.limit_tokens, reset_hours = 24, window_start = now(), tokens_used = 0,
                       updated_by = excluded.updated_by, updated_at = now()
                 where kryex.user_model_quota.updated_by <> excluded.updated_by
                    or kryex.user_model_quota.limit_tokens <> excluded.limit_tokens
                returning user_id::text""", k=key, l=rule["limit"], tag=f"partner:{slug}", g=gid, w=WORK):
            n += 1
            users.add(uid)
    if users:
        _bump(con, users)
        try:
            from . import policy as _policy
            _policy.audit_event(con, "admin", actor, "platform.partner_group.plan_applied",
                                {"group_id": gid, "limits_set": n, "people": len(users)}, org_id=_policy.FREE_ORG)
        except Exception:
            pass
    return {"limits": n, "people": len(users)}


def member_plan(con, user_id: str) -> dict | None:
    """The partner plan that governs this person: {slug, name, models, free_plan_exempt} for a live work account of a
    group with a plan (or exempt), else None. Cached a minute per instance; a problem means None (the org's rules)."""
    if not user_id:
        return None
    now = time.monotonic()
    hit = _MEMBER_CACHE.get(str(user_id))
    if hit and hit[0] > now:
        return hit[1]
    plan = None
    try:
        if _plan_ready(con):
            r = con.run("""select g.slug, g.name, g.quota, g.free_plan_exempt
                             from kryex.partner_group_members m join kryex.partner_groups g on g.id = m.group_id
                            where m.user_id = cast(:u as uuid) and m.how = any(cast(:w as text[])) and not m.excluded
                            order by g.created_at limit 1""", u=str(user_id), w=WORK)
            if r:
                p = clean_plan(r[0][2])
                if p["models"] or r[0][3]:
                    plan = {"slug": r[0][0], "name": r[0][1], "models": p["models"], "free_plan_exempt": bool(r[0][3])}
    except Exception as e:
        log.info("partner plan for %s not read: %s", user_id, e)
        return None
    if len(_MEMBER_CACHE) > 5000:
        _MEMBER_CACHE.clear()
    _MEMBER_CACHE[str(user_id)] = (now + _MEMBER_TTL_S, plan)
    return plan


_PERSONAL_CACHE: dict = {}           # user_id -> (expires monotonic, {"group", "domain"} | None)


def personal_member(con, user_id: str) -> dict | None:
    """A design partner's person on a PERSONAL account: linked to the group by computer or network (not a work email,
    not added by hand, not taken out). {"group": name, "domain": first work-email domain} -- only for a group with a
    work-email domain to point them to -- else None. Cached a minute per instance (shares _bump's clear); a problem
    means None."""
    if not user_id:
        return None
    now = time.monotonic()
    hit = _PERSONAL_CACHE.get(str(user_id))
    if hit and hit[0] > now:
        return hit[1]
    out = None
    try:
        r = con.run("""select g.name, g.email_domains[1]
                         from kryex.partner_group_members m join kryex.partner_groups g on g.id = m.group_id
                        where m.user_id = cast(:u as uuid) and m.how in ('device', 'network') and not m.excluded
                          and coalesce(array_length(g.email_domains, 1), 0) > 0
                          and not exists (select 1 from kryex.partner_group_members w
                                           where w.user_id = m.user_id and w.how = any(cast(:w as text[])) and not w.excluded)
                        order by g.created_at limit 1""", u=str(user_id), w=WORK)
        if r and r[0][1]:
            out = {"group": r[0][0], "domain": str(r[0][1]).strip().lower()}
    except Exception as e:
        log.info("partner personal check for %s skipped: %s", user_id, e)
        return None
    if len(_PERSONAL_CACHE) > 5000:
        _PERSONAL_CACHE.clear()
    _PERSONAL_CACHE[str(user_id)] = (now + _MEMBER_TTL_S, out)
    return out


def free_plan_exempt(con, user_id: str) -> bool:
    p = member_plan(con, user_id)
    return bool(p and p.get("free_plan_exempt"))


def exempt_work_email(con, email: str) -> bool:
    """A work email at the domain of a group whose people skip the free plan's rules (first sign-in: never judged)."""
    e = (email or "").strip().lower()
    dom = e.rsplit("@", 1)[-1] if "@" in e else ""
    if not dom:
        return False
    try:
        if not (_ready(con) and _plan_ready(con)):
            return False
        return bool(con.run("""select 1 from kryex.partner_groups
                                where free_plan_exempt and :d = any(email_domains) limit 1""", d=dom))
    except Exception:
        return False
