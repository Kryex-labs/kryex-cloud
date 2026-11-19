"""Same limits for everyone (Kryex Labs staff, Kryex Admin > Access & quotas > Limits for everyone).

Kryex's own models (the free-users org and the default org) give every person the same daily allowance, with no
special treatment for anyone: one number per model, the same for all.

  snapshot(con)                    what everyone gets now, and every exception to it (personal limits, extra tokens
                                   still running, design-partner plans, automatic top-ups)
  apply(con, limits, hours, actor) set the numbers and remove every exception, in one transaction:
      * each model's limit for everyone  (gateway_models.default_limit_tokens / default_reset_hours)
      * personal limits on Kryex's models go     (user_model_quota)  -> everyone is on the number above
      * personal overall-pool limits go          (user_pool_quota)
      * extra tokens still running end now       (user_quota_bonus)  -- unless keep_extras
      * design-partner plans end: no plan limits, no plan top-ups, no free-plan exemption, no automatic Pro
        (partner_groups.quota / free_plan_exempt / auto_tier; the group itself stays, for the Partner filter)
      * automatic top-ups are off               (orgs.settings.auto_more_usage.enabled = false)
      Everyone's app re-reads its limits at once (manifest bump). The rows removed come back in the result and in the
      audit event, so nothing is lost.

`limits` is {family or model key: tokens}: "opus" / "sonnet" / "haiku" set every Kryex model of that family (both
orgs); a model key sets that one model. Models not named keep their current number (their personal limits still go).

Asking for more still works the way staff want it: a person's "Ask for more" waits for staff, who can give extra until
the limit resets. Nothing is ever handed out automatically.
"""
from __future__ import annotations

import json
import logging

from . import policy as _policy

log = logging.getLogger("kryex.everyone_limits")

KRYEX_ORGS = (_policy.FREE_ORG, _policy.DEFAULT_ORG)
FAMILIES = ("opus", "sonnet", "haiku")
MAX_TOKENS = 10 ** 12


def family_of(key: str, name: str = "") -> str:
    s = f"{key} {name}".lower()
    for f in FAMILIES:
        if f in s:
            return f
    return ""


def models(con) -> list:
    """Kryex's own enabled models: [{key, name, org, family, limit, hours}]."""
    rows = con.run("""select m.key, m.display_name, m.org_id::text, m.default_limit_tokens, m.default_reset_hours
                        from kryex.gateway_models m
                       where m.enabled and m.org_id::text = any(:orgs)
                       order by m.display_name, m.key""", orgs=list(KRYEX_ORGS))
    return [{"key": k, "name": n or k, "org": "free" if o == _policy.FREE_ORG else "default", "family": family_of(k, n),
             "limit": int(lim or 0), "hours": int(h or 24)} for k, n, o, lim, h in rows]


def _has(con, table: str) -> bool:
    r = con.run("select to_regclass(:t) is not null", t=f"kryex.{table}")
    return bool(r and r[0][0])


def snapshot(con) -> dict:
    ms = models(con)
    keys = [m["key"] for m in ms]
    names = {m["key"]: m["name"] for m in ms}
    fams = {}
    for f in FAMILIES:
        fm = [m for m in ms if m["family"] == f]
        if fm:
            lims = sorted({(m["limit"], m["hours"]) for m in fm})
            fams[f] = {"limit": lims[0][0], "hours": lims[0][1], "same": len(lims) == 1,
                       "models": [m["key"] for m in fm]}
    personal = [{"email": e or "", "model_key": k, "model": names.get(k, k), "limit": int(lim or 0), "by": by or ""}
                for e, k, lim, by in con.run(
                    """select u.email, q.model_key, q.limit_tokens, q.updated_by from kryex.user_model_quota q
                         left join auth.users u on u.id = q.user_id
                        where q.model_key = any(:ks) order by q.model_key, q.limit_tokens desc""", ks=keys or [""])]
    pool = [{"email": e or "", "limit": int(lim or 0)} for e, lim in con.run(
        """select u.email, q.limit_tokens from kryex.user_pool_quota q
             join kryex.profiles p on p.user_id = q.user_id left join auth.users u on u.id = q.user_id
            where coalesce(p.org_id::text, :d) = any(:orgs)""", d=_policy.DEFAULT_ORG, orgs=list(KRYEX_ORGS))]
    extras = []
    if _has(con, "user_quota_bonus"):
        extras = [{"email": e or "", "model_key": k, "model": names.get(k, k or "overall"), "tokens": int(t or 0),
                   "until": u.isoformat() if hasattr(u, "isoformat") else str(u), "by": by or ""}
                  for e, k, t, u, by in con.run(
                      """select u.email, b.model_key, b.bonus_tokens, b.expires_at, b.granted_by
                           from kryex.user_quota_bonus b
                           join kryex.profiles p on p.user_id = b.user_id left join auth.users u on u.id = b.user_id
                          where b.expires_at > now() and coalesce(p.org_id::text, :d) = any(:orgs)
                          order by b.expires_at""", d=_policy.DEFAULT_ORG, orgs=list(KRYEX_ORGS))]
    plans = []
    if _has(con, "partner_groups"):
        cols = {c for (c,) in con.run("""select column_name from information_schema.columns
                                          where table_schema = 'kryex' and table_name = 'partner_groups'""")}
        if {"quota", "free_plan_exempt"} <= cols:
            from . import partner_groups as _pg
            for slug, name, quota, exempt, tier in con.run(
                    "select slug, name, quota, free_plan_exempt, auto_tier from kryex.partner_groups order by name"):
                n = len(_pg.clean_plan(quota)["models"])
                if n or exempt or tier:
                    plans.append({"slug": slug, "name": name, "models": n, "free_plan_exempt": bool(exempt),
                                  "auto_tier": tier or ""})
    auto = []
    for oid, name, s in con.run("""select id::text, name, settings->'auto_more_usage' from kryex.orgs
                                    where id::text = any(:orgs)""", orgs=list(KRYEX_ORGS)):
        s = s if isinstance(s, dict) else (json.loads(s) if isinstance(s, str) and s else {})
        auto.append({"org": name, "enabled": bool((s or {}).get("enabled"))})
    exceptions = len(personal) + len(pool) + len(extras) + len(plans) + sum(1 for a in auto if a["enabled"])
    return {"families": fams, "models": ms, "personal": personal, "pool": pool, "extras": extras,
            "partner_plans": plans, "auto_topups": auto, "exceptions": exceptions,
            "everyone_same": exceptions == 0 and all(f["same"] for f in fams.values())}


def _clean_limits(limits: dict, ms: list) -> dict:
    """{model key: tokens} for every model the request names (by family or key). Raises ValueError."""
    if not isinstance(limits, dict) or not limits:
        raise ValueError("Give at least one limit")
    by_key = {m["key"]: m for m in ms}
    out = {}
    for name, v in limits.items():
        try:
            tokens = int(v)
        except (TypeError, ValueError):
            raise ValueError(f"{name}: the limit must be a whole number of tokens")
        if not (1_000 <= tokens <= MAX_TOKENS):
            raise ValueError(f"{name}: the limit must be between 1,000 and 1,000,000,000,000 tokens")
        n = str(name or "").strip()
        if n.lower() in FAMILIES:
            hit = [m["key"] for m in ms if m["family"] == n.lower()]
            if not hit:
                raise ValueError(f"No Kryex {n} model is switched on")
            for k in hit:
                out[k] = tokens
        elif n in by_key:
            out[n] = tokens
        else:
            raise ValueError(f"{n}: not one of Kryex's models")
    return out


def apply(con, limits: dict, hours: int = 24, actor: str = "", keep_extras: bool = False) -> dict:
    """Everyone gets the same: see the module docstring. The caller owns the transaction (db() commits)."""
    try:
        hours = 24 if hours is None else int(hours)       # 0 is refused below, never read as "the default"
    except (TypeError, ValueError):
        raise ValueError("hours must be a whole number")
    if not (1 <= hours <= 24 * 365):
        raise ValueError("hours must be between 1 and 8760")
    ms = models(con)
    set_to = _clean_limits(limits, ms)
    keys = [m["key"] for m in ms]
    orgs = list(KRYEX_ORGS)
    changed = []
    for k, tokens in set_to.items():
        r = con.run("""update kryex.gateway_models set default_limit_tokens = :l, default_reset_hours = :h
                        where key = :k and org_id::text = any(:orgs)
                          and (default_limit_tokens is distinct from :l or default_reset_hours is distinct from :h)
                        returning key""", l=tokens, h=hours, k=k, orgs=orgs)
        if r:
            changed.append(k)
    personal = [{"user_id": u, "model_key": k, "limit_tokens": int(lim or 0), "reset_hours": int(h or 24),
                 "updated_by": by or ""}
                for u, k, lim, h, by in con.run(
                    """delete from kryex.user_model_quota where model_key = any(:ks)
                       returning user_id::text, model_key, limit_tokens, reset_hours, updated_by""", ks=keys or [""])]
    pool = [{"user_id": u, "limit_tokens": int(lim or 0), "reset_mode": m, "reset_hours": int(h or 24)}
            for u, lim, m, h in con.run(
                """delete from kryex.user_pool_quota q using kryex.profiles p
                    where p.user_id = q.user_id and coalesce(p.org_id::text, :d) = any(:orgs)
                    returning q.user_id::text, q.limit_tokens, q.reset_mode, q.reset_hours""",
                d=_policy.DEFAULT_ORG, orgs=orgs)]
    extras = []
    if not keep_extras and _has(con, "user_quota_bonus"):
        extras = [{"id": int(i), "user_id": u, "model_key": k, "bonus_tokens": int(t or 0),
                   "expires_at": e.isoformat() if hasattr(e, "isoformat") else str(e)}
                  for i, u, k, t, e in con.run(
                      """with ended as (
                           select b.id, b.expires_at as was from kryex.user_quota_bonus b
                             join kryex.profiles p on p.user_id = b.user_id
                            where b.expires_at > now() and coalesce(p.org_id::text, :d) = any(:orgs))
                         update kryex.user_quota_bonus b set expires_at = now() from ended
                          where b.id = ended.id
                         returning b.id, b.user_id::text, b.model_key, b.bonus_tokens, ended.was""",
                      d=_policy.DEFAULT_ORG, orgs=orgs)]
    plans = []
    if _has(con, "partner_groups"):
        cols = {c for (c,) in con.run("""select column_name from information_schema.columns
                                          where table_schema = 'kryex' and table_name = 'partner_groups'""")}
        if {"quota", "free_plan_exempt"} <= cols:
            from . import partner_groups as _pg
            for gid, slug, quota, exempt, tier in con.run(
                    "select id::text, slug, quota, free_plan_exempt, auto_tier from kryex.partner_groups"):
                if _pg.clean_plan(quota)["models"] or exempt or tier:
                    plans.append({"id": gid, "slug": slug, "quota": _pg.clean_plan(quota), "free_plan_exempt": bool(exempt),
                                  "auto_tier": tier or ""})
                    con.run("""update kryex.partner_groups set quota = cast(:q as jsonb), free_plan_exempt = false,
                                      auto_tier = null, updated_at = now() where id = cast(:g as uuid)""",
                            q=json.dumps({"models": {}}), g=gid)
            _pg._MEMBER_CACHE.clear()
            _pg._PERSONAL_CACHE.clear()
    auto_off = [o for (o,) in con.run(
        """update kryex.orgs set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{auto_more_usage,enabled}', 'false'::jsonb, true)
            where id::text = any(:orgs) and coalesce((settings->'auto_more_usage'->>'enabled')::boolean, false)
            returning name""", orgs=orgs)]
    bumped = 0
    try:
        ids = [u for (u,) in con.run("""select p.user_id::text from kryex.profiles p
                                         where coalesce(p.org_id::text, :d) = any(:orgs)""",
                                     d=_policy.DEFAULT_ORG, orgs=orgs)]
        bumped = _policy.bump_manifests(con, ids)          # every app re-reads its limits now
    except Exception as e:
        log.info("limits for everyone: apps not told at once (%s); they pick it up on their next check", e)
    result = {"limits": {k: set_to[k] for k in set_to}, "hours": hours, "models_changed": changed,
              "personal_removed": personal, "pool_removed": pool, "extras_ended": extras, "partner_plans_ended": plans,
              "auto_topups_off": auto_off, "apps_told": bumped}
    try:
        _policy.audit_event(con, "admin", actor or "platform", "platform.limits.everyone_same",
                            {**result, "apps_told": bumped}, org_id=_policy.FREE_ORG)
    except Exception as e:
        log.warning("limits for everyone: audit event not written (%s)", e)
    return result
