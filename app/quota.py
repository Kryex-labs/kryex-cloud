"""Token limits: which limit governs a call, how much is left, and what to offer when it is spent.

Three layers, most specific first (see migrations/020_quota_layers.sql):
  override  kryex.user_model_quota      one user + one model            (admin, per user)
  model     gateway_models.default_*    every user of the org + a model (admin, per model)
  pool      user_pool_quota / org_pool_default / baseline               everything else

A model governed by `override` or `model` never draws from the pool, and the pool is charged only
for the models it governs. A limit of 0 means unlimited. Windows reset lazily on the next call.
"""
from datetime import datetime, timedelta, timezone

from .main import current_tier

BASELINE_POOL = 1_000_000            # tokens per day, for free and pro, until an admin changes it
_DEFAULT_ORG = "00000000-0000-0000-0000-000000000001"
MODES = ("daily", "rolling")


def _now():
    return datetime.now(timezone.utc)


def _midnight(now):
    return now.replace(hour=0, minute=0, second=0, microsecond=0)


def window_state(row, mode, hours, now=None):
    """(used, reset_at) for a counter row (window_start, tokens_used) or None.
    `daily` windows are the UTC calendar day; `rolling` ones run `hours` from the first use.
    An expired or missing window reads as zero used; reset_at is then when a window opened now ends."""
    now = now or _now()
    if mode == "daily":
        mid = _midnight(now)
        if row and row[0] >= mid:
            return int(row[1] or 0), mid + timedelta(days=1)
        return 0, mid + timedelta(days=1)
    span = timedelta(hours=int(hours or 24))
    if row and now - row[0] < span:
        return int(row[1] or 0), row[0] + span
    return 0, now + span


def pool_rule(con, user_id):
    """The overall pool that governs this user: {limit, mode, hours, source}."""
    r = con.run("select limit_tokens, reset_mode, reset_hours from kryex.user_pool_quota where user_id=:u",
                u=user_id)
    if r:
        return {"limit": int(r[0][0]), "mode": r[0][1], "hours": int(r[0][2]), "source": "user"}
    tier = current_tier(con, user_id)
    r = con.run("""select d.limit_tokens, d.reset_mode, d.reset_hours
                     from kryex.org_pool_default d
                     join kryex.profiles p on d.org_id = coalesce(p.org_id, cast(:dorg as uuid))
                    where p.user_id = cast(:u as uuid) and d.tier = :t""",
                u=user_id, t=tier, dorg=_DEFAULT_ORG)
    if r:
        return {"limit": int(r[0][0]), "mode": r[0][1], "hours": int(r[0][2]), "source": "org"}
    # enterprise never used the hosted pool (0 = unlimited), everyone else gets the baseline
    return {"limit": 0 if tier == "enterprise" else BASELINE_POOL, "mode": "daily", "hours": 24,
            "source": "baseline"}


def pool_state(con, user_id, now=None):
    rule = pool_rule(con, user_id)
    row = con.run("select window_start, tokens_used from kryex.user_pool_usage where user_id=:u", u=user_id)
    used, reset_at = window_state(row[0] if row else None, rule["mode"], rule["hours"], now)
    return {**rule, "used": used, "reset_at": reset_at}


def states(con, user_id, keys, now=None, pool=None):
    """{model_key: {scope, limit, used, reset_at, mode, hours}} for each key. scope is
    'override' | 'model' | 'pool'. Queries are batched; the pool is read only when needed
    (or passed in as `pool`, a pool_state() result already in hand)."""
    now = now or _now()
    keys = list(keys)
    if not keys:
        return {}
    ov = {r[0]: r for r in con.run(
        """select model_key, limit_tokens, reset_hours, window_start, tokens_used
             from kryex.user_model_quota where user_id=:u and model_key = any(:ks)""", u=user_id, ks=keys)}
    df = {r[0]: r for r in con.run(
        "select key, default_limit_tokens, default_reset_hours from kryex.gateway_models where key = any(:ks)",
        ks=keys)}
    need_win = [k for k in keys if k not in ov and df.get(k) and df[k][1]]
    win = {}
    if need_win:
        win = {r[0]: r for r in con.run(
            """select model_key, window_start, tokens_used from kryex.user_model_window
                where user_id=:u and model_key = any(:ks)""", u=user_id, ks=need_win)}
    out = {}
    for k in keys:
        if k in ov:
            _, lim, hrs, ws, tu = ov[k]
            used, reset_at = window_state((ws, tu), "rolling", hrs, now)
            out[k] = {"scope": "override", "limit": int(lim), "used": used, "reset_at": reset_at,
                      "mode": "rolling", "hours": int(hrs)}
        elif df.get(k) and df[k][1]:
            lim, hrs = int(df[k][1]), int(df[k][2] or 24)
            w = win.get(k)
            used, reset_at = window_state((w[1], w[2]) if w else None, "rolling", hrs, now)
            out[k] = {"scope": "model", "limit": lim, "used": used, "reset_at": reset_at,
                      "mode": "rolling", "hours": hrs}
        else:
            if pool is None:
                pool = pool_state(con, user_id, now)
            out[k] = {"scope": "pool", "limit": pool["limit"], "used": pool["used"],
                      "reset_at": pool["reset_at"], "mode": pool["mode"], "hours": pool["hours"]}
    return out


def _expired_sql(table, mode):
    if mode == "daily":
        return f"{table}.window_start < :mid"
    return f"now() - {table}.window_start >= make_interval(hours => :h)"


def _add(con, table, keycols, keyvals, tokens, mode, hours, now):
    """Add tokens to a counter row, opening a fresh window first if the old one has ended."""
    exp = _expired_sql(table, mode)
    cols = ", ".join(keycols)
    ph = ", ".join(f":k{i}" for i in range(len(keycols)))
    args = {f"k{i}": v for i, v in enumerate(keyvals)}
    con.run(f"""insert into {table} ({cols}, window_start, tokens_used) values ({ph}, now(), :t)
                on conflict ({cols}) do update set
                  tokens_used  = case when {exp} then :t else {table}.tokens_used + :t end,
                  window_start = case when {exp} then now() else {table}.window_start end""",
            t=int(tokens), mid=_midnight(now), h=int(hours), **args)


def charge(con, user_id, model_key, tokens, now=None):
    """Record `tokens` against whichever layer governs this model (never two of them)."""
    now = now or _now()
    if tokens <= 0:
        return
    st = states(con, user_id, [model_key], now)[model_key]
    if st["scope"] == "override":
        con.run("""update kryex.user_model_quota
                      set tokens_used = case
                            when now() - window_start >= make_interval(hours => reset_hours)
                            then :t else tokens_used + :t end,
                          window_start = case
                            when now() - window_start >= make_interval(hours => reset_hours)
                            then now() else window_start end
                    where user_id=:u and model_key=:m""", u=user_id, m=model_key, t=int(tokens))
    elif st["scope"] == "model":
        _add(con, "kryex.user_model_window", ["user_id", "model_key"], [user_id, model_key],
             tokens, "rolling", st["hours"], now)
    else:
        _add(con, "kryex.user_pool_usage", ["user_id"], [user_id], tokens, st["mode"], st["hours"], now)


def fmt_tokens(n):
    n = int(n)
    if n >= 1_000_000:
        v = n / 1_000_000
        return f"{v:.1f}".rstrip("0").rstrip(".") + "M"
    if n >= 1_000:
        return f"{round(n / 1_000)}k"
    return str(n)


def reset_text(st):
    if st["mode"] == "daily" and st["scope"] == "pool":
        return "midnight UTC"
    return st["reset_at"].strftime("%Y-%m-%d %H:%M UTC")


def blocked_response(con, user_id, model_key, model_names, allowed_keys, st):
    """The body of the 429 for a spent limit: a plain `detail` string (what every client already
    reads) plus structured fields, including the other models this user can still call."""
    alts = []
    others = [k for k in allowed_keys if k != model_key]
    if others:
        for k, s in states(con, user_id, others).items():
            if s["limit"] and s["used"] >= s["limit"]:
                continue
            alts.append({"key": k, "display_name": model_names.get(k, k),
                         "remaining": (s["limit"] - s["used"]) if s["limit"] else None,
                         "unlimited": not s["limit"]})
    alts.sort(key=lambda a: (a["remaining"] is not None, -(a["remaining"] or 0)))
    alts = alts[:5]
    if st["scope"] == "pool":
        head = ("Daily token quota exhausted. " if st["mode"] == "daily" else "Token quota exhausted. ")
        head += f"Resets at {reset_text(st)}."
        code = "pool_quota_exhausted"
    else:
        head = f"Model quota exhausted for {model_key}. Resets at {reset_text(st)}."
        code = "model_quota_exhausted"
    tail = ""
    if alts:
        names = ", ".join(a["display_name"] + ("" if a["unlimited"] else f" ({fmt_tokens(a['remaining'])} left)")
                          for a in alts)
        tail = f" You can still use: {names}."
    return {"detail": head + tail, "code": code, "model": model_key,
            "used": st["used"], "limit": st["limit"], "scope": st["scope"],
            "reset_at": st["reset_at"].isoformat(), "alternatives": alts}


# The models a user may call: enabled AND (an explicit grant OR (open to all AND owned by the user's org, or
# shared)). One definition, used by the gateway's model list and by the limits view below, so they cannot drift.
ALLOWED_SQL = """m.enabled
              and (exists (select 1 from kryex.user_model_access a
                            where a.model_key = m.key and a.user_id = cast(:uid as uuid))
                   or (m.open_to_all
                       and (m.org_id is null
                            or m.org_id = coalesce(p.org_id, cast(:dorg as uuid)))))"""


def limits_snapshot(con, user_id, now=None):
    """Everything the desktop's live Usage page shows, in TWO queries (the page polls every few seconds):
    each model this user may call with the limit that governs it and how much of it is used, the overall
    pool, the plan, today's total and which models have a pending request for more. Same rules as
    states()/pool_state() (a test compares them)."""
    now = now or _now()
    rows = con.run(f"""
        select m.key, m.display_name,
               q.limit_tokens, q.reset_hours, q.window_start, q.tokens_used,
               m.default_limit_tokens, m.default_reset_hours, w.window_start, w.tokens_used
          from kryex.gateway_models m
          join kryex.profiles p on p.user_id = cast(:uid as uuid)
          left join kryex.user_model_quota q on q.user_id = p.user_id and q.model_key = m.key
          left join kryex.user_model_window w on w.user_id = p.user_id and w.model_key = m.key
         where {ALLOWED_SQL}
         order by lower(m.display_name), m.key""", uid=user_id, dorg=_DEFAULT_ORG)
    meta = con.run("""
        select upq.limit_tokens, upq.reset_mode, upq.reset_hours,
               opd.limit_tokens, opd.reset_mode, opd.reset_hours,
               t.tier, pu.window_start, pu.tokens_used,
               (select coalesce(sum(tokens_used), 0) from kryex.quota_counters c
                 where c.user_id = p.user_id and c.day = current_date),
               (select coalesce(array_agg(r.model_key), '{}') from kryex.access_requests r
                 where r.user_id = p.user_id and r.status = 'pending')
          from kryex.profiles p
          cross join lateral (select coalesce((select e.tier from kryex.entitlements e
                                                where e.user_id = p.user_id and e.starts_at <= now()
                                                  and (e.ends_at is null or e.ends_at > now())
                                                order by case e.tier when 'enterprise' then 3 when 'pro' then 2 else 1 end desc
                                                limit 1), 'free') as tier) t
          left join kryex.user_pool_quota upq on upq.user_id = p.user_id
          left join kryex.org_pool_default opd on opd.org_id = coalesce(p.org_id, cast(:dorg as uuid)) and opd.tier = t.tier
          left join kryex.user_pool_usage pu on pu.user_id = p.user_id
         where p.user_id = cast(:uid as uuid)""", uid=user_id, dorg=_DEFAULT_ORG)
    if not meta:
        return None
    (ul, um, uh, ol, om, oh, tier, pws, ptu, today, pending) = meta[0]
    if ul is not None:
        pool = {"limit": int(ul), "mode": um, "hours": int(uh), "source": "user"}
    elif ol is not None:
        pool = {"limit": int(ol), "mode": om, "hours": int(oh), "source": "org"}
    else:
        pool = {"limit": 0 if tier == "enterprise" else BASELINE_POOL, "mode": "daily", "hours": 24, "source": "baseline"}
    pu_used, pu_reset = window_state((pws, ptu) if pws is not None else None, pool["mode"], pool["hours"], now)
    pool.update(used=pu_used, reset_at=pu_reset)
    models = []
    for (key, name, ol_, oh_, ows, otu, dl, dh, ws, tu) in rows:
        if ol_ is not None:
            lim, hrs, scope = int(ol_), int(oh_), "override"
            used, reset_at = window_state((ows, otu), "rolling", hrs, now)
        elif dl:
            lim, hrs, scope = int(dl), int(dh or 24), "model"
            used, reset_at = window_state((ws, tu) if ws is not None else None, "rolling", hrs, now)
        else:
            lim, hrs, scope = pool["limit"], pool["hours"], "pool"
            used, reset_at = pool["used"], pool["reset_at"]
        models.append({"key": key, "display_name": name, "scope": scope, "limit": lim, "used": used,
                       "hours": hrs, "reset_at": reset_at, "mode": pool["mode"] if scope == "pool" else "rolling"})
    return {"tier": tier, "tokens_today": int(today or 0), "pool": pool, "models": models,
            "pending": list(pending or [])}
