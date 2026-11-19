"""Sign-ups: everyone who registered, across every org, for Kryex Labs staff.

Registration happens in Supabase Auth (email + password, Google, GitHub), not
in this service, so nothing here is called at sign-up time. Instead:

  list_signups(con)        every account in auth.users, joined with what Kryex
                           knows about it: org, profile status, devices
                           (machine, OS, app version, IP), model calls, tool
                           calls, feedback. Powers the console's Sign-ups page.
  signup_detail(con, uid)  one person in depth: devices, recent sign-ins,
                           daily activity, models and connections used.
  notify_new_signups(con)  emails Kryex staff once per new account. The email
                           log's (recipient, kind, ref) uniqueness makes it
                           exactly-once even across restarts and replicas.
  start()                  the background loop for the notifier: every 2 min,
                           one worker at a time, only on Railway (or when
                           KRYEX_SIGNUP_NOTIFY=1).

Test accounts (.invalid / example.com addresses) are flagged, never emailed.
Read-only apart from the email log. Nothing here raises into a request path.
"""
from __future__ import annotations

import logging
import os
from . import deploy_env as _deploy_env
import threading
import time

log = logging.getLogger("kryex.signups")

NOTIFY_EVERY_S = 120
NOTIFY_LOOKBACK_HOURS = 24          # only accounts this recent are emailed
WAIT_FOR_APP_S = 600                # a new account's email waits this long for its first sign-in, to say where they came from
SIGNUP_DIGEST_THRESHOLD = int(os.environ.get("KRYEX_SIGNUP_DIGEST_THRESHOLD", "8") or 8)   # past this per run, one digest not N emails
ACTIVE_DAYS = 7
_LIST_LIMIT = 5000


def _iso(v):
    """UTC as 'YYYY-MM-DDTHH:MM:SSZ' -- the shape the console's ago() expects."""
    if hasattr(v, "astimezone"):
        from datetime import timezone
        return v.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    return v


def _method(app_meta: dict) -> str:
    app_meta = app_meta if isinstance(app_meta, dict) else {}
    p = (app_meta.get("provider") or "email").lower()
    return {"email": "email", "google": "google", "github": "github"}.get(p, p)


def _name(user_meta: dict) -> str:
    m = user_meta if isinstance(user_meta, dict) else {}
    for k in ("full_name", "name", "user_name", "preferred_username"):
        v = m.get(k)
        if isinstance(v, str) and v.strip():
            return v.strip()[:120]
    return ""


def _avatar(user_meta: dict) -> str:
    m = user_meta if isinstance(user_meta, dict) else {}
    v = m.get("avatar_url") or m.get("picture") or ""
    return v if isinstance(v, str) and v.startswith("https://") else ""


def is_test_address(email: str) -> bool:
    from . import notify
    a = (email or "").strip().lower()
    if "@" not in a:
        return True
    dom = a.rsplit("@", 1)[1]
    return dom in notify._TEST_DOMAINS or dom.endswith(notify._TEST_SUFFIXES)


def _stage(r: dict) -> str:
    """Where this person is, in one word the page can colour:
    deleted | suspended | unconfirmed | not_started | active | idle."""
    if r["deleted_at"]:
        return "deleted"
    if r["profile_status"] == "suspended":
        return "suspended"
    if r["method"] == "email" and not r["email_confirmed_at"]:
        return "unconfirmed"
    if not r["has_profile"] and not r["devices"]:
        return "not_started"            # account exists, Kryex Code never signed in
    last = r["last_active_ts"]
    if last and time.time() - last < ACTIVE_DAYS * 86400:
        return "active"
    return "idle"


_LIST_SQL = """
select u.id::text, u.email, u.created_at, u.email_confirmed_at, u.last_sign_in_at, u.deleted_at,
       u.raw_app_meta_data, u.raw_user_meta_data,
       p.user_id is not null, p.status, p.org_id::text, o.name,
       d.n, d.label, d.platform, d.app_version, d.last_seen, d.last_ip,
       g.calls_7d, g.calls_total, g.last_call,
       t.tools_7d, t.tools_30d, t.last_tool,
       f.n_feedback,
       coalesce(p.settings->'free_models'->>'off', 'false') = 'true'
         and (coalesce(p.settings->'free_models'->>'until', '') = ''
              or (p.settings->'free_models'->>'until')::timestamptz > now()),
       coalesce(p.settings->'free_models'->>'reason', ''),
       d.n_web, d.n_desktop, g.web_7d, g.web_total, w.web_seen, {sessions}, {signin}
  from auth.users u
  left join kryex.profiles p on p.user_id = u.id
  left join kryex.orgs o on o.id = p.org_id
  left join lateral (
        select count(*) as n,
               (array_agg(label order by last_seen_at desc nulls last))[1] as label,
               (array_agg(platform order by last_seen_at desc nulls last))[1] as platform,
               (array_agg(app_version order by last_seen_at desc nulls last))[1] as app_version,
               max(last_seen_at) as last_seen,
               (array_agg(last_ip order by last_seen_at desc nulls last))[1] as last_ip,
               count(*) filter (where app_version = 'web') as n_web,
               count(*) filter (where coalesce(app_version, '') <> 'web') as n_desktop
          from kryex.devices dv where dv.user_id = u.id) d on true
  left join lateral (
        select count(*) filter (where ts > now() - interval '7 days') as calls_7d,
               count(*) as calls_total, max(ts) as last_call,
               count(*) filter (where ts > now() - interval '7 days' and {web_call}) as web_7d,
               count(*) filter (where {web_call}) as web_total
          from kryex.gateway_usage gu where gu.user_id = u.id) g on true
  left join lateral (
        select max(seen_at) as web_seen from kryex.web_presence wp where wp.user_id = u.id) w on true
  left join lateral (
        select count(*) filter (where ts > now() - interval '7 days') as tools_7d,
               count(*) as tools_30d, max(ts) as last_tool
          from kryex.audit_events ae
         where ae.kind = 'tool.decision' and ae.actor_id = u.email
           and ae.ts > now() - interval '30 days') t on true
  left join lateral (
        select count(*) as n_feedback from kryex.feedback fb where fb.user_id = u.id) f on true
 order by u.created_at desc
 limit :lim
"""


def _ts(v) -> float | None:
    return v.timestamp() if hasattr(v, "timestamp") else None


def _list_rows(con):
    from . import client_filter as _cf
    web_call = (f"{_cf.row_client_sql('gu')} = 'web'" if _cf.has_column(con, "gateway_usage", "client")
                else f"{_cf.estimated_client_sql('gu.user_id')} = 'web'")
    sql = _LIST_SQL.replace("{web_call}", web_call).replace("{signin}", _SIGNIN_COL if _cf.signin_apps_ready(con)
                                                             else "null::json")
    try:
        return con.run(sql.replace("{sessions}", "(select s.sessions from kryex.web_session_summaries s "
                                                 "where s.user_id = u.id)"), lim=_LIST_LIMIT)
    except Exception:
        # Migration 083 (web machines' session lists) not applied: everything else still answers.
        return con.run(sql.replace("{sessions}", "null::jsonb"), lim=_LIST_LIMIT)


# Which apps the person signed in from (migration 087), oldest first: [[app, first_at], ...]
_SIGNIN_COL = """(select json_agg(json_build_array(sa.app, sa.first_at) order by sa.first_at)
                    from kryex.signin_apps sa where sa.user_id = u.id)"""


def came_from(signin, n_web=0, n_desk=0) -> str:
    """Where the person first came from: 'web' | 'desktop' | 'site' | '' (not signed in to an app yet). The first
    recorded sign-in (migration 087) wins; for older accounts, their devices."""
    import json as _json
    try:
        items = signin if isinstance(signin, list) else _json.loads(signin or "[]")
        if items:
            return str(items[0][0] or "")
    except Exception:
        pass
    if n_desk and not n_web:
        return "desktop"
    if n_web and not n_desk:
        return "web"
    return "desktop" if n_desk else ""


def _clients(n_web, n_desk, web_seen, sessions, signin=None) -> dict:
    import json as _json
    try:
        apps = {str(a[0]) for a in (signin if isinstance(signin, list) else _json.loads(signin or "[]"))}
    except Exception:
        apps = set()
    chat = code = 0
    try:
        items = sessions if isinstance(sessions, list) else _json.loads(sessions or "[]")
        for s in items or []:
            if isinstance(s, dict):
                code, chat = (code + 1, chat) if s.get("kind") == "code" else (code, chat + 1)
    except Exception:
        pass
    return {"desktop": bool(n_desk) or "desktop" in apps, "web": bool(n_web) or web_seen is not None or "web" in apps,
            # web_machine False with web True: signed in on app.kryexlabs.com but their cloud machine never started
            "web_machine": bool(n_web), "came_from": came_from(signin, n_web, n_desk),
            "web_seen_at": _iso(web_seen) if web_seen is not None else None, "chat": chat, "code": code}


def list_signups(con) -> list:
    out = []
    blocked = {r[0] for r in con.run("select lower(value) from kryex.blocked_identities where kind = 'email'")}
    for (uid, email, created, confirmed, last_signin, deleted, app_meta, user_meta,
         has_profile, pstatus, org_id, org_name,
         n_dev, dlabel, dplat, dver, dlast, dip,
         calls_7d, calls_total, last_call, tools_7d, tools_30d, last_tool, n_fb,
         free_off, free_reason,
         n_web, n_desk, web_7d, web_total, web_seen, sessions, signin) in _list_rows(con):
        last_active = max([t for t in (_ts(last_signin), _ts(dlast), _ts(last_call), _ts(last_tool)) if t] or [0]) or None
        r = {
            "user_id": uid, "email": email or "", "name": _name(user_meta), "avatar_url": _avatar(user_meta),
            "method": _method(app_meta),
            "providers": (app_meta or {}).get("providers") or [],
            "created_at": _iso(created), "email_confirmed_at": _iso(confirmed),
            "last_sign_in_at": _iso(last_signin), "deleted_at": _iso(deleted),
            "has_profile": bool(has_profile), "profile_status": pstatus or "",
            "org_id": org_id or "", "org_name": org_name or "",
            "devices": int(n_dev or 0),
            "device": ({"label": dlabel or "", "platform": dplat or "", "app_version": dver or "",
                        "last_seen_at": _iso(dlast), "last_ip": dip or ""} if n_dev else None),
            "model_calls_7d": int(calls_7d or 0), "model_calls_total": int(calls_total or 0),
            "tool_calls_7d": int(tools_7d or 0), "tool_calls_30d": int(tools_30d or 0),
            "feedback": int(n_fb or 0),
            "last_active_at": (time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(last_active)) if last_active else None),
            "last_active_ts": last_active,
            "test": is_test_address(email),
            "blocked": (email or "").lower() in blocked,
            "free_models_off": bool(free_off), "free_models_reason": free_reason or "",
            # Desktop | Web (app/client_filter.py): which apps this person uses, model calls per app (calls from
            # before the app was recorded are placed by the person's devices), their web machine's Chat/Code sessions.
            "clients": _clients(n_web, n_desk, web_seen, sessions, signin),
            "model_calls_by_client": {
                "web": {"7d": int(web_7d or 0), "total": int(web_total or 0)},
                "desktop": {"7d": int(calls_7d or 0) - int(web_7d or 0), "total": int(calls_total or 0) - int(web_total or 0)}},
        }
        r["stage"] = _stage(r)
        r.pop("last_active_ts")
        out.append(r)
    srcs = sources_for(con, [r["user_id"] for r in out])
    for r in out:
        r["source"] = srcs.get(r["user_id"])
    return out


_SRC_COLS = "source, referrer, utm_source, utm_medium, utm_campaign, landing, place, app, first_visit_at"


def sources_for(con, uids: list) -> dict:
    """{user_id: where they came from} (migration 088, app/signup_sources.py); {} before it's applied."""
    from . import client_filter as _cf, signup_sources as _ss
    if not uids or not _cf.has_column(con, "signup_sources", "source"):
        return {}
    try:
        rows = con.run(f"select user_id::text, {_SRC_COLS} from kryex.signup_sources where user_id = any(cast(:u as uuid[]))",
                       u=list(uids))
    except Exception:
        return {}
    return {r[0]: _ss.view(r[1:]) for r in rows}


def signup_detail(con, user_id: str) -> dict | None:
    d = _signup_detail(con, user_id)
    if d is not None:
        d["source"] = sources_for(con, [user_id]).get(user_id)
    return d


def _signup_detail(con, user_id: str) -> dict | None:
    from . import signin_apps as _signin_apps
    rows = con.run("""select id::text, email, created_at, email_confirmed_at, last_sign_in_at, deleted_at,
                             raw_app_meta_data, raw_user_meta_data
                        from auth.users where id = cast(:u as uuid)""", u=user_id)
    if not rows:
        return None
    uid, email, created, confirmed, last_signin, deleted, app_meta, user_meta = rows[0]
    prof = con.run("""select p.status, p.org_id::text, o.name, p.created_at
                        from kryex.profiles p left join kryex.orgs o on o.id = p.org_id
                       where p.user_id = cast(:u as uuid)""", u=uid)
    devices = [{"device_id": r[0], "label": r[1] or "", "platform": r[2] or "", "app_version": r[3] or "",
                "first_seen_at": _iso(r[4]), "last_seen_at": _iso(r[5]), "last_ip": r[6] or "",
                "revoked": r[7] is not None}
               for r in con.run("""select device_id, label, platform, app_version, first_seen_at, last_seen_at,
                                          last_ip, revoked_at
                                     from kryex.devices where user_id = cast(:u as uuid)
                                    order by last_seen_at desc nulls last""", u=uid)]
    signins = [{"ts": _iso(r[0]), "kind": r[1], "ip": r[2] or "", "device_id": r[3] or "", "label": r[4] or ""}
               for r in con.run("""select ts, kind, payload->>'ip', payload->>'device_id', payload->>'label'
                                     from kryex.audit_events
                                    where kind in ('auth.token_issued', 'auth.token_issued.blocked')
                                      and actor_id = :e
                                    order by ts desc limit 15""", e=email or "")]
    days = {}
    for d, n in con.run("""select to_char(date_trunc('day', ts), 'YYYY-MM-DD'), count(*) from kryex.gateway_usage
                            where user_id = cast(:u as uuid) and ts > now() - interval '30 days'
                            group by 1""", u=uid):
        days.setdefault(d, {"model_calls": 0, "tool_calls": 0})["model_calls"] = int(n)
    for d, n in con.run("""select to_char(date_trunc('day', ts), 'YYYY-MM-DD'), count(*) from kryex.audit_events
                            where kind = 'tool.decision' and actor_id = :e and ts > now() - interval '30 days'
                            group by 1""", e=email or ""):
        days.setdefault(d, {"model_calls": 0, "tool_calls": 0})["tool_calls"] = int(n)
    models = [{"model": r[0], "calls": int(r[1]), "tokens": int(r[2] or 0)}
              for r in con.run("""select model, count(*), sum(coalesce(tokens_in,0) + coalesce(tokens_out,0))
                                    from kryex.gateway_usage
                                   where user_id = cast(:u as uuid) and ts > now() - interval '30 days'
                                   group by 1 order by 2 desc limit 10""", u=uid)]
    connections = [{"connection": r[0] or "?", "calls": int(r[1]), "denied": int(r[2])}
                   for r in con.run("""select payload->>'connection', count(*),
                                              count(*) filter (where payload->>'decision' = 'deny')
                                         from kryex.audit_events
                                        where kind = 'tool.decision' and actor_id = :e
                                          and ts > now() - interval '30 days'
                                        group by 1 order by 2 desc limit 10""", e=email or "")]
    feedback = [{"id": int(r[0]), "created_at": _iso(r[1]), "kind": r[2], "message": (r[3] or "")[:240],
                 "status": r[4] or ""}
                for r in con.run("""select id, created_at, kind, message, status from kryex.feedback
                                     where user_id = cast(:u as uuid) order by created_at desc limit 5""", u=uid)]
    return {
        "user_id": uid, "email": email or "", "name": _name(user_meta), "avatar_url": _avatar(user_meta),
        "method": _method(app_meta), "providers": (app_meta or {}).get("providers") or [],
        "created_at": _iso(created), "email_confirmed_at": _iso(confirmed),
        "last_sign_in_at": _iso(last_signin), "deleted_at": _iso(deleted),
        "profile": ({"status": prof[0][0], "org_id": prof[0][1] or "", "org_name": prof[0][2] or "",
                     "first_app_sign_in": _iso(prof[0][3])} if prof else None),
        "devices": devices, "signins": signins,
        "apps": _signin_apps.apps_of(con, uid),        # which Kryex apps they signed in from (migration 087)
        "activity": [{"day": d, **v} for d, v in sorted(days.items())],
        "models": models, "connections": connections, "feedback": feedback,
        "test": is_test_address(email),
        "account": _account_state(con, uid, email or ""),
    }


def _account_state(con, uid: str, email: str) -> dict:
    """What the Account actions panel needs: blocked, sign-in banned, and
    whether this person is an admin (who can't be blocked or deleted)."""
    banned = con.run("select banned_until from auth.users where id = cast(:u as uuid)", u=uid)
    blocks = [{"id": int(r[0]), "kind": r[1], "value": r[2]} for r in con.run(
        """select id, kind, value from kryex.blocked_identities
            where (kind = 'email' and lower(value) = :e)
               or (kind = 'ip' and value in (select last_ip from kryex.devices where user_id = cast(:u as uuid)))""",
        e=email.lower(), u=uid)]
    admin = bool(con.run("""select 1 from kryex.platform_admins where user_id = cast(:u as uuid) and status <> 'revoked'
                            union all
                            select 1 from kryex.admins where (user_id = cast(:u as uuid) or lower(email) = :e) and status = 'active'""",
                         u=uid, e=email.lower()))
    b = banned[0][0] if banned else None
    from . import free_access as _free_access
    return {"blocked": any(x["kind"] == "email" for x in blocks), "blocks": blocks,
            "sign_in_banned": bool(b and b.timestamp() > time.time()), "is_admin": admin,
            "free_models": _free_access.view(_free_access.get(con, uid))}


# ── staff email on every new account ─────────────────────────────────────────
def recipients() -> list:
    raw = (os.environ.get("SIGNUP_NOTIFY_TO") or os.environ.get("FEEDBACK_NOTIFY_TO")
           or "deepak@kryexlabs.com")
    return [a.strip().lower() for a in raw.split(",") if a.strip()]


def _came_from_now(con, uid: str, sa_ready: bool) -> str:
    sig = None
    if sa_ready:
        sig = con.run("""select json_agg(json_build_array(app, first_at) order by first_at) from kryex.signin_apps
                          where user_id = cast(:u as uuid)""", u=uid)[0][0]
    d = con.run("""select count(*) filter (where app_version = 'web'), count(*) filter (where coalesce(app_version, '') <> 'web')
                     from kryex.devices where user_id = cast(:u as uuid)""", u=uid)[0]
    return came_from(sig, int(d[0] or 0), int(d[1] or 0))


def _has_web_machine(con, uid: str) -> bool:
    return bool(con.run("select 1 from kryex.devices where user_id = cast(:u as uuid) and app_version = 'web' limit 1",
                        u=uid))


def notify_new_signups(con) -> int:
    """Email staff about accounts created in the last NOTIFY_LOOKBACK_HOURS
    that haven't been announced yet. Returns how many emails went out."""
    from . import notify
    rows = con.run("""select id::text, email, created_at, email_confirmed_at, raw_app_meta_data, raw_user_meta_data
                        from auth.users
                       where created_at > now() - make_interval(hours => :h) and deleted_at is null
                       order by created_at""", h=NOTIFY_LOOKBACK_HOURS)
    if not rows:
        return 0
    totals = con.run("""select count(*) filter (where created_at > now() - interval '24 hours'),
                               count(*) filter (where created_at > now() - interval '7 days'),
                               count(*)
                          from auth.users where deleted_at is null""")[0]
    # Only announce an account that is really someone: email verified, or signed in through a provider (OAuth is verified
    # by definition). An unconfirmed email sign-up is never announced -- that alone stops a flood of addresses that never
    # confirm from reaching the inbox.
    announced = {r[0] for r in con.run(
        """select split_part(ref, 'signup-', 2) from kryex.email_log
            where kind = 'new_signup' and ref like 'signup-%'""")}
    from . import client_filter as _cf
    sa_ready = _cf.signin_apps_ready(con)
    cands = []
    for uid, email, created, confirmed, app_meta, user_meta in rows:
        if is_test_address(email) or uid in announced:   # already emailed (individually or via a past digest): skip
            continue
        method = _method(app_meta)
        if not (bool(confirmed) or method != "email"):
            continue
        came = _came_from_now(con, uid, sa_ready)
        # Where they came from (web / desktop) is known once they finish signing in, usually seconds after signing up:
        # the email waits a few minutes for it, then goes anyway ("not signed in to an app yet").
        if not came and sa_ready and created is not None and hasattr(created, "timestamp")                 and time.time() - created.timestamp() < WAIT_FOR_APP_S:
            continue
        cands.append((uid, email, created, method, user_meta, came))
    if not cands:
        return 0
    recips = recipients()
    sent = 0
    # Even confirmed sign-ups can be a flood if someone owns a catch-all domain and confirms junk (seen live 2026-11-01).
    # So beyond a threshold in one run, send ONE digest instead of an email per account -- the inbox can never be flooded,
    # whatever the attacker does -- and mark each account announced so no individual email follows later.
    if len(cands) <= SIGNUP_DIGEST_THRESHOLD:
        for uid, email, created, method, user_meta, came in cands:
            src = sources_for(con, [uid]).get(uid) or {}
            data = {"email": email or "", "name": _name(user_meta), "method": method, "confirmed": True,
                    "came_from": came, "web_machine": _has_web_machine(con, uid),
                    "source": src.get("label") or "", "referrer": src.get("referrer") or "",
                    "campaign": src.get("utm_campaign") or "", "place": src.get("place") or "",
                    "created_at": _iso(created), "user_id": uid,
                    "today": int(totals[0] or 0), "week": int(totals[1] or 0), "total": int(totals[2] or 0)}
            for addr in recips:
                if notify.send("new_signup", addr, data, ref=f"signup-{uid}") == notify.SENT:
                    sent += 1
        return sent
    from datetime import datetime, timezone
    digest_ref = "signup-digest-" + datetime.now(timezone.utc).strftime("%Y%m%d%H%M")
    data = {"count": len(cands), "emails": [e for _, e, _, _, _, _ in cands][:20], "more": max(0, len(cands) - 20),
            "came_from": {k: sum(1 for c in cands if c[5] == k) for k in ("web", "desktop", "site", "")},
            "today": int(totals[0] or 0), "week": int(totals[1] or 0), "total": int(totals[2] or 0),
            "hours": NOTIFY_LOOKBACK_HOURS}
    for addr in recips:
        if notify.send("signup_digest", addr, data, ref=digest_ref) == notify.SENT:
            sent += 1
    for uid, email, *_ in cands:        # mark every account announced, so none is individually emailed later
        for addr in recips:
            try:
                con.run("""insert into kryex.email_log (to_email, kind, ref, status) values (:e, 'new_signup', :r, 'sent')
                           on conflict (to_email, kind, ref) where ref <> '' do nothing""", e=addr.strip().lower(), r=f"signup-{uid}")
            except Exception:
                pass
    return sent


_started = False


def _enabled() -> bool:
    flag = os.environ.get("KRYEX_SIGNUP_NOTIFY")
    if flag is not None:
        return flag == "1"
    return _deploy_env.on_server()


def tick():
    """One pass of the notifier, one worker at a time. Returns emails sent, or why it didn't run.
    Called by the loop below, or by Cloud Scheduler (app/background.py)."""
    if not _enabled():
        return "disabled"
    from .main import db
    with db() as con:
        if not con.run("select pg_try_advisory_lock(hashtext('kryex-signup-notify'))")[0][0]:
            return "busy"
        try:
            n = notify_new_signups(con)
            if n:
                log.info("sign-up notifications sent: %s", n)
            # New accounts join their design-partner group within minutes (app/partner_groups.py; never raises).
            from . import partner_groups as _pg
            _pg.refresh(con)
            # "What are you building?" (app/checkins.py): past the deadline without an answer -> free models paused.
            try:
                from . import checkins as _checkins
                p = _checkins.pause_overdue(con)
                if p:
                    log.info("free models paused for unanswered check-ins: %s", p)
            except Exception as e:
                log.warning("check-in pauses skipped: %s", e)
            # Shared conversations / artifact pages that can never open again are deleted (privacy; never raises).
            try:
                from . import session_shares as _ss, artifacts as _art
                gone = _ss.purge_content(con) + _art.purge_content(con)
                if gone:
                    log.info("shared content deleted (revoked or expired): %s", gone)
            except Exception as e:
                log.warning("shared-content purge skipped: %s", e)
            return n
        finally:
            con.run("select pg_advisory_unlock(hashtext('kryex-signup-notify'))")


def _loop():
    time.sleep(20)
    while True:
        try:
            tick()
        except Exception as e:
            log.warning("sign-up notifier skipped: %s", e)
        time.sleep(NOTIFY_EVERY_S)


def start():
    global _started
    from . import background as _bg
    if _started or not _enabled() or not _bg.threads_mode():     # cloud mode: Cloud Scheduler calls tick()
        return
    _started = True
    threading.Thread(target=_loop, daemon=True, name="kryex-signup-notify").start()
