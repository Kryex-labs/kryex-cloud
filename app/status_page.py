"""The public status page (kryexlabs.com/status): what's working, what isn't, and everything that happened.

Data (migration 080): status_components (each part of Kryex), status_days (per-day probe counts -> 90-day bars),
status_incidents + status_updates (incidents and maintenance, with their timeline), status_subscribers (email).

Public (no auth; the website renders the page from it, cached):
  GET  /v1/status                      everything the page shows, one call
  GET  /v1/status/incidents/{id}       one incident with its full timeline
  POST /v1/status/subscribe {email}    double opt-in: a confirmation email first, nothing else until confirmed
  GET  /v1/status/confirm?token=       confirms, then back to the page
  GET  /v1/status/unsubscribe?token=   one click, no questions, then back to the page

Staff (platform admins, Kryex Admin -> Platform -> Status):
  GET    /platform/status                          incidents, components, subscriber counts
  POST   /platform/status/incidents                open an incident / schedule maintenance (+ first update)
  POST   /platform/status/incidents/{id}/updates   add an update; resolving sets resolved_at
  PATCH  /platform/status/incidents/{id}           fix the title, impact, components or times
  DELETE /platform/status/incidents/{id}           remove one posted by mistake
  PATCH  /platform/status/components/{id}          pin a state (or clear it), rename, show/hide
Updates go to confirmed subscribers by email when staff tick "notify" (notify.py -> Kryex Admin's mail route).

The probe (job "status-probe": Cloud Scheduler every 5 min in cloud mode, a thread in threads mode) records one check
per component: URL components are fetched; 'accounts' checks this server's database and Supabase Auth; 'desktop'
checks that the published release is reachable; 'models' reads the model doctor's open incidents (model_health.py).

What a visitor sees for a component is the worst of: a state staff pinned, any open incident on it, and its probe.
Model names never appear here -- only "Kryex models".
"""
from __future__ import annotations

import hashlib
import logging
import os
import re
import secrets
import threading
import time
from datetime import date, datetime, timedelta, timezone

import requests
from fastapi import APIRouter, Depends, HTTPException, Query, Request
from fastapi.responses import RedirectResponse
from pydantic import BaseModel

log = logging.getLogger("kryex.status")

router = APIRouter()
platform_router = APIRouter(prefix="/platform/status")

SITE = os.environ.get("KRYEX_SITE_URL", "https://www.kryexlabs.com").rstrip("/")
API = os.environ.get("KRYEX_PUBLIC_API_URL", "https://auth.kryexlabs.com").rstrip("/")
DAYS = 90
PROBE_TIMEOUT_S = 10

STATES = ("operational", "degraded", "partial_outage", "major_outage", "maintenance")
_RANK = {"operational": 0, "maintenance": 1, "degraded": 2, "partial_outage": 3, "major_outage": 4}
_IMPACT_STATE = {"none": "operational", "minor": "degraded", "major": "partial_outage", "critical": "major_outage"}
LABEL = {"operational": "Operational", "degraded": "Degraded performance", "partial_outage": "Partial outage",
         "major_outage": "Major outage", "maintenance": "Under maintenance"}
INCIDENT_OPEN = ("investigating", "identified", "monitoring")
MAINT_OPEN = ("scheduled", "in_progress")
EMAIL_RE = re.compile(r"^[^\s@<>\"'(),;:\\]+@[^\s@<>\"'(),;:\\]+\.[^\s@<>\"'(),;:\\]+$")


def _db():
    from .main import db
    return db()


def _worst(*states: str) -> str:
    return max((s for s in states if s), key=lambda s: _RANK.get(s, 0), default="operational")


def _iso(v):
    return v.isoformat() if v else None


# ── Reading ───────────────────────────────────────────────────────────────────
def _incidents(con, where: str, **kw) -> list:
    rows = con.run(f"""select id, kind, title, impact, status, components, started_at, resolved_at,
                              scheduled_for, scheduled_until
                         from kryex.status_incidents where {where}""", **kw)
    if not rows:
        return []
    ids = [int(r[0]) for r in rows]
    ups: dict = {}
    for (iid, st, body, at) in con.run("""select incident_id, status, body, created_at from kryex.status_updates
                                           where incident_id = any(cast(:ids as bigint[])) order by created_at desc""",
                                        ids=ids):
        ups.setdefault(int(iid), []).append({"status": st, "body": body, "at": _iso(at)})
    return [{"id": int(r[0]), "kind": r[1], "title": r[2], "impact": r[3], "status": r[4],
             "components": list(r[5] or []), "started_at": _iso(r[6]), "resolved_at": _iso(r[7]),
             "scheduled_for": _iso(r[8]), "scheduled_until": _iso(r[9]), "updates": ups.get(int(r[0]), [])}
            for r in rows]


def build(con) -> dict:
    """Everything the public page shows."""
    today = datetime.now(timezone.utc).date()
    first = today - timedelta(days=DAYS - 1)
    comps = con.run("""select id, name, description, manual_state, last_state, last_checked_at
                         from kryex.status_components where visible order by sort, id""")
    active = _incidents(con, "kind = 'incident' and status = any(cast(:s as text[])) order by started_at desc",
                        s=list(INCIDENT_OPEN))
    maint = _incidents(con, """kind = 'maintenance' and status = any(cast(:s as text[]))
                               order by coalesce(scheduled_for, started_at)""", s=list(MAINT_OPEN))
    history = _incidents(con, """(kind = 'incident' and status = 'resolved' or kind = 'maintenance' and status = 'completed')
                                 and coalesce(resolved_at, started_at) >= cast(:f as date) order by started_at desc limit 60""",
                         f=first)
    # incidents touching each day, for the bars (impact colours a day even if the probe never failed)
    day_inc: dict = {}
    for inc in _incidents(con, """kind = 'incident' and started_at < cast(:t as date) + 1
                                  and coalesce(resolved_at, now()) >= cast(:f as date)""", t=today, f=first):
        s = datetime.fromisoformat(inc["started_at"]).date()
        e = datetime.fromisoformat(inc["resolved_at"]).date() if inc["resolved_at"] else today
        for cid in inc["components"]:
            d = max(s, first)
            while d <= min(e, today):
                day_inc.setdefault((cid, d), []).append(inc)
                d += timedelta(days=1)
    counts = {(c, d): (int(n), int(f)) for (c, d, n, f) in con.run(
        "select component_id, day, checks, failures from kryex.status_days where day >= cast(:f as date)", f=first)}

    out = []
    for (cid, name, desc, manual, last, checked) in comps:
        state = _worst(manual or "", last if checked and (datetime.now(timezone.utc) - checked) < timedelta(minutes=30) else "",
                       *[_IMPACT_STATE[i["impact"]] for i in active if cid in i["components"]],
                       *["maintenance" for m in maint if m["status"] == "in_progress" and cid in m["components"]])
        days, total_n, total_f = [], 0, 0
        d = first
        while d <= today:
            n, f = counts.get((cid, d), (0, 0))
            total_n += n
            total_f += f
            incs = day_inc.get((cid, d), [])
            level = "none" if n == 0 and not incs else "operational"
            if n:
                rate = f / n
                level = "major_outage" if rate >= 0.25 else "partial_outage" if rate >= 0.05 else "degraded" if f else "operational"
            for i in incs:
                level = _worst(level if level != "none" else "operational", _IMPACT_STATE[i["impact"]])
            days.append({"day": d.isoformat(), "uptime": round(100.0 * (n - f) / n, 2) if n else None,
                         "level": level, "incidents": [{"id": i["id"], "title": i["title"]} for i in incs][:4]})
            d += timedelta(days=1)
        out.append({"id": cid, "name": name, "description": desc, "state": state, "label": LABEL[state],
                    "checked_at": _iso(checked),
                    "uptime": round(100.0 * (total_n - total_f) / total_n, 2) if total_n else None, "days": days})

    overall = _worst(*[c["state"] for c in out]) if out else "operational"
    headline = {"operational": "All systems operational", "maintenance": "Maintenance in progress",
                "degraded": "Some systems are degraded", "partial_outage": "Partial outage",
                "major_outage": "Major outage"}[overall]
    return {"generated_at": datetime.now(timezone.utc).isoformat(), "overall": {"state": overall, "label": headline},
            "components": out, "active": active, "maintenance": maint, "history": history}


_cache = {"at": 0.0, "value": None}
_cache_lock = threading.Lock()


@router.get("/v1/status")
def public_status():
    with _cache_lock:
        if _cache["value"] is not None and time.time() - _cache["at"] < 30:
            return _cache["value"]
    with _db() as con:
        v = build(con)
    with _cache_lock:
        _cache.update(at=time.time(), value=v)
    return v


@router.get("/v1/status/incidents/{incident_id}")
def public_incident(incident_id: int):
    with _db() as con:
        rows = _incidents(con, "id = :i", i=incident_id)
        if not rows:
            raise HTTPException(404, "incident not found")
        names = dict(con.run("select id, name from kryex.status_components"))
    inc = rows[0]
    inc["component_names"] = [names.get(c, c) for c in inc["components"]]
    return inc


def _bust():
    with _cache_lock:
        _cache.update(at=0.0, value=None)


# ── Subscribers ───────────────────────────────────────────────────────────────
_SUB_HITS: dict = {}            # ip -> [timestamps]; a speed bump (the website in front has its own limits)


def _ip_ok(ip: str) -> bool:
    now = time.time()
    hits = [t for t in _SUB_HITS.get(ip, []) if now - t < 600]
    if len(hits) >= 5:
        _SUB_HITS[ip] = hits
        return False
    hits.append(now)
    _SUB_HITS[ip] = hits
    if len(_SUB_HITS) > 20000:
        _SUB_HITS.clear()
    return True


class SubscribeBody(BaseModel):
    email: str


def _visitor_ip(request: Request) -> str:
    """The person's address. The website's subscribe form calls this from Vercel, so every request would look like
    Vercel's: it passes the visitor's address in X-Kryex-Client-IP, trusted only together with the shared website key
    (X-Kryex-Edge-Key = KRYEX_EDGE_KEY, the same secret the edge guard uses)."""
    import hmac
    from .client_ip import client_ip
    key = os.environ.get("KRYEX_EDGE_KEY", "")
    sent = request.headers.get("x-kryex-edge-key", "")
    fwd = (request.headers.get("x-kryex-client-ip", "") or "").strip()[:64]
    if key and sent and fwd and hmac.compare_digest(sent.encode(), key.encode()):
        return fwd
    return client_ip(request)


@router.post("/v1/status/subscribe")
def subscribe(body: SubscribeBody, request: Request):
    """Always answers the same way for a valid address (whether new, waiting or already confirmed), so the
    endpoint can't be used to learn who is subscribed. Confirmation emails: at most one per address per 10 min."""
    from . import notify
    email = (body.email or "").strip().lower()
    if not email or len(email) > 254 or not EMAIL_RE.match(email):
        raise HTTPException(400, "Please enter a valid email address.")
    if not _ip_ok(_visitor_ip(request)):
        raise HTTPException(429, "Too many tries. Please wait a few minutes.")
    with _db() as con:
        row = con.run("""select id, confirmed_at, confirm_sent_at, confirm_token, unsub_token
                           from kryex.status_subscribers where email = :e""", e=email)
        if row and row[0][1]:
            return {"ok": True}
        if not row:
            row = con.run("""insert into kryex.status_subscribers (email, confirm_token, unsub_token)
                             values (:e, :c, :u) on conflict (email) do nothing
                             returning id, confirmed_at, confirm_sent_at, confirm_token, unsub_token""",
                          e=email, c=secrets.token_urlsafe(24), u=secrets.token_urlsafe(24)) or \
                  con.run("""select id, confirmed_at, confirm_sent_at, confirm_token, unsub_token
                               from kryex.status_subscribers where email = :e""", e=email)
        sid, _, sent_at, ctok, utok = row[0]
        if sent_at and datetime.now(timezone.utc) - sent_at < timedelta(minutes=10):
            return {"ok": True}
        con.run("update kryex.status_subscribers set confirm_sent_at = now() where id = :i", i=sid)
    notify.send_async("status_confirm", email, {
        "confirm_url": f"{API}/v1/status/confirm?token={ctok}",
        "unsubscribe_url": f"{API}/v1/status/unsubscribe?token={utok}",
        "page_url": f"{SITE}/status",
    }, ref=f"status-confirm:{sid}:{int(time.time() // 600)}")
    return {"ok": True}


@router.get("/v1/status/confirm")
def confirm(token: str = Query("", max_length=100)):
    if token:
        with _db() as con:
            con.run("""update kryex.status_subscribers set confirmed_at = coalesce(confirmed_at, now())
                        where confirm_token = :t""", t=token)
    return RedirectResponse(f"{SITE}/status?subscribed=1", status_code=303)


@router.api_route("/v1/status/unsubscribe", methods=["GET", "POST"])
def unsubscribe(token: str = Query("", max_length=100)):
    if token:
        with _db() as con:
            con.run("delete from kryex.status_subscribers where unsub_token = :t", t=token)
    return RedirectResponse(f"{SITE}/status?unsubscribed=1", status_code=303)


def _notify_subscribers(con, incident: dict, update_id: int, status: str, body: str):
    """Email every confirmed subscriber about one update (each send is its own task; duplicates blocked by ref)."""
    from . import notify
    subs = con.run("select email, unsub_token from kryex.status_subscribers where confirmed_at is not null")
    names = dict(con.run("select id, name from kryex.status_components"))
    data = {"title": incident["title"], "kind": incident["kind"], "status": status, "body": body[:3000],
            "impact": incident["impact"], "components": [names.get(c, c) for c in incident["components"]],
            "incident_url": f"{SITE}/status/incidents/{incident['id']}", "page_url": f"{SITE}/status"}
    for (email, utok) in subs:
        notify.send_async("status_update", email, {**data, "unsubscribe_url": f"{API}/v1/status/unsubscribe?token={utok}"},
                          ref=f"status-update:{update_id}")
    con.run("update kryex.status_updates set notified_at = now() where id = :i", i=update_id)
    return len(subs)


# ── Staff ─────────────────────────────────────────────────────────────────────
def _staff():
    from .platform_api import platform_admin_auth
    return platform_admin_auth


def _who(admin: dict) -> str:
    return str(admin.get("email") or "staff")[:200]


class IncidentBody(BaseModel):
    title: str
    kind: str = "incident"
    impact: str = "minor"
    status: str = "investigating"
    components: list[str] = []
    body: str = ""
    notify: bool = False
    started_at: str | None = None
    resolved_at: str | None = None
    scheduled_for: str | None = None
    scheduled_until: str | None = None


class UpdateBody(BaseModel):
    status: str
    body: str
    notify: bool = False
    impact: str | None = None


class IncidentPatch(BaseModel):
    title: str | None = None
    impact: str | None = None
    components: list[str] | None = None
    started_at: str | None = None
    resolved_at: str | None = None
    scheduled_for: str | None = None
    scheduled_until: str | None = None


class ComponentPatch(BaseModel):
    manual_state: str | None = None
    clear_manual: bool = False
    name: str | None = None
    description: str | None = None
    visible: bool | None = None


_KIND_STATUSES = {"incident": INCIDENT_OPEN + ("resolved",), "maintenance": MAINT_OPEN + ("completed",)}


def _check(kind: str, status: str, impact: str | None, comps: list[str] | None, con) -> None:
    if kind not in _KIND_STATUSES:
        raise HTTPException(422, "kind must be incident or maintenance")
    if status not in _KIND_STATUSES[kind]:
        raise HTTPException(422, f"status for {kind} must be one of {', '.join(_KIND_STATUSES[kind])}")
    if impact is not None and impact not in _IMPACT_STATE:
        raise HTTPException(422, "impact must be none, minor, major or critical")
    if comps is not None:
        known = {r[0] for r in con.run("select id from kryex.status_components")}
        bad = [c for c in comps if c not in known]
        if bad:
            raise HTTPException(422, f"unknown component(s): {', '.join(bad)}")


def _ts(v: str | None):
    if not v:
        return None
    try:
        return datetime.fromisoformat(v.replace("Z", "+00:00"))
    except ValueError:
        raise HTTPException(422, f"not a date-time: {v}")


@platform_router.get("")
def staff_overview(admin: dict = Depends(_staff())):
    with _db() as con:
        comps = [{"id": r[0], "name": r[1], "description": r[2], "sort": int(r[3]), "visible": bool(r[4]),
                  "check_url": r[5], "manual_state": r[6], "last_state": r[7], "fail_streak": int(r[8]),
                  "last_checked_at": _iso(r[9]), "last_latency_ms": r[10], "last_error": r[11]}
                 for r in con.run("""select id, name, description, sort, visible, check_url, manual_state, last_state,
                                            fail_streak, last_checked_at, last_latency_ms, last_error
                                       from kryex.status_components order by sort, id""")]
        incs = _incidents(con, "true order by started_at desc limit 100")
        subs = con.run("""select count(*) filter (where confirmed_at is not null), count(*) filter (where confirmed_at is null)
                            from kryex.status_subscribers""")[0]
    return {"components": comps, "incidents": incs, "subscribers": {"confirmed": int(subs[0]), "pending": int(subs[1])}}


@platform_router.post("/incidents")
def staff_create(b: IncidentBody, admin: dict = Depends(_staff())):
    title, body = b.title.strip()[:200], b.body.strip()[:5000]
    if not title:
        raise HTTPException(422, "title is required")
    if not body:
        raise HTTPException(422, "the first update needs a message")
    with _db() as con:
        _check(b.kind, b.status, b.impact, b.components, con)
        done = b.status in ("resolved", "completed")
        row = con.run("""insert into kryex.status_incidents
                             (kind, title, impact, status, components, started_at, resolved_at,
                              scheduled_for, scheduled_until, created_by)
                         values (:k, :t, :i, :s, cast(:c as text[]), coalesce(:sa, now()),
                                 case when :done then coalesce(:ra, now()) end, :sf, :su, :by)
                         returning id""",
                      k=b.kind, t=title, i=b.impact, s=b.status, c=b.components, sa=_ts(b.started_at),
                      done=done, ra=_ts(b.resolved_at), sf=_ts(b.scheduled_for), su=_ts(b.scheduled_until), by=_who(admin))
        iid = int(row[0][0])
        uid = int(con.run("""insert into kryex.status_updates (incident_id, status, body, created_by, created_at)
                             values (:i, :s, :b, :by, coalesce(:at, now())) returning id""",
                          i=iid, s=b.status, b=body, by=_who(admin), at=_ts(b.started_at))[0][0])
        sent = 0
        if b.notify:
            inc = _incidents(con, "id = :i", i=iid)[0]
            sent = _notify_subscribers(con, inc, uid, b.status, body)
    _bust()
    return {"ok": True, "id": iid, "notified": sent}


@platform_router.post("/incidents/{incident_id}/updates")
def staff_update(incident_id: int, b: UpdateBody, admin: dict = Depends(_staff())):
    body = b.body.strip()[:5000]
    if not body:
        raise HTTPException(422, "the update needs a message")
    with _db() as con:
        cur = con.run("select kind from kryex.status_incidents where id = :i", i=incident_id)
        if not cur:
            raise HTTPException(404, "incident not found")
        _check(cur[0][0], b.status, b.impact, None, con)
        done = b.status in ("resolved", "completed")
        con.run("""update kryex.status_incidents
                      set status = :s, impact = coalesce(:imp, impact),
                          resolved_at = case when :done then coalesce(resolved_at, now()) else null end
                    where id = :i""", s=b.status, imp=b.impact, done=done, i=incident_id)
        uid = int(con.run("""insert into kryex.status_updates (incident_id, status, body, created_by)
                             values (:i, :s, :b, :by) returning id""",
                          i=incident_id, s=b.status, b=body, by=_who(admin))[0][0])
        sent = 0
        if b.notify:
            inc = _incidents(con, "id = :i", i=incident_id)[0]
            sent = _notify_subscribers(con, inc, uid, b.status, body)
    _bust()
    return {"ok": True, "update_id": uid, "notified": sent}


@platform_router.patch("/incidents/{incident_id}")
def staff_patch(incident_id: int, b: IncidentPatch, admin: dict = Depends(_staff())):
    with _db() as con:
        cur = con.run("select kind, status from kryex.status_incidents where id = :i", i=incident_id)
        if not cur:
            raise HTTPException(404, "incident not found")
        _check(cur[0][0], cur[0][1], b.impact, b.components, con)
        con.run("""update kryex.status_incidents set
                      title = coalesce(:t, title), impact = coalesce(:imp, impact),
                      components = coalesce(cast(:c as text[]), components),
                      started_at = coalesce(:sa, started_at), resolved_at = coalesce(:ra, resolved_at),
                      scheduled_for = coalesce(:sf, scheduled_for), scheduled_until = coalesce(:su, scheduled_until)
                    where id = :i""",
                t=(b.title or "").strip()[:200] or None, imp=b.impact, c=b.components, sa=_ts(b.started_at),
                ra=_ts(b.resolved_at), sf=_ts(b.scheduled_for), su=_ts(b.scheduled_until), i=incident_id)
    _bust()
    return {"ok": True}


@platform_router.delete("/incidents/{incident_id}")
def staff_delete(incident_id: int, admin: dict = Depends(_staff())):
    with _db() as con:
        gone = con.run("delete from kryex.status_incidents where id = :i returning id", i=incident_id)
    if not gone:
        raise HTTPException(404, "incident not found")
    log.info("status incident %s deleted by %s", incident_id, _who(admin))
    _bust()
    return {"ok": True}


@platform_router.patch("/components/{component_id}")
def staff_component(component_id: str, b: ComponentPatch, admin: dict = Depends(_staff())):
    if b.manual_state is not None and b.manual_state not in STATES:
        raise HTTPException(422, f"manual_state must be one of {', '.join(STATES)}")
    with _db() as con:
        row = con.run("""update kryex.status_components set
                            manual_state = case when :clear then null else coalesce(:m, manual_state) end,
                            name = coalesce(:n, name), description = coalesce(:d, description),
                            visible = coalesce(:v, visible)
                          where id = :i returning id""",
                      clear=b.clear_manual, m=b.manual_state, n=(b.name or "").strip()[:80] or None,
                      d=(b.description or "").strip()[:200] or None, v=b.visible, i=component_id)
    if not row:
        raise HTTPException(404, "component not found")
    _bust()
    return {"ok": True}


# ── The probe ─────────────────────────────────────────────────────────────────
def _fetch_ok(url: str) -> tuple[bool, int, str]:
    t = time.monotonic()
    try:
        r = requests.get(url, timeout=PROBE_TIMEOUT_S, allow_redirects=True,
                         headers={"User-Agent": "KryexStatus/1.0 (+https://www.kryexlabs.com/status)"})
        ms = int((time.monotonic() - t) * 1000)
        return (200 <= r.status_code < 400), ms, "" if r.status_code < 400 else f"HTTP {r.status_code}"
    except Exception as e:
        return False, int((time.monotonic() - t) * 1000), type(e).__name__


def _check_accounts(con) -> tuple[bool, int, str]:
    t = time.monotonic()
    try:
        con.run("select 1")
    except Exception as e:
        return False, 0, f"database: {type(e).__name__}"
    try:
        from .main import SUPABASE_URL, ANON_KEY
        r = requests.get(f"{SUPABASE_URL}/auth/v1/health", headers={"apikey": ANON_KEY}, timeout=PROBE_TIMEOUT_S)
        ok = r.status_code == 200
        return ok, int((time.monotonic() - t) * 1000), "" if ok else f"auth HTTP {r.status_code}"
    except Exception as e:
        return False, int((time.monotonic() - t) * 1000), f"auth: {type(e).__name__}"


def _check_desktop() -> tuple[bool, int, str]:
    t = time.monotonic()
    try:
        from . import releases
        ok = releases.latest_desktop() is not None
        return ok, int((time.monotonic() - t) * 1000), "" if ok else "latest release unavailable"
    except Exception as e:
        return False, int((time.monotonic() - t) * 1000), type(e).__name__


# Model-doctor kinds that mean people can't use a model (vs. normal noise like a prompt that didn't fit).
_MODEL_DOWN = ("auth", "billing", "model_gone", "unavailable")
_MODEL_SLOW = ("rate_limited", "request_rejected")


def _check_models(con) -> tuple[bool, int, str]:
    """Kryex's own models only (an organization's own model with a wrong key is theirs). Down: the everyday model, or every
    one of them, is failing; one of several failing is "degraded" -- another answers in its place."""
    from . import gateway as _gw, policy as _policy
    rows = con.run("""select i.kind, i.model_key from kryex.model_incidents i
                        join kryex.gateway_models m on m.key = i.model_key and m.enabled
                                                   and (m.org_id is null or m.org_id = cast(:o as uuid))
                       where i.status = 'open' and i.last_seen > now() - interval '30 minutes'""", o=_policy.FREE_ORG)
    down = {m for (k, m) in rows if k in _MODEL_DOWN}
    if down:
        on = {r[0] for r in con.run("""select key from kryex.gateway_models
                                        where enabled and (org_id is null or org_id = cast(:o as uuid))""", o=_policy.FREE_ORG)}
        if _gw._everyday(on) in down or on <= down:
            return False, 0, "a Kryex model is failing"
        return True, 0, "one model is failing"      # counted as up; shown as degraded by state below
    if any(k in _MODEL_SLOW for (k, _m) in rows):
        return True, 0, "slow"
    return True, 0, ""


def tick() -> str:
    """One round of checks for every component. Called every 5 minutes (app/background.py / the loop below)."""
    from .main import db
    today = datetime.now(timezone.utc).date()
    with db() as con:
        if not con.run("select pg_try_advisory_lock(hashtext('kryex-status-probe'))")[0][0]:
            return "busy"
        try:
            comps = con.run("select id, check_url, fail_streak from kryex.status_components")
            n = 0
            for (cid, url, streak) in comps:
                if cid == "accounts":
                    ok, ms, err = _check_accounts(con)
                elif cid == "desktop":
                    ok, ms, err = _check_desktop()
                elif cid == "models":
                    ok, ms, err = _check_models(con)
                elif url:
                    ok, ms, err = _fetch_ok(url)
                else:
                    continue
                streak = 0 if ok else int(streak) + 1
                state = ("operational" if not err else "degraded") if ok else ("major_outage" if streak >= 2 else "degraded")
                con.run("""update kryex.status_components set last_state = :s, fail_streak = :f, last_checked_at = now(),
                                  last_latency_ms = :ms, last_error = :e where id = :i""",
                        s=state, f=streak, ms=ms, e=err[:200], i=cid)
                con.run("""insert into kryex.status_days (component_id, day, checks, failures) values (:i, :d, 1, :fl)
                           on conflict (component_id, day) do update
                           set checks = kryex.status_days.checks + 1, failures = kryex.status_days.failures + :fl""",
                        i=cid, d=today, fl=0 if ok else 1)
                n += 1
            con.run("delete from kryex.status_days where day < cast(:d as date)", d=today - timedelta(days=DAYS + 30))
        finally:
            con.run("select pg_advisory_unlock(hashtext('kryex-status-probe'))")
    _bust()
    return f"checked {n}"


_started = False


def _enabled() -> bool:
    from . import deploy_env
    return os.environ.get("KRYEX_STATUS_PROBE") == "1" or (deploy_env.on_server() and os.environ.get("KRYEX_STATUS_PROBE") != "0")


def _loop():
    time.sleep(30)
    while True:
        try:
            log.info("status probe: %s", tick())
        except Exception as e:
            log.warning("status probe failed: %s", e)
        time.sleep(300)


def start():
    """FastAPI startup: in threads mode run the probe on a thread; in cloud mode Cloud Scheduler calls tick()."""
    global _started
    from . import background as _bg
    if _started or not _enabled() or not _bg.threads_mode():
        return
    _started = True
    threading.Thread(target=_loop, daemon=True, name="kryex-status-probe").start()
