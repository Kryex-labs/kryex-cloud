"""Model-call doctor: what a failed call to a Kryex-managed model MEANS, and
making sure Kryex staff hear about real problems before users report them.

Same idea as connector_health.py, for models. The gateway calls
note_failure() at every upstream failure and note_success() after every good
call; nothing here can raise into a request.

  classify(status, text) -> kind
      context_too_long  the prompt didn't fit: the app compresses and retries.
                        Normal; recorded, never alerted.
      rate_limited      the provider's per-minute limits (429). Alert only if it
                        keeps happening (shared key under-provisioned).
      unavailable       5xx / 529 overloaded / unreachable / timeout.
      auth              the provider rejects KRYEX's key (401/403): every user
                        of that model is down until staff fix it.
      billing           the provider account is out of credits / spend cap hit.
      model_gone        the upstream model id no longer exists (404 / retired).
      request_rejected  the provider refused this particular request (400/422):
                        a translation bug on Kryex's side until proven otherwise
                        (the 2026-10-14 screenshot incident was exactly this).
      other             anything else.

  note_failure(...)   open/bump the incident for (model, kind); email staff once
                      the kind's threshold is reached.
  note_success(...)   a good call closes that model's open incidents of the
                      kinds a success disproves. In-process memory of which
                      models have open incidents keeps this free on the hot path.
"""
from __future__ import annotations

import logging
import os
from . import deploy_env as _deploy_env
import re
import threading
import time

log = logging.getLogger("kryex.model_health")

_CONTEXT_PHRASES = (
    "prompt is too long", "context_length_exceeded", "maximum context length",
    "too many tokens", "input is too long", "request body is too large",
    "exceeds the model's", "exceeds the maximum", "reduce the length",
    "too many input tokens", "token limit", "tokens, however",
)
_BILLING_RE = re.compile(r"credit balance|insufficient[_ ]credits|insufficient[_ ]quota|billing|payment required|"
                         r"spend(ing)?[ _]limit|exceeded your current quota|out of credits|"
                         r"api usage limits?|usage limits? (reached|exceeded)|reached your specified|regain access", re.I)
_MODEL_GONE_RE = re.compile(r"model[^\n]{0,40}(not found|does not exist|is not available|has been deprecated|retired)|"
                            r"no such model|unknown model|not_found_error", re.I)
_AUTH_RE = re.compile(r"invalid[_ ]api[_ ]key|authentication|unauthori[sz]ed|permission_error|invalid x-api-key|"
                      r"incorrect api key|forbidden", re.I)

TITLES = {
    "context_too_long": "Prompts too long for the model",
    "rate_limited": "Provider rate limit hit repeatedly",
    "unavailable": "Provider unavailable or overloaded",
    "auth": "Provider rejects Kryex's API key",
    "billing": "Provider account out of credits / over its spend limit",
    "model_gone": "Upstream model no longer exists",
    "request_rejected": "Provider refuses Kryex's requests",
    "other": "Unexpected provider errors",
}
# How many occurrences (within one open incident) before staff are emailed.
# None = never email (expected / self-healing).
NOTIFY_AFTER = {"context_too_long": None, "rate_limited": 20, "unavailable": 5, "auth": 1, "billing": 1,
                "model_gone": 1, "request_rejected": 3, "other": 5}
# Still failing hours later: staff hear again. The key that expired on 26 Dec 2026 was emailed once, at 3 in the morning,
# and nobody was told a second time while people kept hitting it.
REMIND_AFTER_H = 6
REMIND_KINDS = ("auth", "billing", "model_gone", "unavailable")
# A good call proves these are over.
CLEARED_BY_SUCCESS = ("rate_limited", "unavailable", "auth", "billing", "model_gone", "other")


ORG_OFF = "organization has been disabled"     # Anthropic closed the account behind the key: a 400, like a badly formed request


def classify(status: int | None, text: str) -> str:
    t = (text or "").lower()
    s = int(status or 0)
    if ORG_OFF in t:
        return "auth"
    if any(p in t for p in _CONTEXT_PHRASES) or s == 413:
        return "context_too_long"
    if _BILLING_RE.search(t) or s == 402:
        return "billing"
    if s == 429 or "rate limit" in t or "rate_limit" in t or "too many requests" in t:
        return "rate_limited"
    if s in (401, 403) or (s == 0 and _AUTH_RE.search(t)) or "authentication_error" in t:
        return "auth"
    if s == 404 or _MODEL_GONE_RE.search(t):
        return "model_gone"
    if s == 529 or s >= 500 or s == 0 or "overloaded" in t:
        return "unavailable"
    if s in (400, 422) or "invalid_request_error" in t:
        return "request_rejected"
    return "other"


def _short(text: str, n: int = 300) -> str:
    """The provider's own message when it gave one, else the start of the body."""
    t = str(text or "")
    m = re.search(r'"message"\s*:\s*"((?:[^"\\]|\\.){1,400})"', t)
    out = m.group(1) if m else t
    out = re.sub(r"\s+", " ", out).strip()
    return out[:n] + ("…" if len(out) > n else "")


def _alert_to() -> list:
    raw = (os.environ.get("MODEL_ALERTS_TO") or os.environ.get("CONNECTOR_ALERTS_TO")
           or os.environ.get("FEEDBACK_NOTIFY_TO") or "deepak@kryexlabs.com")
    return [a.strip().lower() for a in raw.split(",") if a.strip()]


# ── in-process cache: which models have an open incident ──────────────────
_OPEN: set = set()
_OPEN_AT = [0.0]
_OPEN_LOCK = threading.Lock()
_OPEN_TTL = 60.0


def _refresh_open(con) -> None:
    rows = con.run("select distinct model_key from kryex.model_incidents where status = 'open'")
    with _OPEN_LOCK:
        _OPEN.clear()
        _OPEN.update(r[0] for r in rows)
        _OPEN_AT[0] = time.time()


def enabled() -> bool:
    """Active on the real server (Railway / Cloud Run), or where KRYEX_MODEL_HEALTH=1. Off in local
    runs and tests by default, so a test that fakes upstream errors can never
    write incidents into the real database or email staff."""
    flag = os.environ.get("KRYEX_MODEL_HEALTH")
    if flag is not None:
        return flag == "1"
    return _deploy_env.on_server()


def note_failure(db, model_key: str, user_id: str | None, status: int | None, text: str) -> str:
    """Classify and record one upstream failure. Returns the kind. Never raises."""
    kind = classify(status, text)
    if not enabled():
        return kind
    try:
        detail = _short(text)
        with db() as con:
            rows = con.run(
                """insert into kryex.model_incidents (model_key, kind, title, detail, upstream_status, affected_users)
                   values (:m, :k, :t, :d, :s,
                           case when cast(:u as uuid) is null then '{}'::uuid[] else array[cast(:u as uuid)] end)
                   on conflict (model_key, kind) where status = 'open' do update
                      set last_seen = now(), occurrences = kryex.model_incidents.occurrences + 1,
                          detail = excluded.detail, upstream_status = excluded.upstream_status,
                          affected_users = case
                              when cast(:u as uuid) is null or cast(:u as uuid) = any(kryex.model_incidents.affected_users)
                                   or cardinality(kryex.model_incidents.affected_users) >= 200
                              then kryex.model_incidents.affected_users
                              else kryex.model_incidents.affected_users || cast(:u as uuid) end
                   returning id, occurrences, notified_at, cardinality(affected_users),
                             notified_at < now() - make_interval(hours => :rh)""",
                m=model_key, k=kind, t=TITLES[kind], d=detail, s=int(status or 0) or None, u=user_id, rh=REMIND_AFTER_H)
            iid, occ, notified, users, stale = rows[0]
            with _OPEN_LOCK:
                _OPEN.add(model_key)
            threshold = NOTIFY_AFTER.get(kind)
            first = threshold is not None and notified is None and occ >= threshold
            # Claimed in one statement: of the calls that fail at the same moment, one sends the email.
            if (first or (stale and kind in REMIND_KINDS)) and con.run(
                    """update kryex.model_incidents set notified_at = now()
                        where id = :i and (notified_at is null or notified_at < now() - make_interval(hours => :rh)) returning id""",
                    i=iid, rh=REMIND_AFTER_H):
                _notify_staff(iid, model_key, kind, detail, occ, users, status, again="" if first else f"-{occ}")
        # A warning: nothing below that reaches Google Cloud's log, and on 26 Dec the reason for 38 failures wasn't in it.
        log.warning("model-health: model=%s kind=%s status=%s detail=%s", model_key, kind, status, detail[:160])
    except Exception as e:
        log.warning("model incident not recorded (%s/%s): %s", model_key, kind, e)
    return kind


def note_success(db, model_key: str) -> None:
    """Close this model's open incidents that a good call disproves. Cheap: only
    touches the database when the model is known to have something open."""
    if not enabled():
        return
    try:
        if time.time() - _OPEN_AT[0] > _OPEN_TTL:
            with db() as con:
                _refresh_open(con)
        with _OPEN_LOCK:
            if model_key not in _OPEN:
                return
        with db() as con:
            con.run("""update kryex.model_incidents set status = 'resolved', resolved_at = now(),
                              resolved_by = 'auto: a later call succeeded'
                        where model_key = :m and status = 'open' and kind = any(:k)""",
                    m=model_key, k=list(CLEARED_BY_SUCCESS))
            _refresh_open(con)
    except Exception as e:
        log.warning("model incidents not resolved for %s: %s", model_key, e)


def _notify_staff(iid, model_key, kind, detail, occurrences, users, status, again=""):
    try:
        from . import notify
        for addr in _alert_to():
            notify.send_async("model_incident", addr, {
                "model": model_key, "kind": kind, "title": TITLES[kind], "detail": (detail or "")[:400],
                "occurrences": occurrences, "users": users, "status": int(status or 0),
            }, ref=f"model-incident-{iid}{again}")      # the same ref is only ever sent once
    except Exception as e:
        log.warning("model incident email skipped: %s", e)


# ── read side for the platform page ────────────────────────────────────────
def overview(con, hours: int = 24) -> dict:
    """Per model over the window: calls, failures, failure rate, prompt-cache hit
    rate, tokens; plus every open incident and the last 20 resolved ones."""
    stats = []
    for (mk, calls, fails, tin, cached, written, tout, users, last_ok, last_fail) in con.run(
            """select model, count(*), count(*) filter (where status <> 'ok'),
                      coalesce(sum(tokens_in), 0), coalesce(sum(tokens_cached), 0),
                      coalesce(sum(tokens_cache_write), 0), coalesce(sum(tokens_out), 0),
                      count(distinct user_id), max(ts) filter (where status = 'ok'),
                      max(ts) filter (where status <> 'ok')
                 from kryex.gateway_usage
                where ts > now() - make_interval(hours => :h)
                group by model order by 2 desc""", h=hours):
        stats.append({
            "model": mk, "calls": int(calls), "failures": int(fails),
            "failure_rate": round(100.0 * fails / calls, 1) if calls else 0.0,
            "tokens_in": int(tin), "tokens_cached": int(cached), "tokens_cache_write": int(written),
            "tokens_out": int(tout),
            "cache_hit_rate": round(100.0 * cached / tin, 1) if tin else 0.0,
            "users": int(users),
            "last_ok": last_ok.isoformat() if last_ok else None,
            "last_failure": last_fail.isoformat() if last_fail else None,
        })
    def inc(rows):
        return [{"id": int(r[0]), "model": r[1], "kind": r[2], "title": r[3], "detail": r[4],
                 "upstream_status": r[5], "status": r[6], "first_seen": r[7].isoformat(),
                 "last_seen": r[8].isoformat(), "occurrences": int(r[9]), "users": int(r[10] or 0),
                 "notified": r[11] is not None, "resolved_at": r[12].isoformat() if r[12] else None,
                 "resolved_by": r[13] or ""} for r in rows]
    cols = """id, model_key, kind, title, detail, upstream_status, status, first_seen, last_seen, occurrences,
              cardinality(affected_users), notified_at, resolved_at, resolved_by"""
    open_ = inc(con.run(f"select {cols} from kryex.model_incidents where status = 'open' order by last_seen desc"))
    recent = inc(con.run(f"select {cols} from kryex.model_incidents where status = 'resolved' order by resolved_at desc limit 20"))
    return {"hours": hours, "models": stats, "open": open_, "recent": recent}


def resolve(con, incident_id: int, by: str) -> bool:
    rows = con.run("""update kryex.model_incidents set status = 'resolved', resolved_at = now(), resolved_by = :b
                       where id = :i and status = 'open' returning model_key""", i=incident_id, b=by[:200])
    if rows:
        _refresh_open(con)
    return bool(rows)
