"""Kryex Admin > Own models (Kryex Labs staff only): who connected their OWN model keys, what they use them for, and
whether it works. Deepak, 2026-11-25: "when any user connects their own API key ... full info, active, what model
they are using, how the health, any issue ... how many connected to OpenRouter".

GET /platform/own-models?days=30&client=web|desktop
  summary       keys saved, people, OpenRouter connections (Connect OpenRouter vs a pasted key), people and calls in the
                period, failures, error rate, money their providers charged (reported or list price)
  connections   every key saved to an account (kryex.user_api_keys, migration 092/094): provider, how it came in,
                models picked, when connected, last used, its calls / failures in the period, last failure, a health word
  people        per person: keys, calls, failures, models, where (Chat / Code, web / desktop), cost, first / last call
  models        per provider + model: calls, failures, people, median response time, last failure and its reason
  recent        the last 300 calls: when, who, model, where, tokens in / cached / out, time, status, cost, failure reason

Metadata only, by design: Kryex never stores the content of an own-key request or reply here (the prompt, the answer,
files), and keys are never returned -- only their last four characters. A failure's reason is the provider's own short
message (migration 095), with anything key-like masked. Calls the desktop app makes straight to a provider are
counted only when that app reports them (everyone from the next desktop release; before it, org members only).
"""
import json
import statistics
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, Query

from .main import db
from .platform_api import platform_admin_auth

platform_router = APIRouter(prefix="/platform")

CONNECT_LABELS = ("openrouter", "openrouter · connected on the web")   # labels Connect OpenRouter gives its key


def _iso(d):
    return d.isoformat() if d else None


def _num(v):
    return float(v) if v is not None else None


def _models_of(v) -> list:
    if isinstance(v, list):
        return [str(x) for x in v]
    try:
        out = json.loads(v or "[]")
        return [str(x) for x in out] if isinstance(out, list) else []
    except Exception:
        return []


HOW = ("connect_web", "connect_desktop", "pasted", "desktop")


def _how(provider: str, label: str, via=None) -> str:
    """How the key reached the account: what the server recorded when it was saved (migration 097: connect_web =
    Kryex's Connect OpenRouter on the web, connect_desktop = the desktop app's Connect OpenRouter, pasted, desktop =
    copied from the desktop app's model list). Before 097: Connect's label, else pasted."""
    v = str(via or "").strip().lower()
    if v in HOW:
        return v
    lab = (label or "").strip().lower()
    return "connect_web" if provider == "openrouter" and lab in CONNECT_LABELS else "pasted"


def is_connect(how: str) -> bool:
    return how in ("connect_web", "connect_desktop")


def _where_sql(client: str) -> tuple[str, dict]:
    """The admin top bar's Desktop | Web switch: web = the web app's Code machines and Kryex Chat; desktop = the
    desktop app (its own reports and its account-model calls through the gateway)."""
    if client == "web":
        return " and coalesce(u.client, '') in ('web', 'chat')", {}
    if client == "desktop":
        return " and coalesce(u.client, '') = 'desktop'", {}
    return "", {}


def _health(calls: int, fails: int, last_status: str | None, last_ok, last_fail) -> str:
    if not calls:
        return "unused"
    if last_status == "error" and (last_ok is None or (last_fail and last_fail > last_ok)):
        return "failing"
    if fails:
        return "some failures"
    return "working"


def report(con, days: int = 30, client: str = "") -> dict:
    days = max(1, min(int(days or 30), 365))
    since = datetime.now(timezone.utc) - timedelta(days=days)
    where, extra = _where_sql(client)
    has_err = bool(con.run("""select 1 from information_schema.columns where table_schema = 'kryex'
                                and table_name = 'own_key_usage' and column_name = 'error'"""))
    has_detail = bool(con.run("""select 1 from information_schema.columns where table_schema = 'kryex'
                                   and table_name = 'own_key_usage' and column_name = 'key_id'"""))
    err_col = "u.error" if has_err else "null::text"
    det = "u.surface, u.kind, u.key_id::text, u.calc_cost_usd" if has_detail else "null::text, null::text, null::text, null::numeric"

    # ── keys saved to accounts ────────────────────────────────────────────────────────────────────────────────────
    has_via = bool(con.run("""select 1 from information_schema.columns where table_schema = 'kryex'
                                and table_name = 'user_api_keys' and column_name = 'via'"""))
    keys = con.run(f"""select k.id::text, k.user_id::text, coalesce(p.email, au.email), k.provider, coalesce(k.label, ''),
                             k.hint, k.models, k.created_at, k.last_used_at, k.kind, k.host, {"k.via" if has_via else "null::text"}
                        from kryex.user_api_keys k
                        left join kryex.profiles p on p.user_id = k.user_id
                        left join auth.users au on au.id = k.user_id
                       order by k.created_at desc""")

    # ── calls in the period ────────────────────────────────────────────────────────────────────────────────────────
    calls = con.run(f"""select u.ts, u.user_id::text, coalesce(p.email, au.email), u.provider, u.model, coalesce(u.client, ''),
                               u.tokens_in, u.tokens_cached, u.tokens_out, u.duration_ms, u.status, u.cost_usd, {det}, {err_col}
                          from kryex.own_key_usage u
                          left join kryex.profiles p on p.user_id = u.user_id
                          left join auth.users au on au.id = u.user_id
                         where u.ts >= :since{where}
                         order by u.ts desc""", since=since, **extra)
    rows = [{"ts": r[0], "user_id": r[1], "email": r[2] or "(deleted account)", "provider": r[3] or "", "model": r[4] or "",
             "client": r[5], "tokens_in": r[6] or 0, "tokens_cached": r[7] or 0, "tokens_out": r[8] or 0, "ms": r[9],
             "status": r[10], "cost": _num(r[11]), "surface": r[12], "kind": r[13], "key_id": r[14],
             "calc_cost": _num(r[15]), "error": r[16]} for r in calls]

    # ── per key ────────────────────────────────────────────────────────────────────────────────────────────────────
    by_key: dict = {}
    for c in rows:
        if c["key_id"]:
            by_key.setdefault(c["key_id"], []).append(c)
    connections = []
    for (kid, uid, email, provider, label, hint, models, created, last_used, kind, host, via) in keys:
        cs = by_key.get(kid, [])
        oks = [c for c in cs if c["status"] == "ok"]
        fails = [c for c in cs if c["status"] != "ok"]
        last = cs[0] if cs else None
        connections.append({
            "id": kid, "user_id": uid, "email": email or "(deleted account)", "provider": provider, "label": label,
            "how": _how(provider, label, via), "kind": kind, "host": host, "hint": hint, "models": _models_of(models),
            "connected_at": _iso(created), "last_used_at": _iso(last_used),
            "calls": len(cs), "failures": len(fails), "last_call": _iso(last["ts"]) if last else None,
            "last_model": last["model"] if last else None,
            "last_error": fails[0]["error"] if fails else None, "last_error_at": _iso(fails[0]["ts"]) if fails else None,
            "health": _health(len(cs), len(fails), last["status"] if last else None,
                              oks[0]["ts"] if oks else None, fails[0]["ts"] if fails else None),
        })

    # ── per person ─────────────────────────────────────────────────────────────────────────────────────────────────
    people: dict = {}
    for (kid, uid, email, provider, *_rest) in keys:
        p = people.setdefault(uid, {"user_id": uid, "email": email or "(deleted account)", "keys": 0, "providers": set(),
                                    "calls": 0, "failures": 0, "models": {}, "where": {}, "cost": 0.0, "calc_cost": 0.0,
                                    "first_call": None, "last_call": None, "last_error": None})
        p["keys"] += 1
        p["providers"].add(provider)
    for c in rows:
        p = people.setdefault(c["user_id"], {"user_id": c["user_id"], "email": c["email"], "keys": 0, "providers": set(),
                                             "calls": 0, "failures": 0, "models": {}, "where": {}, "cost": 0.0,
                                             "calc_cost": 0.0, "first_call": None, "last_call": None, "last_error": None})
        p["providers"].add(c["provider"])
        p["calls"] += 1
        if c["status"] != "ok":
            p["failures"] += 1
            if p["last_error"] is None:
                p["last_error"] = c["error"] or "failed (no reason recorded)"
        p["models"][c["model"]] = p["models"].get(c["model"], 0) + 1
        app_ = {"web": "Web", "desktop": "Desktop"}.get(c["client"], "")     # Kryex Chat's own calls: client "chat"
        surf = (c["surface"] or ("chat" if c["client"] == "chat" else "")).title()
        w = " · ".join(x for x in (surf, app_) if x) or "—"
        p["where"][w] = p["where"].get(w, 0) + 1
        p["cost"] += c["cost"] or 0.0
        p["calc_cost"] += (c["calc_cost"] or 0.0) if c["cost"] is None else 0.0
        p["last_call"] = p["last_call"] or c["ts"]
        p["first_call"] = c["ts"]
    people_out = sorted(({**p, "providers": sorted(x for x in p["providers"] if x),
                          "models": [{"model": m, "calls": n} for m, n in sorted(p["models"].items(), key=lambda kv: -kv[1])],
                          "where": [{"where": w, "calls": n} for w, n in sorted(p["where"].items(), key=lambda kv: -kv[1])],
                          "cost": round(p["cost"], 6), "calc_cost": round(p["calc_cost"], 6),
                          "first_call": _iso(p["first_call"]), "last_call": _iso(p["last_call"])}
                         for p in people.values()), key=lambda p: (p["last_call"] or "", p["keys"]), reverse=True)

    # ── per model ──────────────────────────────────────────────────────────────────────────────────────────────────
    mods: dict = {}
    for c in rows:
        m = mods.setdefault((c["provider"], c["model"]), {"provider": c["provider"], "model": c["model"], "calls": 0,
                                                          "failures": 0, "people": set(), "ms": [],
                                                          "last_error": None, "last_error_at": None, "last_call": None})
        m["calls"] += 1
        m["people"].add(c["user_id"])
        if c["ms"]:
            m["ms"].append(c["ms"])
        m["last_call"] = m["last_call"] or c["ts"]
        if c["status"] != "ok":
            m["failures"] += 1
            if m["last_error_at"] is None:
                m["last_error"], m["last_error_at"] = c["error"] or "failed (no reason recorded)", c["ts"]
    models_out = sorted(({"provider": m["provider"], "model": m["model"], "calls": m["calls"], "failures": m["failures"],
                          "error_rate": round(100.0 * m["failures"] / m["calls"], 1) if m["calls"] else 0.0,
                          "people": len(m["people"]), "p50_ms": int(statistics.median(m["ms"])) if m["ms"] else None,
                          "last_call": _iso(m["last_call"]), "last_error": m["last_error"],
                          "last_error_at": _iso(m["last_error_at"])} for m in mods.values()),
                        key=lambda m: -m["calls"])

    # ── summary ────────────────────────────────────────────────────────────────────────────────────────────────────
    or_keys = [c for c in connections if c["provider"] == "openrouter"]
    fails_n = sum(1 for c in rows if c["status"] != "ok")
    by_provider: dict = {}
    for c in connections:
        b = by_provider.setdefault(c["provider"], {"provider": c["provider"], "keys": 0, "people": set(), "calls": 0, "failures": 0})
        b["keys"] += 1
        b["people"].add(c["user_id"])
    for c in rows:
        b = by_provider.setdefault(c["provider"], {"provider": c["provider"], "keys": 0, "people": set(), "calls": 0, "failures": 0})
        b["people"].add(c["user_id"])
        b["calls"] += 1
        b["failures"] += c["status"] != "ok"
    summary = {
        "days": days, "client": client or "",
        "keys": len(connections), "people_with_keys": len({c["user_id"] for c in connections}),
        "openrouter_connected": len({c["user_id"] for c in or_keys}),
        "openrouter_via_connect": len({c["user_id"] for c in or_keys if is_connect(c["how"])}),
        "openrouter_via_connect_web": len({c["user_id"] for c in or_keys if c["how"] == "connect_web"}),
        "openrouter_via_connect_desktop": len({c["user_id"] for c in or_keys if c["how"] == "connect_desktop"}),
        "openrouter_pasted": len({c["user_id"] for c in or_keys if not is_connect(c["how"])}),
        "how_recorded": has_via,
        "people_active": len({c["user_id"] for c in rows}), "calls": len(rows), "failures": fails_n,
        "error_rate": round(100.0 * fails_n / len(rows), 1) if rows else 0.0,
        "cost": round(sum(c["cost"] or 0.0 for c in rows), 6),
        "calc_cost": round(sum((c["calc_cost"] or 0.0) for c in rows if c["cost"] is None), 6),
        "failing_keys": sum(1 for c in connections if c["health"] == "failing"),
        "unused_keys": sum(1 for c in connections if c["health"] == "unused"),
        "reasons_recorded": has_err,
    }
    recent = [{"ts": _iso(c["ts"]), "email": c["email"], "user_id": c["user_id"], "provider": c["provider"],
               "model": c["model"], "client": c["client"], "surface": c["surface"], "kind": c["kind"],
               "tokens_in": c["tokens_in"], "tokens_cached": c["tokens_cached"], "tokens_out": c["tokens_out"],
               "ms": c["ms"], "status": c["status"], "cost": c["cost"], "calc_cost": c["calc_cost"], "error": c["error"]}
              for c in rows[:300]]
    return {"summary": summary,
            "by_provider": sorted(({**b, "people": len(b["people"])} for b in by_provider.values()), key=lambda b: -b["keys"]),
            "connections": connections, "people": people_out, "models": models_out, "recent": recent}


@platform_router.get("/own-models", dependencies=[Depends(platform_admin_auth)])
def own_models(days: int = Query(30, ge=1, le=365), client: str = ""):
    """Own model keys: connections, people, models, recent calls and their health (metadata only, see the module)."""
    client = client if client in ("web", "desktop") else ""
    with db() as con:
        return report(con, days, client)
