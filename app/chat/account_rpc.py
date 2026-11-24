"""Settings on the web, answered by Kryex Cloud -- so opening Settings in Chat never starts the person's machine.

The desktop backend answers these pages by calling Kryex Cloud with its licence (kryex_account.py, my_requests.py,
my_reports.py, session_rating.py, code_agent.handle_global_instructions_*, handle_org_content) and reshaping the
answer. In web Chat there was no cloud answer, so web-host started the person's machine for each of them: a machine
per Settings visit (capacity), seconds of waiting, and -- for the global instructions -- a silent bug: they were saved
as a file on the machine while Chat reads them with the turn, so on the web they never reached Chat. Here the same
cloud functions are called directly for the person (the chat sign-in, app/chat/auth.py) and answered in the desktop's
own shapes, so the app's Settings code runs unchanged.

  account/details | profile | avatar | avatar-remove      Settings > Account (account_api)
  account/requests | requests-withdraw                     Settings > My requests (my_requests_api, gateway)
  account/reports | reports-unread | reports-seen | ratings Settings > My reports (feedback_api, ratings_api)
  account/usage | covered                                  Settings > Usage (gateway.usage_summary)
  account/refresh | reset-learned                          nothing to sync / learn on the web: plain ok
  code/global_instructions/get | save                      Settings > Memory > Global instructions, kept in the
                                                           person's profile (settings.global_instructions); the
                                                           chat engine reads them when the turn carries none
  code/org/content                                         the organization's instructions and skills (read-only)
"""
from __future__ import annotations

import json

from fastapi import HTTPException

GLOBAL_INSTRUCTIONS_KEEP = 100_000          # what is stored; the engine still sends at most its own limit


def _detail(e: HTTPException) -> str:
    d = e.detail
    if isinstance(d, dict):
        return str(d.get("message") or d.get("detail") or "")
    return str(d or "")


def _db():
    from ..main import db
    return db()


# ── Settings > Account ──────────────────────────────────────────────────────────────────────────────────────────────
def _local(user: dict) -> dict:
    """The desktop's _profile_for_state: names and the photo as a data URL, for the sidebar and the page."""
    from .. import account_api as _acc
    with _db() as con:
        r = con.run("select full_name, display_name, email from kryex.profiles where user_id = cast(:u as uuid)",
                    u=user["sub"])
    full, call, email = (r[0] if r else ("", "", user.get("email") or ""))
    full, call = (full or "").strip(), (call or "").strip()
    av = ""
    try:
        a = (_acc.get_avatar(user=user) or {}).get("avatar") or {}
        if a.get("data") and a.get("mime"):
            av = f"data:{a['mime']};base64,{a['data']}"
    except Exception:
        av = ""
    name = call or full or (str(email or user.get("email") or "").split("@")[0])
    return {"full_name": full, "display_name": call, "name": name, "avatar": av}


def account_details(user, p):
    from .. import account_api as _acc
    try:
        j = _acc.account(user=user)
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Loading your account didn't work."}
    out = dict(j or {})
    out["local"] = _local(user)
    out["license_hours_left"] = 24          # the web sign-in renews itself; there is no licence to run out
    out["app_version"] = "web"
    return out


def account_profile(user, p):
    from .. import account_api as _acc
    fields = {k: p[k] for k in ("full_name", "display_name", "work_role", "instructions", "reply_style") if k in p}
    try:
        _acc.update_profile(_acc.ProfileBody(**fields), user=user)
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Saving your profile didn't work."}
    except Exception as e:
        return {"ok": False, "error": f"Saving your profile didn't work: {e.__class__.__name__}"}
    return {"ok": True, **_local(user)}


def account_avatar(user, p):
    from .. import account_api as _acc
    data = str(p.get("data") or "")
    if data.startswith("data:") and "," in data:          # the app sends a data URL; the API takes the base64
        data = data.split(",", 1)[1]
    try:
        _acc.put_avatar(_acc.AvatarBody(data=data), user=user)
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Saving your photo didn't work."}
    return {"ok": True, **_local(user)}


def account_avatar_remove(user, p):
    from .. import account_api as _acc
    try:
        _acc.delete_avatar(user=user)
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Removing your photo didn't work."}
    return {"ok": True, **_local(user)}


def account_refresh(user, p):
    return {"ok": True}


def account_reset_learned(user, p):
    return {"ok": True, "cleared": 0}       # what a computer learned about models lives on that computer


# ── Settings > My requests / My reports ─────────────────────────────────────────────────────────────────────────────
def account_requests(user, p):
    from .. import my_requests_api as _mr
    try:
        days = max(1, min(int(p.get("days") or 90), 365))
    except (TypeError, ValueError):
        days = 90
    try:
        j = _mr.my_requests(days=days, user=user) or {}
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Loading your requests didn't work."}
    items = j.get("items") or []
    for it in items:
        it.setdefault("conv_id", "")
    return {"ok": True, "items": items, "counts": j.get("counts") or {}, "days": j.get("days")}


def account_requests_withdraw(user, p):
    from .. import my_requests_api as _mr
    from .. import gateway as _gw
    from .. import org_agent as _oa
    kind = str(p.get("type") or "")
    try:
        if kind == "skill_suggestion":
            _oa.withdraw_skill_suggestion(str(p.get("id") or ""), user=user)
            return {"ok": True}
        rid = int(p.get("id"))
        if kind == "approval":
            _gw.withdraw_my_approval(rid, user=user)
        elif kind == "model_request":
            _mr.withdraw_model_request(rid, user=user)
        else:
            return {"ok": False, "error": "Unknown request"}
    except (TypeError, ValueError):
        return {"ok": False, "error": "Unknown request"}
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Withdrawing the request didn't work."}
    return {"ok": True}


def account_reports(user, p):
    from .. import feedback_api as _fb
    try:
        days = max(1, min(int(p.get("days") or 365), 3650))
    except (TypeError, ValueError):
        days = 365
    try:
        j = _fb.my_feedback(days=days, user=user) or {}
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Loading your reports didn't work."}
    return {"ok": True, "items": j.get("items") or [], "counts": j.get("counts") or {},
            "unread": int(j.get("unread") or 0), "email": j.get("email") or ""}


def account_reports_unread(user, p):
    from .. import feedback_api as _fb
    try:
        j = _fb.my_feedback_unread(user=user) or {}
    except HTTPException as e:
        return {"ok": False, "unread": 0, "latest": [], "error": _detail(e)}
    return {"ok": True, "unread": int(j.get("unread") or 0), "latest": j.get("latest") or []}


def account_reports_seen(user, p):
    from .. import feedback_api as _fb
    try:
        ids = [int(x) for x in (p.get("ids") or [])][:200]
    except (TypeError, ValueError):
        return {"ok": False, "error": "Unknown report"}
    if not ids:
        return {"ok": True, "updated": 0}
    try:
        j = _fb.my_feedback_seen({"ids": ids}, user=user) or {}
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Updating your reports didn't work."}
    return {"ok": True, "updated": int(j.get("updated") or 0)}


def account_ratings(user, p):
    from .. import ratings_api as _r
    try:
        days = max(1, min(int(p.get("days") or 365), 3650))
    except (TypeError, ValueError):
        days = 365
    try:
        j = _r.my_ratings(days=days, user=user) or {}
    except HTTPException as e:
        return {"ok": False, "items": [], "error": _detail(e)}
    return {"ok": True, "items": j.get("items") or []}


# ── Settings > Usage ────────────────────────────────────────────────────────────────────────────────────────────────
_COVERED_MIN_USD = 0.005


def _num(v, integer=False):
    if isinstance(v, bool) or not isinstance(v, (int, float)):
        return None
    v = float(v)
    if v != v or v in (float("inf"), float("-inf")) or v < 0:
        return None
    return int(v) if integer else v


def normalize_covered(raw):
    """The desktop's kryex_account.normalize_covered, line for line."""
    if not isinstance(raw, dict):
        return None
    usd = _num(raw.get("usd"))
    if usd is None or usd < _COVERED_MIN_USD:
        return None
    by_model = {}
    if isinstance(raw.get("by_model"), dict):
        for k, v in raw["by_model"].items():
            n = _num(v)
            if isinstance(k, str) and k and n is not None:
                by_model[k] = n
    return {"usd": usd, "priced_calls": _num(raw.get("priced_calls"), integer=True) or 0,
            "pending_calls": _num(raw.get("pending_calls"), integer=True) or 0,
            "unreported_calls": _num(raw.get("unreported_calls"), integer=True) or 0,
            "by_model": by_model, "all_time_usd": _num(raw.get("all_time_usd")),
            "since": raw.get("since") if isinstance(raw.get("since"), str) else None,
            "bill_pulled_at": raw.get("bill_pulled_at") if isinstance(raw.get("bill_pulled_at"), str) else None}


def _usage(user, days: int):
    from .. import gateway as _gw
    return _gw.usage_summary(days=int(days), user=user) or {}


def account_usage(user, p):
    try:
        days = int(p.get("days") or 14)
    except (TypeError, ValueError):
        days = 14
    try:
        return {"ok": True, **_usage(user, days)}
    except HTTPException as e:
        return {"ok": False, "error": "Account suspended" if e.status_code == 403 else (_detail(e) or "Usage fetch failed")}


def account_covered(user, p):
    """The desktop's covered_summary (without its per-computer model ids): what providers charged for this person's
    calls on Kryex's free models in the window, or null ("show nothing"); explain:true adds why it is null."""
    try:
        days = int(p.get("days")) if p.get("days") else None
    except (TypeError, ValueError):
        days = None
    try:
        raw = _usage(user, days or 3650).get("covered")
        ok = True
    except Exception:
        raw, ok = None, False
    cov = normalize_covered(raw)
    if cov is not None:
        cov["window"] = f"{days}d" if days else "all"
        if not days:
            if cov.get("all_time_usd") is not None:
                cov["usd"] = cov["all_time_usd"]
            if cov["usd"] < _COVERED_MIN_USD:
                cov = None
    out = {"ok": True, "covered": cov}
    if p.get("explain") and cov is None:
        out["why"] = "unavailable" if not ok else ("organization" if raw is None else "none_yet")
    return out


# ── Settings > Memory: global instructions; the organization's content ──────────────────────────────────────────────
def stored_global_instructions(con, uid: str) -> str:
    r = con.run("select coalesce(settings->>'global_instructions', '') from kryex.profiles where user_id = cast(:u as uuid)",
                u=uid)
    return (r[0][0] if r else "") or ""


def global_instructions_get(user, p):
    with _db() as con:
        text = stored_global_instructions(con, user["sub"])
    return {"exists": bool(text), "content": text}


def global_instructions_save(user, p):
    content = str(p.get("content") or "")
    if len(content) > GLOBAL_INSTRUCTIONS_KEEP:
        return {"ok": False, "error": f"That's longer than {GLOBAL_INSTRUCTIONS_KEEP:,} characters."}
    with _db() as con:
        con.run("""update kryex.profiles
                      set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{global_instructions}', to_jsonb(cast(:c as text)))
                    where user_id = cast(:u as uuid)""", c=content, u=user["sub"])
    return {"ok": True}


# ── Preferences that follow the person, not the device ─────────────────────────────────────────────────────────────
# What someone sets in one place (the web, a second computer) applies everywhere they sign in: the app's own
# localStorage keys for appearance, the Effort picks, the agent toggles, the web's model pick. Layout (pane sizes,
# collapsed groups) and permission modes stay with each device. Kept in profiles.settings.ui_prefs as
# {key: {"v": value or null (removed), "t": the server's time it was saved}}; the server stamps the time, so devices
# whose clocks disagree still agree on the latest change. One atomic merge per save: two devices saving different
# settings at once never undo each other.
PREF_KEYS = frozenset({
    "kryexTheme", "kryexUiFontScale", "kryexUiFontFamily", "kryexCodeFontFamily", "kryexTermFont", "kryexReduceMotion",
    "kryexPointerCursor", "kryex.lang", "kryexAvatarStyle", "kryexEffortByModel", "kryexDesignEnabled",
    "kryexBehavioralRulesEnabled", "kryexDocExtractMode", "kryexToolLoadingMode", "kryexStuckLoopRecoveryEnabled",
    "kryexFailedAttemptsEnabled", "kryex.modelSuggest.off", "kryexSaveCost", "kryex-web:chat-prefs",
})
PREF_VALUE_MAX = 8192


def _prefs(con, uid: str) -> dict:
    r = con.run("select coalesce(settings->'ui_prefs', '{}'::jsonb) from kryex.profiles where user_id = cast(:u as uuid)",
                u=uid)
    raw = r[0][0] if r else {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "{}")
        except Exception:
            raw = {}
    return {k: v for k, v in (raw or {}).items()
            if k in PREF_KEYS and isinstance(v, dict) and (v.get("v") is None or isinstance(v.get("v"), str))}


def prefs_get(user, p):
    with _db() as con:
        return {"ok": True, "prefs": _prefs(con, user["sub"])}


def prefs_set(user, p):
    """{changes: {key: value | null}} -> {ok, saved: {key: t}}. Keys outside PREF_KEYS, non-string values and values
    over PREF_VALUE_MAX are left out (never an error: an older or newer app may know other keys)."""
    import time as _time
    ch = p.get("changes")
    if not isinstance(ch, dict) or len(ch) > 64:
        return {"ok": False, "error": "Nothing to save."}
    now = round(_time.time(), 3)
    out = {}
    for k, v in ch.items():
        if k not in PREF_KEYS or (v is not None and not isinstance(v, str)) or (isinstance(v, str) and len(v) > PREF_VALUE_MAX):
            continue
        out[k] = {"v": v, "t": now}
    if out:
        with _db() as con:
            con.run("""update kryex.profiles
                          set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{ui_prefs}',
                                                   coalesce(settings->'ui_prefs', '{}'::jsonb) || cast(:ch as jsonb))
                        where user_id = cast(:u as uuid)""", ch=json.dumps(out), u=user["sub"])
    return {"ok": True, "saved": {k: v["t"] for k, v in out.items()}}


# ── Settings > Memory: Kryex's memory of the person (app/chat/memory.py) ────────────────────────────────────────────
def chat_memory_list(user, p):
    from . import memory as _memory
    if not _memory.ENABLED:
        return {"ok": False, "error": "not available yet"}          # the Memory page doesn't show it
    with _db() as con:
        return {"ok": True, **_memory.state(con, user["sub"]), "categories": _memory.CAT_NAMES}


def chat_memory_save(user, p):
    """{id?, category, title, summary, details: [..]}: the person's own edit or new entry (details replace the list)."""
    from . import memory as _memory
    details = p.get("details") if isinstance(p.get("details"), list) else None
    with _db() as con:
        return _memory.save_entry(con, user["sub"], cat=str(p.get("category") or ""), title=str(p.get("title") or ""),
                                  summary=p.get("summary"), details=details, eid=str(p.get("id") or ""), src="edited")


def chat_memory_delete(user, p):
    from . import memory as _memory
    with _db() as con:
        return _memory.delete_entry(con, user["sub"], str(p.get("id") or ""))


def chat_memory_clear(user, p):
    from . import memory as _memory
    with _db() as con:
        return _memory.clear(con, user["sub"])


def chat_memory_news(user, p):
    """The daily pass's "Memory updated from your recent chats", once: {news: {at, titles} | null}; seen=true marks it."""
    from . import memory as _memory
    if not _memory.ENABLED:
        return {"ok": True, "news": None}
    with _db() as con:
        return {"ok": True, "news": _memory.take_news(con, user["sub"], seen=bool(p.get("seen")))}


def chat_memory_switches(user, p):
    from . import memory as _memory
    with _db() as con:
        return _memory.set_switches(con, user["sub"],
                                    generate=p.get("generate") if isinstance(p.get("generate"), bool) else None,
                                    search_chats=p.get("search_chats") if isinstance(p.get("search_chats"), bool) else None)


# ── Settings > Skills: the person's own, their organization's and Kryex's built-in skills (app/chat/skills.py) ─────
def skills_list(user, p):
    from . import skills as _skills
    with _db() as con:
        return _skills.settings_list(con, user["sub"])


def _skill_scope_refusal(scope: str):
    if scope == "org":
        return {"ok": False, "error": "This skill is managed by your organization's admin and can't be changed here."}
    if scope == "kryex":
        return {"ok": False, "error": "This is one of Kryex's built-in skills; it can't be changed."}
    return None


def skills_save(user, p):
    """{scope, id?, name, trigger?, content, enabled?}: the person's own skill (Chat keeps them all as 'global')."""
    from . import skills as _skills
    refusal = _skill_scope_refusal(str(p.get("scope") or "global").lower())
    if refusal:
        return refusal
    with _db() as con:
        r = _skills.save(con, user["sub"], p.get("name") or "", p.get("trigger") or "", p.get("content") or "",
                         enabled=(bool(p["enabled"]) if "enabled" in p else None), sid=str(p.get("id") or ""))
    if not r["ok"]:
        return {"ok": False, "error": r["error"]}
    return {"ok": True, "message": f"{'Saved new' if r['created'] else 'Updated'} skill '{r['skill']['name']}'.",
            "skill": r["skill"]}


def skills_delete(user, p):
    from . import skills as _skills
    refusal = _skill_scope_refusal(str(p.get("scope") or "").lower())
    if refusal:
        return refusal
    with _db() as con:
        ok = _skills.delete(con, user["sub"], str(p.get("id") or ""))
    return {"ok": True} if ok else {"ok": False, "error": "No skill with that id"}


def skills_toggle(user, p):
    from . import skills as _skills
    refusal = _skill_scope_refusal(str(p.get("scope") or "").lower())
    if refusal:
        return refusal
    with _db() as con:
        ok = _skills.set_enabled(con, user["sub"], str(p.get("id") or ""), bool(p.get("enabled")))
    return {"ok": True, "enabled": bool(p.get("enabled"))} if ok else {"ok": False, "error": "No skill with that id"}


def skills_extract_file(user, p):
    # Kryex Code reads a file from the computer for "Add file"; in Chat the page reads it itself (text) and sends it.
    return {"ok": False, "error": "On the web, paste the instructions or drop a .md / .txt file into the box."}


def org_suggest_skill(user, p):
    """{scope, id, note?}: offer one of the person's own skills to their organization's admins (as from Kryex Code)."""
    from fastapi import HTTPException as _HE
    from . import skills as _skills
    from .. import org_agent as _oa
    with _db() as con:
        own = next((s for s in _skills.own_records(con, user["sub"]) if s["id"] == str(p.get("id") or "")), None)
    if not own:
        return {"ok": False, "error": "Only your own skills can be suggested."}
    try:
        sug = _oa.suggest_skill(_oa.SuggestBody(name=own["name"], description=own.get("trigger") or "",
                                                content=own["content"], note=str(p.get("note") or "")[:1000]),
                                user)
    except _HE as e:
        return {"ok": False, "error": str(e.detail)}
    return {"ok": True, **({"suggestion": sug} if isinstance(sug, dict) else {})}


def org_content(user, p):
    from .. import org_agent as _oa
    with _db() as con:
        r = con.run("select org_id from kryex.profiles where user_id = cast(:u as uuid)", u=user["sub"])
        oid = str(r[0][0]) if r and r[0][0] else ""
        ctx = _oa.org_agent_context(con, oid, user["sub"]) if oid else {}
    instr = ctx.get("org_instructions") or {}
    return {"instructions": instr if (instr.get("content") or "").strip() else {}, "source": "live" if oid else "none",
            "synced_at": 0, "skills": [{k: s.get(k) for k in ("name", "description", "version", "updated_at")}
                                       for s in ctx.get("org_skills") or []]}


# ── Settings > Connectors (the desktop's kryex_connectors.py / kryex_personal_mcp.py, answered here) ──────────────────
# The person's connectors (Gmail, Drive, GitHub...) and their organization's connections they sign in to, plus their
# own MCP servers. The web's sign-in carries the browser's address (auth.py web_ip), so a sign-in started here is
# judged on the person's own network, as on the desktop.
import re as _re
ORG_PREFIX = "org-"
_SLUG = _re.compile(r"^[a-z0-9][a-z0-9-]{1,39}$")
_SID = _re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
_TYPE_LABEL = {"databricks": "Databricks", "datadog": "Datadog", "postgres": "PostgreSQL", "supabase": "Supabase",
               "mysql": "MySQL", "tidb": "TiDB", "mariadb": "MariaDB", "cockroachdb": "CockroachDB"}


def _org_item(c: dict) -> dict:
    label = _TYPE_LABEL.get(c.get("type"), c.get("type") or "Connection")
    account = ("account" if c.get("mode") == "oauth" else
               "API and application key" if c.get("type") == "datadog" else "database login")
    return {
        "slug": ORG_PREFIX + str(c["id"]).replace("-", ""), "org": True, "mode": c.get("mode"),
        "name": c.get("name") or label, "type_label": label, "account_kind": account,
        "tagline": c.get("description") or f"{label} · {c.get('target') or ''}",
        "description": (f"Your organization's {label} connection. It runs as you: sign in with your own {label} "
                        f"{account}. Your admin's access rules still apply, and every call is recorded."),
        "provider": c.get("type"), "endpoint": c.get("target") or "", "category": "From your organization",
        "made_by": "Your organization", "added_at": c.get("added_at"),
        "available": True, "org_enabled": True, "tools": c.get("tools") or [],
        "connection": c.get("connection") or {"status": "not_connected"},
    }


def _org_cid(slug: str):
    import uuid as _uuid
    try:
        return str(_uuid.UUID(slug[len(ORG_PREFIX):]))
    except ValueError:
        return None


def connectors_list(user, p):
    from .. import connectors as _cx
    from .. import connection_signin as _cs
    try:
        data = (_cx.list_my_connectors(user=user) or {}).get("connectors") or []
    except HTTPException as e:
        return {"ok": False, "signed_in": True, "connectors": [], "error": _detail(e) or "Couldn't load your connectors.",
                "version": 0}
    try:
        org = [_org_item(c) for c in ((_cs.list_my_signins(user=user) or {}).get("connections") or []) if c.get("id")]
    except Exception:
        org = []
    return {"ok": True, "signed_in": True, "connectors": org + data, "version": 0}


def connectors_version(user, p):
    return {"ok": True, "version": 0}


def _slug(p):
    s = str(p.get("slug") or "").strip().lower()
    return s if _SLUG.match(s) else ""


def connectors_connect(user, p):
    from .. import connectors as _cx
    from .. import connection_signin as _cs
    slug = _slug(p)
    if not slug:
        return {"ok": False, "error": "invalid connector"}
    try:
        if slug.startswith(ORG_PREFIX):
            cid = _org_cid(slug)
            if not cid:
                return {"ok": False, "error": "invalid connection"}
            j = _cs.connect_my_signin(cid, user=user) or {}
            return {"ok": True, "authorize_url": j["signin_url"]} if j.get("signin_url") else {"ok": False, "error": "Couldn't start sign-in."}
        j = _cx.connect_my_connector(slug, None, user=user) or {}
        return {"ok": True, "authorize_url": j["authorize_url"]} if j.get("authorize_url") else {"ok": False, "error": "Couldn't start sign-in."}
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Couldn't start sign-in."}


def connectors_install(user, p):
    from .. import connectors as _cx
    slug = _slug(p)
    if not slug or slug.startswith(ORG_PREFIX):
        return {"ok": False, "error": "Nothing to install for this connection"}
    try:
        j = _cx.install_my_connector(slug, None, user=user) or {}
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Couldn't open the install page."}
    return {"ok": True, "install_url": j["install_url"]} if j.get("install_url") else {"ok": False, "error": "Couldn't open the install page."}


def connectors_status(user, p):
    from .. import connectors as _cx
    from .. import connection_signin as _cs
    slug = _slug(p)
    if not slug:
        return {"ok": False, "error": "invalid connector"}
    try:
        if slug.startswith(ORG_PREFIX):
            cid = _org_cid(slug)
            if not cid:
                return {"ok": False, "error": "invalid connection"}
            j = _cs.my_signin_status(cid, user=user) or {}
        else:
            j = _cx.my_connector_status(slug, user=user) or {}
            if (j.get("connection") or {}).get("status") == "connected":
                try:
                    from . import connect as _cconn
                    _cconn._cache.clear()               # the next Chat turn sees the new tools
                except Exception:
                    pass
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Couldn't check the connection."}
    return {"ok": True, "connection": j.get("connection") or {}}


def connectors_disconnect(user, p):
    from .. import connectors as _cx
    from .. import connection_signin as _cs
    slug = _slug(p)
    if not slug:
        return {"ok": False, "error": "invalid connector"}
    try:
        if slug.startswith(ORG_PREFIX):
            cid = _org_cid(slug)
            if not cid:
                return {"ok": False, "error": "invalid connection"}
            _cs.disconnect_my_signin(cid, user=user)
        else:
            _cx.disconnect_my_connector(slug, user=user)
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "Couldn't disconnect."}
    try:
        from . import connect as _cconn
        _cconn._cache.clear()
    except Exception:
        pass
    return {"ok": True}


def _pm_body(p):
    from .. import personal_mcp as _pm
    return _pm.ServerBody(**{k: p[k] for k in ("name", "url", "header_name", "header_value", "status")
                             if k in p and p[k] is not None})


def personal_mcp_list(user, p):
    from .. import personal_mcp as _pm
    try:
        return {"ok": True, "signed_in": True, **(_pm.list_servers(user=user) or {})}
    except HTTPException as e:
        return {"ok": False, "signed_in": True, "allowed": False, "servers": [], "error": _detail(e)}


def _pm_change(fn):
    try:
        j = fn()
    except HTTPException as e:
        return {"ok": False, "error": _detail(e) or "That didn't work."}
    try:
        from . import connect as _cconn
        _cconn._cache.clear()
    except Exception:
        pass
    return {"ok": True, "server": j}


def personal_mcp_add(user, p):
    from .. import personal_mcp as _pm
    return _pm_change(lambda: _pm.add_server(_pm_body(p), user=user))


def _pm_sid(p):
    s = str(p.get("id") or "").strip().lower()
    return s if _SID.match(s) else ""


def personal_mcp_update(user, p):
    from .. import personal_mcp as _pm
    sid = _pm_sid(p)
    return _pm_change(lambda: _pm.update_server(sid, _pm_body(p), user=user)) if sid else {"ok": False, "error": "invalid server"}


def personal_mcp_refresh(user, p):
    from .. import personal_mcp as _pm
    sid = _pm_sid(p)
    return _pm_change(lambda: _pm.refresh_server(sid, user=user)) if sid else {"ok": False, "error": "invalid server"}


def personal_mcp_remove(user, p):
    from .. import personal_mcp as _pm
    sid = _pm_sid(p)
    if not sid:
        return {"ok": False, "error": "invalid server"}
    r = _pm_change(lambda: _pm.remove_server(sid, user=user))
    return {"ok": True} if r.get("ok") else r


HANDLERS = {
    "account/prefs": prefs_get, "account/prefs-set": prefs_set,
    "code/chat_memory/list": chat_memory_list, "code/chat_memory/save": chat_memory_save,
    "code/chat_memory/delete": chat_memory_delete, "code/chat_memory/clear": chat_memory_clear,
    "code/chat_memory/switches": chat_memory_switches, "code/chat_memory/news": chat_memory_news,
    "code/skills/list": skills_list, "code/skills/save": skills_save, "code/skills/delete": skills_delete,
    "code/skills/toggle": skills_toggle, "code/skills/extract_file": skills_extract_file,
    "code/org/suggest_skill": org_suggest_skill,
    "connectors/list": connectors_list, "connectors/version": connectors_version, "connectors/connect": connectors_connect,
    "connectors/install": connectors_install, "connectors/status": connectors_status,
    "connectors/disconnect": connectors_disconnect, "personal-mcp/list": personal_mcp_list,
    "personal-mcp/add": personal_mcp_add, "personal-mcp/update": personal_mcp_update,
    "personal-mcp/refresh": personal_mcp_refresh, "personal-mcp/remove": personal_mcp_remove,
    "account/details": account_details, "account/profile": account_profile, "account/avatar": account_avatar,
    "account/avatar-remove": account_avatar_remove, "account/refresh": account_refresh,
    "account/reset-learned": account_reset_learned, "account/requests": account_requests,
    "account/requests-withdraw": account_requests_withdraw, "account/reports": account_reports,
    "account/reports-unread": account_reports_unread, "account/reports-seen": account_reports_seen,
    "account/ratings": account_ratings, "account/usage": account_usage, "account/covered": account_covered,
    "code/global_instructions/get": global_instructions_get, "code/global_instructions/save": global_instructions_save,
    "code/org/content": org_content,
}
