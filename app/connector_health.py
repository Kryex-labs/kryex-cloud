"""Connector self-diagnosis: what a failed call MEANS, what to tell the
person, and what Kryex staff need to know -- for every connector, current
and future, without the model ever touching sign-ins or credentials.

Lessons this encodes (all hit for real with Atlassian's remote MCP):
  * "Reconnect" is only the right answer when the saved sign-in really is
    dead. A token the provider issued moments ago and then rejects is a
    compatibility problem (that one was a "bearer" vs "Bearer" header) --
    telling the user to reconnect sends them round in circles. Kryex
    refreshes once and retries before deciding, and reports compatibility
    problems to staff instead of blaming the account.
  * A provider can refuse an action (403) because of ITS OWN admin settings
    (Atlassian blocks Delete/Manage tools by default). That is not a Kryex
    permission and not a broken sign-in.
  * Outages, rate limits and moved endpoints each need a different
    instruction, and repeated failures should reach Kryex staff before
    users have to report them.

Pieces:
  classify(error)          -> auth | forbidden | rate_limited | unavailable | not_found | other
  advice(kind, name, err)  -> the instruction the agent reads (via the tool
                              result's error text, which every Kryex Code
                              version shows -- no desktop update needed)
  record_incident(...)     -> one OPEN incident per (connector, code); staff
                              are emailed once per incident
  check_connector(...)     -> reachability + sign-in setup (+ a real call
                              with a person's token for "Test connection")
  start()                  -> the automatic check, every few hours, on one
                              worker at a time (advisory lock), only where
                              KRYEX_CONNECTOR_HEALTH=1 or on the real server (Railway / Cloud Run)

Nothing here raises into a request path.
"""
from __future__ import annotations

import json
import logging
import os
from . import deploy_env as _deploy_env
import re
import threading
import time

from . import mcp_client, mcp_oauth, oauth_broker

log = logging.getLogger("kryex.connector_health")

AUTH_REJECTED = re.compile(r"HTTP 401|\bunauthori[sz]ed\b|invalid[_ ]token|bad credentials|token (?:has )?expired", re.I)
FRESH_SIGNIN_S = 15 * 60            # a token younger than this that's rejected = compatibility problem
UNAVAILABLE_NOTIFY_AFTER = 5        # repeated outage reports before staff are emailed
CHECK_EVERY_S = 6 * 3600            # automatic check interval per connector
_TICK_S = 30 * 60


# ── what a failure means ──────────────────────────────────────────────────
def classify(error: str) -> str:
    e = str(error or "")
    m = re.search(r"HTTP (\d{3})", e)
    status = int(m.group(1)) if m else None
    if status == 401 or AUTH_REJECTED.search(e):
        return "auth"
    if status == 403:
        return "forbidden"
    if status == 429:
        return "rate_limited"
    if status == 404:
        return "not_found"
    if (status and status >= 500) or e.startswith("unreachable") or re.search(r"timed? ?out|connection (?:refused|reset|aborted)", e, re.I):
        return "unavailable"
    return "other"


def _short(error: str, n: int = 160) -> str:
    e = re.sub(r"\s+", " ", str(error or "")).strip()
    return e[:n] + ("…" if len(e) > n else "")


def advice(kind: str, name: str, error: str = "") -> str:
    """The instruction the agent reads. Plain, specific, and says whether to retry."""
    detail = _short(error)
    if kind == "incompatible":
        return (f"{name} rejected a sign-in it issued moments ago, so this is a compatibility problem between Kryex "
                f"and {name} — not the user's account. Reconnecting will not fix it, and Kryex has been notified "
                f"automatically. Tell the user this plainly; do not retry now. ({detail})")
    if kind == "forbidden":
        return (f"{name} refused this action for the user's account (HTTP 403). Either their {name} account doesn't "
                f"have permission for it, or their {name} admin has blocked this kind of action for AI tools. "
                f"This is not a Kryex permission and reconnecting won't help. Tell the user; do not retry the same call "
                f"or try to get the same effect another way. ({detail})")
    if kind == "rate_limited":
        return (f"{name} is limiting how fast requests can be made (HTTP 429). Wait about a minute before trying "
                f"again; do not retry immediately.")
    if kind == "unavailable":
        return (f"{name} isn't responding properly right now ({detail}). This is on {name}'s side and is usually "
                f"temporary. You may try once more in a little while; if it still fails, tell the user {name} seems "
                f"to be having problems.")
    if kind == "not_found":
        return (f"{name}'s server didn't recognise the request address (HTTP 404) — the connector itself may need "
                f"updating by Kryex, and Kryex has been notified. Tell the user; do not retry. ({detail})")
    return detail or "unknown error"


# ── incidents ─────────────────────────────────────────────────────────────
def _alert_to() -> list:
    raw = os.environ.get("CONNECTOR_ALERTS_TO") or os.environ.get("FEEDBACK_NOTIFY_TO") or "deepak@kryexlabs.com"
    return [a.strip().lower() for a in raw.split(",") if a.strip()]


def record_incident(con, cat: dict, code: str, title: str, detail: str = "", user_id: str | None = None,
                    notify_after: int = 1) -> int | None:
    """Open (or bump) the incident for (connector, code). Staff get ONE email
    per incident, once it has happened `notify_after` times. Never raises."""
    try:
        rows = con.run(
            """insert into kryex.connector_incidents (connector_id, code, title, detail, affected_users)
               values (cast(:c as uuid), :code, :t, :d,
                       case when cast(:u as uuid) is null then '{}'::uuid[] else array[cast(:u as uuid)] end)
               on conflict (connector_id, code) where status = 'open' do update
                  set last_seen = now(), occurrences = kryex.connector_incidents.occurrences + 1,
                      detail = excluded.detail,
                      affected_users = case
                          when cast(:u as uuid) is null or cast(:u as uuid) = any(kryex.connector_incidents.affected_users)
                               or cardinality(kryex.connector_incidents.affected_users) >= 200
                          then kryex.connector_incidents.affected_users
                          else kryex.connector_incidents.affected_users || cast(:u as uuid) end
               returning id, occurrences, notified_at, cardinality(affected_users)""",
            c=cat["id"], code=code, t=title[:200], d=(detail or "")[:1000], u=user_id)
        iid, occ, notified, users = rows[0]
        if notified is None and occ >= notify_after:
            con.run("update kryex.connector_incidents set notified_at = now() where id = :i", i=iid)
            _notify_staff(cat, iid, title, detail, occ, users)
        return iid
    except Exception as e:
        log.warning("connector incident not recorded (%s/%s): %s", cat.get("slug"), code, e)
        return None


def resolve_incidents(con, connector_id: str, codes: tuple, by: str = "system") -> int:
    try:
        rows = con.run("""update kryex.connector_incidents set status = 'resolved', resolved_at = now(), resolved_by = :b
                           where connector_id = cast(:c as uuid) and status = 'open' and code = any(:codes) returning id""",
                       c=connector_id, codes=list(codes), b=by)
        return len(rows)
    except Exception as e:
        log.warning("connector incidents not resolved: %s", e)
        return 0


def _notify_staff(cat: dict, iid: int, title: str, detail: str, occurrences: int, users: int):
    try:
        from . import notify
        for addr in _alert_to():
            notify.send_async("connector_incident", addr,
                              {"connector": cat.get("name") or cat.get("slug"), "slug": cat.get("slug"),
                               "title": title, "detail": (detail or "")[:400], "occurrences": occurrences,
                               "users": users}, ref=f"connector-incident-{iid}")
    except Exception as e:
        log.warning("connector incident email skipped: %s", e)


# ── checks ────────────────────────────────────────────────────────────────
def _stored_registration_exists(con, issuer: str) -> bool:
    """A registration row exists for this sign-in server (readable or not)."""
    try:
        return bool(con.run("select 1 from kryex.oauth_dcr_clients where issuer = :i", i=issuer))
    except Exception:
        return False


def _step(name: str, ok: bool, detail: str, fix: str = "") -> dict:
    return {"step": name, "ok": bool(ok), "detail": detail, "fix": fix}


def check_connector(con, cat: dict, provider_apps: set, token: dict | None = None) -> dict:
    """Reachability + sign-in setup; with `token` ({access_token, token_type})
    also a real session, tools/list and one argument-free READ tool -- what
    "Test connection" runs with the platform admin's own connection."""
    steps = []
    status, _www = mcp_oauth._probe(cat["endpoint"]) if not mcp_client.check_endpoint(cat["endpoint"], False) else (None, "")
    if status is None:
        steps.append(_step("Server reachable", False, "Couldn't reach the MCP server.", "Check the MCP server URL, or the provider may be down."))
    elif status == 404:
        steps.append(_step("Server reachable", False, "The server answered 404 — that address isn't an MCP endpoint (anymore).",
                           "Check the provider's docs for the current MCP URL."))
    elif status >= 500:
        steps.append(_step("Server reachable", False, f"The server answered HTTP {status}.", "Usually temporary on the provider's side."))
    else:
        steps.append(_step("Server reachable", True, f"Answered HTTP {status}" + (" (sign-in required)" if status == 401 else "")))

    kind = cat.get("auth_kind") or "provider"
    conf = cat.get("oauth_config") or {}
    if kind == "provider":
        ok = cat["provider"] in provider_apps
        steps.append(_step("Sign-in set up", ok, f"Kryex's {cat['provider']} app is {'configured' if ok else 'missing'}.",
                           "" if ok else "Add it on the OAuth Apps page."))
    elif kind == "custom":
        ok = bool(conf.get("authorize_url") and conf.get("token_url") and cat.get("oauth_client_id"))
        steps.append(_step("Sign-in set up", ok, "Custom provider URLs and client are set." if ok else "Custom sign-in is incomplete.",
                           "" if ok else "Fill in the authorize URL, token URL and client ID."))
    else:
        d = mcp_oauth.discover(cat["endpoint"])
        if not d["ok"]:
            steps.append(_step("Sign-in found", False, d["error"], "The server may have changed how it signs people in."))
        else:
            new_issuer = d["config"]["issuer"]
            if conf.get("issuer") and new_issuer != conf.get("issuer"):
                steps.append(_step("Sign-in found", False, f"The server now signs in through {new_issuer} (was {conf.get('issuer')}).",
                                   "Open the connector and save it again so Kryex registers with the new sign-in server."))
            else:
                steps.append(_step("Sign-in found", True, f"Signs in through {new_issuer}."))
            issuer = conf.get("issuer") or new_issuer
            registered = bool(cat.get("oauth_client_id")) or bool(mcp_oauth.get_client(con, issuer))
            if not registered and (conf.get("registration_endpoint") or d["config"].get("registration_endpoint")) \
                    and not _stored_registration_exists(con, issuer):
                # Nothing stored and the server lets apps register themselves: register now instead of
                # waiting for someone to re-save the connector (a lost registration used to leave a
                # connector unusable until then).
                try:
                    reg = mcp_oauth.ensure_client(con, {**d["config"], **{k: v for k, v in conf.items() if v}})
                    registered = bool(reg.get("ok"))
                except Exception as e:
                    log.warning("connector %s: automatic registration failed: %s", cat.get("slug"), e)
            unreadable = False
            if not registered:
                # A stored registration this server can't open is a server
                # configuration problem (a different master key or redirect
                # base on this instance), not a missing registration.
                try:
                    unreadable = bool(con.run("select 1 from kryex.oauth_dcr_clients where issuer = :i", i=issuer))
                except Exception:
                    unreadable = False
            if unreadable:
                steps.append(_step("Kryex registered", False,
                                   "Kryex is registered, but " + (f"this server ({_instance()})" if _instance() != "this server" else "this server")
                                   + " can't read the registration.",
                                   "Make KRYEX_MASTER_KEY_B64 and OAUTH_REDIRECT_BASE_URL the same on every server "
                                   "that runs Kryex. Don't save the connector again."))
            else:
                steps.append(_step("Kryex registered", registered,
                                   "Using the entered client." if cat.get("oauth_client_id") else
                                   ("Kryex is registered with the sign-in server." if registered else "Kryex isn't registered yet."),
                                   "" if registered else "Save the connector to register Kryex."))

    if token:
        hdr = {"Authorization": f"{oauth_broker.auth_scheme(token.get('token_type'))} {token['access_token']}"}
        init = mcp_client.initialize(cat["endpoint"], hdr)
        if not init["ok"]:
            k = classify(init["error"])
            steps.append(_step("Your sign-in accepted", False, _short(init["error"]),
                               "Reconnect in Kryex Code." if k == "auth" else advice(k, cat["name"], init["error"])))
        else:
            steps.append(_step("Your sign-in accepted", True, "The server accepted your connection."))
            lt = mcp_client.list_tools(cat["endpoint"], hdr, init.get("session_id"))
            if not lt["ok"]:
                steps.append(_step("Tools listed", False, _short(lt["error"])))
            else:
                tools = lt["tools"]
                steps.append(_step("Tools listed", True, f"{len(tools)} tools."))
                known = {t.get("name"): t.get("op_class") for t in cat.get("tools") or []}
                probe = next((t for t in tools if known.get(t.get("name")) == "read"
                              and not ((t.get("inputSchema") or {}).get("required"))), None)
                if probe:
                    out = mcp_client.call_tool(cat["endpoint"], hdr, init.get("session_id"), probe["name"], {})
                    if out["ok"] and not out.get("is_error"):
                        steps.append(_step("A real call works", True, f"Ran {probe['name']} successfully."))
                    else:
                        err = out.get("error") or json.dumps(out.get("content"))[:300]
                        k = classify(err)
                        steps.append(_step("A real call works", False, f"{probe['name']}: {_short(err)}",
                                           advice(k, cat["name"], err) if k != "other" else ""))
                else:
                    steps.append(_step("A real call works", True, "Skipped — no read tool runs without arguments."))
    ok = all(s["ok"] for s in steps)
    return {"ok": ok, "checked_at": int(time.time()), "steps": steps,
            "problems": [f"{s['step']}: {s['detail']}" for s in steps if not s["ok"]]}


def run_scheduled_checks(con, force: bool = False) -> int:
    """Check every published connector whose last check is older than
    CHECK_EVERY_S. Stores catalog.health; opens/resolves the
    'health_check_failed' incident. Returns how many were checked."""
    from . import connectors as cx
    cats = [cx._catalog_dict(r) for r in con.run(
        f"select {cx._CATALOG_COLS} from kryex.connector_catalog where status = 'published'")]
    apps = {r[0] for r in con.run("select provider from kryex.oauth_platform_apps")}
    n = 0
    for c in cats:
        h = c.get("health") or {}
        if not force and h.get("checked_at") and time.time() - float(h["checked_at"]) < CHECK_EVERY_S:
            continue
        res = check_connector(con, c, apps)
        con.run("update kryex.connector_catalog set health = cast(:h as jsonb) where id = cast(:c as uuid)",
                h=json.dumps(res), c=c["id"])
        if res["ok"]:
            resolve_incidents(con, c["id"], ("health_check_failed",))
        else:
            record_incident(con, c, "health_check_failed", f"{c['name']}: automatic check failed",
                            "; ".join(res["problems"]) + f" (reported by {_instance()})")
        n += 1
    return n


# ── background scheduler ──────────────────────────────────────────────────
_started = False


def _instance() -> str:
    """Which deployment is speaking, for incident details (Railway sets these)."""
    return _deploy_env.instance_name()


def _enabled() -> bool:
    flag = os.environ.get("KRYEX_CONNECTOR_HEALTH")
    if flag is not None:
        return flag == "1"
    return _deploy_env.on_server()


def tick():
    """One round of the due checks, one worker at a time. Returns how many connectors were checked, or a
    reason it didn't run. Called by the loop below, or by Cloud Scheduler (app/background.py)."""
    if not _enabled():
        return "disabled"
    from .main import db
    with db() as con:
        if not con.run("select pg_try_advisory_lock(hashtext('kryex-connector-health'))")[0][0]:
            return "busy"
        try:
            n = run_scheduled_checks(con)
            if n:
                log.info("connector health: checked %s connector(s)", n)
            return n
        finally:
            con.run("select pg_advisory_unlock(hashtext('kryex-connector-health'))")


def _loop():
    time.sleep(90)       # let the service finish starting
    while True:
        try:
            tick()
        except Exception as e:
            log.warning("connector health check skipped: %s", e)
        time.sleep(_TICK_S)


def start():
    """FastAPI startup hook. Off unless on the real server (deploy_env.on_server) or KRYEX_CONNECTOR_HEALTH=1."""
    global _started
    from . import background as _bg
    if _started or not _enabled() or not _bg.threads_mode():     # cloud mode: Cloud Scheduler calls tick()
        return
    _started = True
    threading.Thread(target=_loop, daemon=True, name="kryex-connector-health").start()
