"""Data sources reached over an HTTPS API with an organization credential,
registered on the Connections page like any database.

  databricks  SQL through the Statement Execution API. The org signs in as a
              service principal (OAuth machine-to-machine: client id + secret,
              exchanged for short-lived tokens) or with an access token. Same
              governed 'query' tool, SQL classifier and operation rules as
              Postgres/MySQL.
  datadog     Named tools (search logs, query metrics, monitors, ...) run with
              the org's service-account API + application key. Each tool has a
              fixed read/write class and its own org-wide policy.

Secrets (client_secret, token, api_key, app_key) are write-only exactly like a
database password: never returned to the console (see org_api._safe_creds).
Every function here returns a result dict and never raises.
"""
import hashlib
import json
import re
import threading
import time

import requests

DATABRICKS = "databricks"
DATADOG = "datadog"

_TIMEOUT = 30
_RESPONSE_CAP = 200_000      # bytes of tool output handed to the agent

# oauth_m2m   the org signs in as a service principal (client credentials)
# pat         an access token
# user_oauth  each person signs in with their own account through the org's
#             OAuth app (client id + secret); see app/connection_signin.py
DATABRICKS_AUTH_METHODS = ("oauth_m2m", "pat", "user_oauth")
_HOST_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")
_WAREHOUSE_RE = re.compile(r"^[A-Za-z0-9]{6,64}$")

DATADOG_SITES = ("datadoghq.com", "us3.datadoghq.com", "us5.datadoghq.com",
                 "datadoghq.eu", "ap1.datadoghq.com", "ap2.datadoghq.com", "ddog-gov.com")

SAFE_FIELDS = {
    DATABRICKS: ("host", "warehouse_id", "catalog", "schema", "auth_method", "client_id"),
    DATADOG: ("site", "auth_method"),
}
SECRET_FIELDS = {
    DATABRICKS: ("client_secret", "token"),
    DATADOG: ("api_key", "app_key"),
}


def is_api_source(ctype: str) -> bool:
    return ctype in (DATABRICKS, DATADOG)


# ── validation ───────────────────────────────────────────────────────────────
def normalize_databricks_host(raw: str) -> str:
    h = (raw or "").strip().lower()
    h = re.sub(r"^https?://", "", h).split("/", 1)[0]
    return h


def validate(ctype: str, creds: dict) -> str:
    """Normalizes `creds` in place. Returns '' when valid, else the problem."""
    if ctype == DATABRICKS:
        creds["host"] = normalize_databricks_host(creds.get("host", ""))
        if not _HOST_RE.match(creds["host"]):
            return "credentials.host must be the workspace host, e.g. dbc-1234abcd-5678.cloud.databricks.com"
        wid = str(creds.get("warehouse_id") or "").strip()
        m = re.search(r"/warehouses/([A-Za-z0-9]+)", wid)     # an HTTP path pasted whole
        if m:
            wid = m.group(1)
        if not _WAREHOUSE_RE.match(wid):
            return "credentials.warehouse_id required: the SQL warehouse ID (or its HTTP path)"
        creds["warehouse_id"] = wid
        for k in ("catalog", "schema"):
            v = str(creds.get(k) or "").strip()
            if v and not re.match(r"^[A-Za-z0-9_`.-]{1,255}$", v):
                return f"credentials.{k} is not a valid name"
            creds[k] = v
        method = creds.get("auth_method") or "oauth_m2m"
        if method not in DATABRICKS_AUTH_METHODS:
            return "credentials.auth_method must be oauth_m2m, pat or user_oauth"
        creds["auth_method"] = method
        if method in ("oauth_m2m", "user_oauth"):
            if not creds.get("client_id") or not creds.get("client_secret"):
                return ("credentials.client_id and credentials.client_secret required"
                        + (" (the OAuth app people sign in through)" if method == "user_oauth" else " for organization sign-in"))
            creds.pop("token", None)
        else:
            if not creds.get("token"):
                return "credentials.token required"
            creds.pop("client_id", None)
            creds.pop("client_secret", None)
        return ""
    if ctype == DATADOG:
        site = (creds.get("site") or "datadoghq.com").strip().lower()
        if site not in DATADOG_SITES:
            return f"credentials.site must be one of {', '.join(DATADOG_SITES)}"
        creds["site"] = site
        method = creds.get("auth_method") or "org_keys"
        if method not in ("org_keys", "per_person"):
            return "credentials.auth_method must be org_keys or per_person"
        if method == "per_person":
            # Each person uses their own API + application key (Settings > Connectors).
            creds.pop("api_key", None)
            creds.pop("app_key", None)
            return ""
        creds.pop("auth_method", None)
        if not creds.get("api_key") or not creds.get("app_key"):
            return "credentials.api_key and credentials.app_key required"
        return ""
    return f"unsupported type '{ctype}'"


# ── Databricks ───────────────────────────────────────────────────────────────
_TOKENS: dict = {}            # (host, client_id, secret fingerprint) -> (token, expires_at)
_TOKENS_LOCK = threading.Lock()


def _databricks_token(creds: dict) -> tuple[str, str]:
    """(token, error). Org sign-in tokens are cached until a minute before expiry."""
    if creds.get("auth_method") == "pat":
        return creds.get("token") or "", "" if creds.get("token") else "no access token stored"
    host, cid, sec = creds.get("host", ""), creds.get("client_id", ""), creds.get("client_secret", "")
    key = (host, cid, hashlib.sha256(sec.encode("utf-8")).hexdigest())
    with _TOKENS_LOCK:
        hit = _TOKENS.get(key)
        if hit and hit[1] > time.time() + 60:
            return hit[0], ""
    try:
        r = requests.post(f"https://{host}/oidc/v1/token", auth=(cid, sec),
                          data={"grant_type": "client_credentials", "scope": "all-apis"},
                          timeout=_TIMEOUT)
    except Exception as e:
        return "", f"could not reach {host}: {type(e).__name__}"
    if r.status_code != 200:
        detail = ""
        try:
            detail = r.json().get("error_description") or r.json().get("error") or ""
        except Exception:
            pass
        return "", f"organization sign-in failed (HTTP {r.status_code}){': ' + detail if detail else ''}"
    try:
        body = r.json()
        tok, ttl = body["access_token"], int(body.get("expires_in") or 3600)
    except Exception:
        return "", "organization sign-in returned no access token"
    with _TOKENS_LOCK:
        _TOKENS[key] = (tok, time.time() + ttl)
    return tok, ""


def databricks_execute(creds: dict, sql: str, row_cap: int = 200) -> dict:
    """Same result shape as policy.db_execute."""
    tok, err = _databricks_token(creds)
    if err:
        return {"ok": False, "error": err}
    body = {"statement": sql, "warehouse_id": creds.get("warehouse_id"),
            "wait_timeout": "30s", "on_wait_timeout": "CANCEL",
            "disposition": "INLINE", "format": "JSON_ARRAY", "row_limit": row_cap + 1}
    if creds.get("catalog"):
        body["catalog"] = creds["catalog"]
    if creds.get("schema"):
        body["schema"] = creds["schema"]
    try:
        r = requests.post(f"https://{creds.get('host')}/api/2.0/sql/statements/",
                          headers={"Authorization": f"Bearer {tok}"}, json=body, timeout=_TIMEOUT + 15)
    except Exception as e:
        return {"ok": False, "error": f"could not reach Databricks: {type(e).__name__}"}
    try:
        data = r.json()
    except Exception:
        data = {}
    if r.status_code != 200:
        msg = data.get("message") or data.get("error_code") or r.text[:200]
        return {"ok": False, "error": f"Databricks HTTP {r.status_code}: {msg}"[:500]}
    status = data.get("status") or {}
    state = status.get("state")
    if state != "SUCCEEDED":
        msg = (status.get("error") or {}).get("message") or f"statement {str(state or 'unknown').lower()}"
        if state in ("PENDING", "RUNNING", "CANCELED") and not status.get("error"):
            msg = "the SQL warehouse did not finish within 30 seconds (it may be starting up); try again"
        return {"ok": False, "error": str(msg)[:500]}
    cols = [c.get("name") for c in ((data.get("manifest") or {}).get("schema") or {}).get("columns") or []]
    rows = (data.get("result") or {}).get("data_array") or []
    out = [[None if v is None else str(v) for v in row] for row in rows[:row_cap]]
    total = (data.get("manifest") or {}).get("total_row_count")
    return {"ok": True, "columns": cols, "rows": out,
            "row_count": total if isinstance(total, int) else len(rows),
            "truncated": len(rows) > row_cap}


# ── Datadog ──────────────────────────────────────────────────────────────────
def _obj(props: dict, required=()) -> dict:
    s = {"type": "object", "properties": props}
    if required:
        s["required"] = list(required)
    return s


_S = {"type": "string"}
_I = {"type": "integer"}

# name, description, op_class, input schema
DATADOG_TOOL_DEFS = [
    ("search_logs", "Search logs with Datadog query syntax (e.g. 'service:api status:error'). "
                    "Time range accepts 'now-15m', 'now-1h' or ISO timestamps.", "read",
     _obj({"query": _S, "from": _S, "to": _S, "limit": _I}, ("query",))),
    ("query_metrics", "Query a metric timeseries (e.g. 'avg:system.cpu.user{env:prod}'). "
                      "from/to are UNIX seconds; default the last hour.", "read",
     _obj({"query": _S, "from": _I, "to": _I}, ("query",))),
    ("list_monitors", "List monitors, optionally filtered by name or tags.", "read",
     _obj({"name": _S, "tags": _S, "page_size": _I})),
    ("get_monitor", "Get one monitor, with its current state.", "read",
     _obj({"monitor_id": _I}, ("monitor_id",))),
    ("list_dashboards", "List dashboards (title, id, url).", "read", _obj({})),
    ("list_hosts", "List infrastructure hosts, optionally filtered.", "read",
     _obj({"filter": _S, "count": _I})),
    ("list_events", "List events in a time window (UNIX seconds; default the last hour).", "read",
     _obj({"start": _I, "end": _I, "tags": _S})),
    ("create_event", "Post an event to the event stream (e.g. a deploy marker).", "write",
     _obj({"title": _S, "text": _S, "tags": {"type": "array", "items": _S},
           "alert_type": {"type": "string", "enum": ["info", "warning", "error", "success"]}},
          ("title", "text"))),
    ("schedule_downtime", "Silence one monitor's notifications until a given time (scheduled downtime).", "write",
     _obj({"monitor_id": _I, "scope": _S, "end": _S, "message": _S}, ("monitor_id", "end"))),
]
DATADOG_TOOLS = {t[0]: t for t in DATADOG_TOOL_DEFS}


def _dd(creds: dict, method: str, path: str, **kw):
    base = f"https://api.{creds.get('site') or 'datadoghq.com'}"
    headers = {"DD-API-KEY": creds.get("api_key") or "", "DD-APPLICATION-KEY": creds.get("app_key") or "",
               "Accept": "application/json"}
    return requests.request(method, base + path, headers=headers, timeout=_TIMEOUT, **kw)


def _dd_error(r) -> str:
    try:
        errs = r.json().get("errors")
        if errs:
            return "; ".join(str(e if isinstance(e, str) else e.get("detail") or e) for e in errs)[:300]
    except Exception:
        pass
    return r.text[:300]


def datadog_test(creds: dict) -> dict:
    t0 = time.time()
    try:
        r = _dd(creds, "GET", "/api/v1/validate")
        if r.status_code != 200:
            return {"ok": False, "error": f"API key rejected (HTTP {r.status_code})",
                    "latency_ms": int((time.time() - t0) * 1000)}
        r = _dd(creds, "GET", "/api/v1/monitor", params={"page": 0, "page_size": 1})
    except Exception as e:
        return {"ok": False, "error": f"could not reach Datadog: {type(e).__name__}"}
    ms = int((time.time() - t0) * 1000)
    if r.status_code in (401, 403):
        return {"ok": False, "error": f"application key rejected (HTTP {r.status_code}): {_dd_error(r)}",
                "latency_ms": ms}
    if r.status_code >= 400:
        return {"ok": False, "error": f"Datadog HTTP {r.status_code}: {_dd_error(r)}", "latency_ms": ms}
    return {"ok": True, "latency_ms": ms}


def datadog_call(creds: dict, tool: str, args: dict) -> dict:
    """{ok, content, is_error, truncated} (the MCP result shape the desktop
    already renders) or {ok: False, error}."""
    a = args or {}
    now = int(time.time())
    try:
        if tool == "search_logs":
            r = _dd(creds, "POST", "/api/v2/logs/events/search", json={
                "filter": {"query": str(a.get("query") or "*"), "from": str(a.get("from") or "now-15m"),
                           "to": str(a.get("to") or "now")},
                "page": {"limit": max(1, min(int(a.get("limit") or 50), 200))}, "sort": "-timestamp"})
        elif tool == "query_metrics":
            r = _dd(creds, "GET", "/api/v1/query", params={
                "query": str(a.get("query") or ""), "from": int(a.get("from") or now - 3600),
                "to": int(a.get("to") or now)})
        elif tool == "list_monitors":
            p = {"page": 0, "page_size": max(1, min(int(a.get("page_size") or 50), 200))}
            if a.get("name"):
                p["name"] = str(a["name"])
            if a.get("tags"):
                p["monitor_tags"] = str(a["tags"])
            r = _dd(creds, "GET", "/api/v1/monitor", params=p)
        elif tool == "get_monitor":
            r = _dd(creds, "GET", f"/api/v1/monitor/{int(a.get('monitor_id'))}")
        elif tool == "list_dashboards":
            r = _dd(creds, "GET", "/api/v1/dashboard")
        elif tool == "list_hosts":
            p = {"count": max(1, min(int(a.get("count") or 100), 1000))}
            if a.get("filter"):
                p["filter"] = str(a["filter"])
            r = _dd(creds, "GET", "/api/v1/hosts", params=p)
        elif tool == "list_events":
            p = {"start": int(a.get("start") or now - 3600), "end": int(a.get("end") or now)}
            if a.get("tags"):
                p["tags"] = str(a["tags"])
            r = _dd(creds, "GET", "/api/v1/events", params=p)
        elif tool == "create_event":
            body = {"title": str(a.get("title") or "")[:500], "text": str(a.get("text") or "")[:4000],
                    "alert_type": a.get("alert_type") if a.get("alert_type") in ("info", "warning", "error", "success") else "info"}
            if isinstance(a.get("tags"), list):
                body["tags"] = [str(t) for t in a["tags"]][:50]
            r = _dd(creds, "POST", "/api/v1/events", json=body)
        elif tool == "schedule_downtime":
            attrs = {"scope": str(a.get("scope") or "*"),
                     "monitor_identifier": {"monitor_id": int(a.get("monitor_id"))},
                     "schedule": {"end": str(a.get("end"))}}
            if a.get("message"):
                attrs["message"] = str(a["message"])[:2000]
            r = _dd(creds, "POST", "/api/v2/downtime", json={"data": {"type": "downtime", "attributes": attrs}})
        else:
            return {"ok": False, "error": f"unknown Datadog tool '{tool}'"}
    except (TypeError, ValueError) as e:
        return {"ok": False, "error": f"bad arguments for {tool}: {e}"}
    except Exception as e:
        return {"ok": False, "error": f"could not reach Datadog: {type(e).__name__}"}
    if r.status_code >= 400:
        hint = " (the application key may lack the scope this tool needs)" if r.status_code == 403 else ""
        return {"ok": True, "is_error": True, "truncated": False,
                "content": [{"type": "text", "text": f"Datadog HTTP {r.status_code}: {_dd_error(r)}{hint}"}]}
    text = r.text if r.text else "{}"
    truncated = len(text.encode("utf-8")) > _RESPONSE_CAP
    if truncated:
        text = text.encode("utf-8")[:_RESPONSE_CAP].decode("utf-8", "ignore")
    return {"ok": True, "is_error": False, "truncated": truncated,
            "content": [{"type": "text", "text": text}]}


def _databricks_signin_test(creds: dict) -> dict:
    """Each person signs in later, so there is no token to run SQL with yet:
    check the workspace's sign-in endpoint answers, and that the OAuth app's
    client id + secret are accepted (a refused client fails with invalid_client)."""
    t0 = time.time()
    host = creds.get("host")
    try:
        r = requests.get(f"https://{host}/oidc/.well-known/oauth-authorization-server", timeout=_TIMEOUT)
        if r.status_code != 200:
            return {"ok": False, "error": f"the workspace's sign-in endpoint answered HTTP {r.status_code}"}
        r = requests.post(f"https://{host}/oidc/v1/token", auth=(creds.get("client_id", ""), creds.get("client_secret", "")),
                          data={"grant_type": "authorization_code", "code": "kryex-check", "redirect_uri": "https://invalid.example"},
                          timeout=_TIMEOUT)
    except Exception as e:
        return {"ok": False, "error": f"could not reach {host}: {type(e).__name__}"}
    ms = int((time.time() - t0) * 1000)
    err = ""
    try:
        err = (r.json() or {}).get("error") or ""
    except Exception:
        pass
    if err in ("invalid_client", "unauthorized_client"):
        return {"ok": False, "error": "the workspace doesn't accept this OAuth app's client ID and secret", "latency_ms": ms}
    return {"ok": True, "latency_ms": ms, "note": "Workspace reachable and OAuth app accepted. Each person signs in on first use."}


def test(ctype: str, creds: dict) -> dict:
    if ctype == DATABRICKS and creds.get("auth_method") == "user_oauth":
        return _databricks_signin_test(creds)
    if ctype == DATABRICKS:
        t0 = time.time()
        r = databricks_execute(creds, "select 1", row_cap=1)
        ms = int((time.time() - t0) * 1000)
        return {"ok": True, "latency_ms": ms} if r.get("ok") else {"ok": False, "error": r.get("error"), "latency_ms": ms}
    if ctype == DATADOG and creds.get("auth_method") == "per_person":
        # No keys of its own: check the site answers (a request without keys is refused, which proves it's there).
        t0 = time.time()
        try:
            r = requests.get(f"https://api.{creds.get('site') or 'datadoghq.com'}/api/v1/validate", timeout=_TIMEOUT)
        except Exception as e:
            return {"ok": False, "error": f"could not reach Datadog: {type(e).__name__}"}
        if r.status_code not in (200, 401, 403):
            return {"ok": False, "error": f"Datadog answered HTTP {r.status_code}"}
        return {"ok": True, "latency_ms": int((time.time() - t0) * 1000),
                "note": "Datadog reachable. Each person signs in with their own API and application key."}
    if ctype == DATADOG:
        return datadog_test(creds)
    return {"ok": False, "error": f"unsupported type '{ctype}'"}


def tool_schema_json(schema: dict) -> str:
    return json.dumps(schema)
