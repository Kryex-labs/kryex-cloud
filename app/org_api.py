"""
Control-plane API for org structure, connection registry, grants, and
approvals (Architecture Spec v1.0 §3.1, §5, §6). Mounted under /admin/*
next to admin_api.py — same X-Admin-Token auth, same pg8000 patterns.

Everything here is ADDITIVE: no existing endpoint changes. Every mutation
writes an audit event and bumps affected users' manifest versions so live
agent sessions pick the change up on their next turn.

Vertical-slice scope: connection type 'postgres' is built in (Kryex itself
is the MCP-equivalent server: one 'query' tool, per-call SQL classification).
Generic MCP endpoints reuse the exact same tables when the introspector
lands — that's why tool rows exist even for the builtin type.
"""
import hashlib
import json
import uuid
from concurrent.futures import ThreadPoolExecutor

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .admin_api import (admin_auth, get_current_admin_email, _caller_org, _assert_user_in_org,
                        _issue_invite_link, _send_invite_email)
from .main import db
from . import policy, tenancy, notify, crypto_vault, mcp_client, tool_classifier, oauth_broker
from . import data_sources

router = APIRouter(prefix="/admin")

DEFAULT_ORG = policy.DEFAULT_ORG
ROOT_SCOPE = "00000000-0000-0000-0000-000000000002"   # only valid for DEFAULT_ORG -- see _caller_root_scope


def _caller_root_scope(con, org_id: str) -> str:
    """The root scope ('org'-kind, no parent) that belongs to `org_id`.

    ROOT_SCOPE above is a single hardcoded uuid seeded for the one
    original org (migration 006) -- fine when only one org existed, wrong
    the moment a second one does: every org created via app/tenancy.py's
    create_org_and_admin gets its OWN root scope row, and grants/scopes
    created under that org must attach to THAT scope, not the first org's.
    Falls back to the legacy hardcoded constant only for DEFAULT_ORG
    itself, so the original org's existing grants/scopes are unaffected."""
    if org_id == DEFAULT_ORG:
        return ROOT_SCOPE
    row = con.run(
        """select id from kryex.scopes
            where org_id = cast(:o as uuid) and kind = 'org'
            order by created_at limit 1""", o=org_id)
    if not row:
        raise HTTPException(500, "organization has no root scope")
    return str(row[0][0])


# ── Connections ──────────────────────────────────────────────────────────────
class ConnBody(BaseModel):
    type: str                    # any of policy.SUPPORTED_DB_TYPES
    name: str
    description: str = ""
    credentials: dict = {}       # {host, port, database, user, password}
    endpoint: str = ""


BROWSER_CONN_TYPE = "browser_mcp"


def _validate_conn_input(ctype: str, credentials: dict):
    if ctype not in policy.DB_FAMILIES:
        raise HTTPException(
            400, f"unsupported type '{ctype}' — supported: "
                 f"{', '.join(policy.SUPPORTED_DB_TYPES)} (MSSQL/Oracle coming soon)")
    method = credentials.get("auth_method") or "shared"
    if method not in ("shared", "per_person"):
        raise HTTPException(400, "credentials.auth_method must be shared or per_person")
    if method == "per_person":
        # Each person signs in with their own database login: only the
        # server address is the organization's.
        for k in ("host", "database"):
            if not credentials.get(k):
                raise HTTPException(400, f"credentials.{k} required")
        credentials.pop("user", None)
        credentials.pop("password", None)
        credentials.setdefault("port", policy._default_port(ctype))
        return
    credentials.pop("auth_method", None)
    for k in ("host", "database", "user", "password"):
        if not credentials.get(k):
            raise HTTPException(400, f"credentials.{k} required")
    credentials.setdefault("port", policy._default_port(ctype))


def _db_test(ctype: str, creds: dict) -> dict:
    """The live test for a database. Each-person-signs-in has no login of its
    own, so it checks the server answers on its port (the person's login is
    tested when they sign in)."""
    if creds.get("auth_method") != "per_person":
        return policy.db_test(ctype, creds)
    import socket
    import time as _t
    host, port = creds.get("host"), int(creds.get("port") or policy._default_port(ctype))
    t0 = _t.time()
    try:
        with socket.create_connection((host, port), timeout=8):
            pass
    except Exception as e:
        return {"ok": False, "error": f"can't reach {host}:{port} ({type(e).__name__})"}
    return {"ok": True, "latency_ms": int((_t.time() - t0) * 1000),
            "note": "Server reachable. Each person signs in with their own database login."}


def _validate_browser_conn_input(credentials: dict):
    """Browser connections carry a domain policy instead of DB creds — see
    policy.browser_domain_check's docstring for the exact shape. There's no
    live connectivity to prove here (unlike a DB host:port), so this is
    pure shape validation, mutating `credentials` in place to fill in
    defaults the same way _validate_conn_input does for `port`."""
    mode = credentials.get("domain_mode", "full")
    if mode not in policy.BROWSER_DOMAIN_MODES:
        raise HTTPException(
            400, f"domain_mode must be one of "
                 f"{', '.join(policy.BROWSER_DOMAIN_MODES)}")
    domains = credentials.get("domains") or []
    if not isinstance(domains, list) or not all(isinstance(d, str) for d in domains):
        raise HTTPException(400, "domains must be a list of strings")
    if mode == "allowlist" and not domains:
        raise HTTPException(400, "allowlist mode requires at least one domain")
    credentials["domains"] = domains
    credentials.setdefault("allow_localhost", True)


_WEB_RESEARCH_SEARCH_BACKENDS = ("ddgs", "searxng", "custom")
_WEB_RESEARCH_ENGINES = ("duckduckgo", "google", "bing")


def _validate_web_research_conn_input(credentials: dict):
    """Same domain-policy shape as _validate_browser_conn_input (reused,
    not reinvented — see GOVERNED-WEB-RESEARCH.md §2), PLUS a search-backend
    config: which SearchProvider the desktop app should build for this
    connection. See web_research.py's provider_from_credentials() for the
    exact shape this must match — kept in sync deliberately, not
    independently designed on each side."""
    mode = credentials.get("domain_mode", "full")
    if mode not in policy.BROWSER_DOMAIN_MODES:
        raise HTTPException(
            400, f"domain_mode must be one of "
                 f"{', '.join(policy.BROWSER_DOMAIN_MODES)}")
    domains = credentials.get("domains") or []
    if not isinstance(domains, list) or not all(isinstance(d, str) for d in domains):
        raise HTTPException(400, "domains must be a list of strings")
    if mode == "allowlist" and not domains:
        raise HTTPException(400, "allowlist mode requires at least one domain")
    credentials["domains"] = domains
    credentials.setdefault("allow_localhost", True)

    backend = credentials.get("search_backend", "ddgs")
    if backend not in _WEB_RESEARCH_SEARCH_BACKENDS:
        raise HTTPException(
            400, f"search_backend must be one of "
                 f"{', '.join(_WEB_RESEARCH_SEARCH_BACKENDS)}")
    credentials["search_backend"] = backend
    if backend == "ddgs":
        engines = credentials.get("engines") or ["duckduckgo"]
        if not isinstance(engines, list) or not all(e in _WEB_RESEARCH_ENGINES for e in engines):
            raise HTTPException(
                400, f"engines must be a list drawn from "
                     f"{', '.join(_WEB_RESEARCH_ENGINES)}")
        credentials["engines"] = engines
    elif backend == "searxng":
        if not credentials.get("searxng_url"):
            raise HTTPException(400, "searxng_url is required for search_backend=searxng")
    elif backend == "custom":
        if not credentials.get("endpoint_url"):
            raise HTTPException(400, "endpoint_url is required for search_backend=custom")
        # auth_header is optional — an internal endpoint may not need one


def _validate_api_source(ctype: str, credentials: dict):
    """Databricks / Datadog: shape (data_sources.validate, which normalizes in
    place) plus, for an admin-entered workspace host, the same SSRF guard web
    research uses -- the server dials it, so it must be a public address."""
    err = data_sources.validate(ctype, credentials)
    if err:
        raise HTTPException(400, err)
    if ctype == data_sources.DATABRICKS:
        chk = policy.ssrf_check("https://" + credentials["host"])
        if not chk["allowed"]:
            raise HTTPException(400, f"credentials.host: {chk['reason']}")


def _insert_api_tools(con, cid: str, ctype: str):
    if ctype == data_sources.DATADOG:
        for name, descr, op_class, schema in data_sources.DATADOG_TOOL_DEFS:
            con.run(
                """insert into kryex.connection_tools
                       (connection_id, tool_name, description, schema_json, op_class, status)
                   values (cast(:cid as uuid), :tool, :descr, cast(:schema as jsonb), :op, 'active')
                   on conflict (connection_id, tool_name) do nothing""",
                cid=cid, tool=name, descr=descr, op=op_class, schema=json.dumps(schema))


class TestBody(BaseModel):
    type: str
    credentials: dict = {}
    id: str | None = None   # editing an existing connection: merge with its
                             # stored creds so a blank password still tests
                             # using the one already on file


# tool_name, description, op_class — mirrors the single 'query' tool a DB
# connection gets, except a browser connection's action set is fixed and
# known up front (unlike SQL, there's nothing to introspect), so every row
# is pre-classified rather than carrying 'unknown' for per-call classification.
BROWSER_TOOL_DEFS = [
    ("navigate", "Open a URL in the Browser pane, subject to this connection's domain policy.", "read"),
    ("read_page", "Get a text snapshot of the current page's interactive elements.", "read"),
    ("get_console", "Get recent browser console messages from the current page.", "read"),
    ("network_requests", "Get recent network requests made by the current page.", "read"),
    ("screenshot", "Capture a PNG screenshot of the current page.", "read"),
    ("list_tabs", "List every currently open browser tab.", "read"),
    ("click", "Click an element on the current page.", "write"),
    ("type", "Set the value of an input/textarea/select on the current page.", "write"),
    ("new_tab", "Open a new browser tab, optionally navigating it. Window/tab management, not page interaction — same tier as navigate.", "read"),
    ("switch_tab", "Make a different open tab the active one. Window/tab management, not page interaction.", "read"),
    ("close_tab", "Close an open browser tab. Window/tab management, not page interaction.", "read"),
    ("press_key", "Press a key (Enter, Escape, arrows...) on the current page.", "write"),
    ("hover", "Move the mouse over an element (hover menus, tooltips).", "write"),
    ("scroll", "Scroll the current page or a scrollable area.", "read"),
    ("set_viewport", "Make a tab behave like a phone, tablet or desktop (size, pixel density, touch, user agent).", "read"),
    ("responsive_check", "Check the current page across device sizes: layout report plus a screenshot per device.", "read"),
    ("history", "Go back, go forward or reload the current page.", "read"),
    ("wait_for", "Wait until text appears on, or disappears from, the current page.", "read"),
    ("inspect", "Inspect one element's size, position, attributes and computed styles.", "read"),
    ("list_devices", "List the device catalogue (phones, tablets, desktops with exact sizes).", "read"),
    ("annotate", "Draw arrows, boxes and labels on a screenshot of the current page (never on the site).", "read"),
    ("apply_style", "Preview CSS or text changes on the live page (a reload drops them).", "write"),
    ("clear_site_data", "Clear this browser's cookies and storage for the current site, then reload.", "write"),
]
# Keep in step with migrations/066_browser_tools_v2.sql and 067_browser_tools_v3.sql, which add these rows to
# browser connections made before.

WEB_RESEARCH_CONN_TYPE = "web_research"

# See for_ur_refrence/GOVERNED-WEB-RESEARCH.md for the full design. Reuses
# the exact same connection/grant/audit architecture as BROWSER_CONN_TYPE
# above — this is a second instantiation of that system, not a new one.
# Unlike the browser tool, web_research is read-only by nature (no
# click/type equivalent — see the doc's §2 reasoning for why an
# INTERACT-shaped capability is deliberately NOT invented here), so both
# rows are 'read'.
WEB_RESEARCH_TOOL_DEFS = [
    ("search", "Search the web for a query, subject to this connection's domain policy (applies to which result domains may then be fetched).", "read"),
    ("fetch", "Fetch and extract clean text from one specific URL, subject to this connection's domain policy and SSRF guard.", "read"),
]


@router.post("/connections/test")
def test_connection(body: TestBody, admin: dict = Depends(admin_auth)):
    """Live connectivity test WITHOUT saving anything — powers the 'Test
    connection' button in both the register wizard (full creds required)
    and the edit form (id given: merges onto the stored creds, so testing
    a host change doesn't also require re-typing the password).

    Browser connections have nothing to dial — a domain policy isn't a
    network endpoint — so this is shape-validation only, returning the same
    {"ok": true} shape a successful DB dial would, so the wizard's 'Test
    connection' button behaves identically regardless of type."""
    creds = dict(body.credentials)
    if body.id:
        with db() as con:
            oid = _caller_org(con, admin)
            # Scoped to the caller's org: another tenant's id must not test
            # (or reveal anything about) that tenant's stored credentials.
            row = con.run("""select credentials from kryex.connections
                              where id = cast(:id as uuid) and org_id = cast(:o as uuid)""",
                          id=body.id, o=oid)
            if not row:
                raise HTTPException(404, "connection not found")
            stored = crypto_vault.open_creds(con, oid, row[0][0] or {})
        creds = {**stored, **{k: v for k, v in creds.items() if v}}
    if body.type == BROWSER_CONN_TYPE:
        _validate_browser_conn_input(creds)
        return {"ok": True}
    if body.type == WEB_RESEARCH_CONN_TYPE:
        _validate_web_research_conn_input(creds)
        return {"ok": True}
    if data_sources.is_api_source(body.type):
        _validate_api_source(body.type, creds)
        return data_sources.test(body.type, creds)
    _validate_conn_input(body.type, creds)
    return _db_test(body.type, creds)


@router.post("/connections")
def create_connection(body: ConnBody, admin: dict = Depends(admin_auth)):
    is_browser = body.type == BROWSER_CONN_TYPE
    is_web_research = body.type == WEB_RESEARCH_CONN_TYPE
    is_api = data_sources.is_api_source(body.type)
    if is_browser:
        _validate_browser_conn_input(body.credentials)
    elif is_web_research:
        _validate_web_research_conn_input(body.credentials)
    elif is_api:
        _validate_api_source(body.type, body.credentials)
        t = data_sources.test(body.type, body.credentials)
        if not t.get("ok"):
            raise HTTPException(400, f"connection test failed: {t.get('error')}")
    else:
        _validate_conn_input(body.type, body.credentials)
        # Prove the connection works BEFORE registering — a dead connection
        # in the registry would surface to developers as confusing tool
        # failures. No equivalent live check exists for a domain policy.
        t = _db_test(body.type, body.credentials)
        if not t.get("ok"):
            raise HTTPException(400, f"connection test failed: {t.get('error')}")
    with db() as con:
        row = con.run(
            """insert into kryex.connections
                   (org_id, type, name, description, credentials,
                    last_introspected_at)
               values (cast(:org as uuid), :type, :name, :descr,
                       cast(:creds as jsonb), now())
               returning id""",
            org=(org := _caller_org(con, admin)), type=body.type, name=body.name,
            descr=body.description,
            # every secret field is stored encrypted (crypto_vault.seal_creds)
            creds=json.dumps(crypto_vault.seal_creds(con, org, body.credentials)))
        cid = str(row[0][0])
        if body.type == data_sources.DATADOG:
            _insert_api_tools(con, cid, body.type)
        elif is_browser or is_web_research:
            tool_defs = BROWSER_TOOL_DEFS if is_browser else WEB_RESEARCH_TOOL_DEFS
            for tool_name, descr, op_class in tool_defs:
                con.run(
                    """insert into kryex.connection_tools
                           (connection_id, tool_name, description,
                            schema_json, op_class, status)
                       values (cast(:cid as uuid), :tool, :descr,
                               cast(:schema as jsonb), :op_class, 'active')
                       on conflict (connection_id, tool_name) do nothing""",
                    cid=cid, tool=tool_name, descr=descr, op_class=op_class,
                    schema=json.dumps({"type": "object", "properties": {}}))
        else:
            # Builtin postgres exposes one tool. op_class 'unknown' =
            # "classified per call by the SQL classifier", and it starts
            # ACTIVE because the admin explicitly registered it (quarantine
            # is for upstream drift).
            con.run(
                """insert into kryex.connection_tools
                       (connection_id, tool_name, description, schema_json,
                        op_class, status)
                   values (cast(:cid as uuid), 'query',
                           'Run SQL against this database. Reads and writes are '
                           'authorized separately per your access level.',
                           cast(:schema as jsonb), 'unknown', 'active')
                   on conflict (connection_id, tool_name) do nothing""",
                cid=cid, schema=json.dumps({
                    "type": "object",
                    "properties": {"sql": {"type": "string",
                                           "description": "SQL to execute"}},
                    "required": ["sql"]}))
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connection.created",
                           {"connection_id": cid, "name": body.name,
                            "type": body.type})
    return {"ok": True, "id": cid}


_SAFE_CRED_FIELDS = ("host", "port", "database", "user", "auth_method")  # never 'password'
_SAFE_BROWSER_CRED_FIELDS = ("domain_mode", "domains", "allow_localhost")
# 'auth_header' deliberately excluded — for search_backend=custom this can
# carry a bearer token/API key for an internal endpoint, the same
# write-only-secret treatment 'password' gets above. Everything else about
# a web_research connection's config is safe to round-trip to the admin UI.
_SAFE_WEB_RESEARCH_CRED_FIELDS = ("domain_mode", "domains", "allow_localhost",
                                   "search_backend", "engines", "searxng_url", "endpoint_url")


def _safe_creds(ctype: str, creds: dict) -> dict:
    """Everything an admin needs to recognize/edit a connection EXCEPT a
    secret — host/port/database/user aren't sensitive the same way a
    password is, and hiding them made the Configuration tab useless for
    answering 'what is this actually pointed at'. password stays write-only
    forever: never selected, never returned, by any endpoint. A browser
    connection's domain policy has no secret at all — every field is safe
    to round-trip to the admin UI. A web_research connection's domain
    policy is the same, plus its search-backend config minus auth_header."""
    if ctype == BROWSER_CONN_TYPE:
        fields = _SAFE_BROWSER_CRED_FIELDS
    elif ctype == WEB_RESEARCH_CONN_TYPE:
        fields = _SAFE_WEB_RESEARCH_CRED_FIELDS
    elif data_sources.is_api_source(ctype):
        fields = data_sources.SAFE_FIELDS[ctype]
    else:
        fields = _SAFE_CRED_FIELDS
    return {k: creds.get(k) for k in fields}


@router.get("/connections")
def list_connections(admin: dict = Depends(admin_auth)):
    # LIVE GAP closed: this used to return every connection across every
    # org to any admin who called it -- the list itself would have leaked
    # other tenants' connection ids and names, which downstream mutating
    # endpoints (update/toggle) then trusted with no org check of their own.
    with db() as con:
        oid = _caller_org(con, admin)
        rows = con.run(
            """select c.id, c.name, c.description, c.type, c.status,
                      c.created_at, c.last_introspected_at, c.credentials,
                      (select count(*) from kryex.connection_tools t
                        where t.connection_id = c.id)                as tools,
                      (select count(*) from kryex.grants g
                        where g.revoked_at is null
                          and ((g.resource_kind = 'connection'
                                and g.resource_id = cast(c.id as text))
                            or (g.resource_kind = 'tool'
                                and g.resource_id in (
                                  select cast(ct.id as text) from kryex.connection_tools ct
                                   where ct.connection_id = c.id))))     as grants,
                      c.classifier_model_key,
                      c.auth_mode,
                      (select co.status from kryex.connection_oauth co
                        where co.connection_id = c.id)                as oauth_status,
                      c.rules,
                      c.everyone_capability
                 from kryex.connections c
                where c.org_id = cast(:org as uuid)
                order by c.name""", org=oid)
    # classifier_model_key is returned so the admin console's "Review in
    # canvas" entry point can prefill its model picker with the connection's
    # remembered model -- without it the picker started blank, and clicking
    # Re-classify sent model_key="" which /tools/reclassify persists, silently
    # erasing the model the admin had chosen at registration.
    return [{"id": str(r[0]), "name": r[1], "description": r[2],
             "type": r[3], "status": r[4], "created_at": str(r[5]),
             "last_introspected_at": str(r[6]) if r[6] else None,
             "credentials": _safe_creds(r[3], r[7] or {}),
             "tools": r[8], "grants": r[9],
             "classifier_model_key": r[10] or "",
             # OAuth servers: whether sign-in actually finished. A row is
             # created before the admin leaves for the provider's consent
             # screen, so a declined/abandoned sign-in leaves one behind --
             # the console shows it as "sign-in not finished" with Remove.
             "auth_mode": r[11] or "headers",
             "oauth_status": r[12],
             # Admin rules (operations / tables) -- the Connections page's Tools tab.
             "rules": r[13] or {},
             # "Everyone in the organization" access (migration 061); null = only those granted it.
             "everyone": r[14]} for r in rows]


class EveryoneBody(BaseModel):
    capability: str = "none"     # 'none' (only the people / groups granted it) | 'read' | 'write' | 'admin'


@router.post("/connections/{connection_id}/everyone")
def set_connection_everyone(connection_id: str, body: EveryoneBody, admin: dict = Depends(admin_auth)):
    """Give every member of the org (now and later) this capability on the connection, or turn that off. Resolved like a
    connection-level grant, so a person's own 'none' grant still blocks them. Everyone's app is pushed at once."""
    cap = (body.capability or "none").strip().lower()
    if cap not in ("none", "read", "write", "admin"):
        raise HTTPException(422, "capability must be none, read, write or admin")
    with db() as con:
        ctype, name = _org_connection(con, admin, connection_id)
        oid = _caller_org(con, admin)
        con.run("update kryex.connections set everyone_capability = :c where id = cast(:i as uuid)",
                c=None if cap == "none" else cap, i=connection_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connection.everyone",
                           {"connection_id": connection_id, "connection": name, "type": ctype, "capability": cap})
        members = [str(r[0]) for r in con.run("""select user_id from kryex.profiles
                                                          where coalesce(org_id, cast(:d as uuid)) = cast(:o as uuid)""",
                                                       o=oid, d=policy.DEFAULT_ORG)]
        policy.bump_manifests(con, members)
    return {"ok": True, "everyone": None if cap == "none" else cap, "members": len(members)}


class ConnUpdateBody(BaseModel):
    id: str
    name: str = ""               # empty = unchanged
    description: str | None = None
    credentials: dict | None = None   # merged with stored creds; tested before saving


@router.post("/connections/update")
def update_connection(body: ConnUpdateBody, admin: dict = Depends(admin_auth)):
    """Edit a registered connection in place. Credentials are always
    live-tested before they replace the stored ones — an admin can't
    accidentally brick a connection every developer is using.

    body.credentials only needs to carry the fields being CHANGED — a blank
    or omitted password means "keep the current one". This lets an admin
    fix e.g. a typo'd host without having to know/retype a secret they
    aren't rotating; whatever ends up merged is what actually gets tested,
    so a stale password still fails loudly rather than saving silently."""
    with db() as con:
        oid = _caller_org(con, admin)
        # LIVE GAP closed: this used to look the connection up by id alone,
        # with no check it belongs to the calling admin's own org -- any
        # admin who had (or guessed, or saw via the formerly-unfiltered
        # list_connections above) another org's connection id could edit
        # its credentials. Scoping the lookup itself means a cross-org id
        # returns 404, identical to a nonexistent one -- it doesn't even
        # confirm the id exists in another tenant.
        row = con.run("""select type, name, credentials
                          from kryex.connections
                          where id = cast(:id as uuid) and org_id = cast(:org as uuid)""",
                      id=body.id, org=oid)
        if not row:
            raise HTTPException(404, "connection not found")
        ctype, old_name = row[0][0], row[0][1]
        existing_creds = crypto_vault.open_creds(con, oid, row[0][2] or {})
        changed = {}
        if body.credentials is not None:
            if ctype == BROWSER_CONN_TYPE:
                # A domain policy has no secret worth "leave blank to keep" —
                # every field the admin sends is an explicit new value,
                # including a falsy one (turning allow_localhost off,
                # clearing the domain list back to empty). The DB path's
                # `if v` truthy filter below would silently drop exactly
                # those intentional changes, so this merges on `is not None`
                # (payload omission) instead of truthiness.
                merged = {**existing_creds,
                         **{k: v for k, v in body.credentials.items() if v is not None}}
                _validate_browser_conn_input(merged)
            elif ctype == WEB_RESEARCH_CONN_TYPE:
                # Same "is not None" merge reasoning as the browser branch
                # above — a web_research connection's config has no secret
                # worth "leave blank to keep" either (auth_header being the
                # one exception a future iteration might special-case, same
                # as password, if that becomes a real editing pain point).
                merged = {**existing_creds,
                         **{k: v for k, v in body.credentials.items() if v is not None}}
                _validate_web_research_conn_input(merged)
            elif data_sources.is_api_source(ctype):
                # Same "blank secret = keep the stored one" contract as a
                # database password; whatever ends up merged is live-tested.
                merged = {**existing_creds, **{k: v for k, v in body.credentials.items() if v}}
                _validate_api_source(ctype, merged)
                t = data_sources.test(ctype, merged)
                if not t.get("ok"):
                    raise HTTPException(400, f"connection test failed: {t.get('error')}")
                _sign_out_if_moved(con, body.id, existing_creds, merged, changed)
            else:
                merged = {**existing_creds, **{k: v for k, v in body.credentials.items() if v}}
                if body.credentials.get("auth_method") == "shared" and existing_creds.get("auth_method") == "per_person":
                    merged.pop("auth_method", None)       # switching back to one shared login
                _validate_conn_input(ctype, merged)
                t = _db_test(ctype, merged)
                if not t.get("ok"):
                    raise HTTPException(400, f"connection test failed: {t.get('error')}")
            if ctype in policy.DB_FAMILIES and ctype != data_sources.DATABRICKS:
                _sign_out_if_moved(con, body.id, existing_creds, merged, changed)
            con.run("""update kryex.connections
                          set credentials = cast(:c as jsonb),
                              last_introspected_at = now()
                        where id = cast(:id as uuid)""",
                    c=json.dumps(crypto_vault.seal_creds(con, oid, merged)), id=body.id)
            changed["credentials"] = "updated"
        if body.description is not None:
            con.run("""update kryex.connections set description = :d
                        where id = cast(:id as uuid)""",
                    d=body.description, id=body.id)
            changed["description"] = True
        if body.name and body.name != old_name:
            con.run("""update kryex.connections set name = :n
                        where id = cast(:id as uuid)""", n=body.name, id=body.id)
            changed["name"] = {"from": old_name, "to": body.name}
        if changed:
            policy.audit_event(con, "admin", get_current_admin_email(admin), "connection.updated",
                               {"connection_id": body.id, "changed": changed})
            _bump_all_manifests(con)
    return {"ok": True, "changed": changed}


class ConnToggleBody(BaseModel):
    id: str
    status: str          # active | disabled


@router.post("/connections/toggle")
def toggle_connection(body: ConnToggleBody, admin: dict = Depends(admin_auth)):
    if body.status not in ("active", "disabled"):
        raise HTTPException(400, "status must be active|disabled")
    with db() as con:
        oid = _caller_org(con, admin)
        # LIVE GAP closed: scoped by org_id so a cross-org connection id
        # simply matches zero rows instead of being silently toggled.
        rows = con.run("""update kryex.connections set status = :st
                   where id = cast(:id as uuid) and org_id = cast(:org as uuid)
                   returning id""", st=body.status, id=body.id, org=oid)
        if not rows:
            raise HTTPException(404, "connection not found")
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connection.toggled",
                           {"connection_id": body.id, "status": body.status})
        _bump_all_manifests(con)
    return {"ok": True}


def _org_connection(con, admin: dict, connection_id: str):
    """(type, name) of a connection in the caller's own org, else 404."""
    oid = _caller_org(con, admin)
    try:
        connection_id = str(uuid.UUID(connection_id))
    except ValueError:
        raise HTTPException(404, "connection not found")
    row = con.run("""select type, name from kryex.connections
                      where id = cast(:id as uuid) and org_id = cast(:org as uuid)""",
                  id=connection_id, org=oid)
    if not row:
        raise HTTPException(404, "connection not found")
    return row[0][0], row[0][1]


@router.get("/connections/{connection_id}/tools")
def connection_tools(connection_id: str, admin: dict = Depends(admin_auth)):
    """Everything the Tools tab shows: each tool with its class and org-wide
    policy, plus (for SQL connections) the operation and table rules."""
    with db() as con:
        ctype, _name = _org_connection(con, admin, connection_id)
        rows = con.run(
            """select id, tool_name, description, op_class, status, org_policy, schema_json
                 from kryex.connection_tools
                where connection_id = cast(:c as uuid) order by id""", c=connection_id)
        rules = con.run("select rules from kryex.connections where id = cast(:c as uuid)",
                        c=connection_id)[0][0] or {}
    is_sql = ctype in policy.DB_FAMILIES
    return {"type": ctype, "sql": is_sql,
            "operations": [{"id": o, "label": policy.SQL_OPERATION_LABELS[o],
                            "op_class": policy.SQL_OPERATION_CLASS[o]} for o in policy.SQL_OPERATIONS] if is_sql else [],
            "rules": policy.normalize_connection_rules(rules),
            "tools": [{"id": r[0], "name": r[1], "description": r[2], "op_class": r[3],
                       "status": r[4], "org_policy": r[5] or "allowed", "schema": r[6] or {}} for r in rows]}


class ConnToolPolicyBody(BaseModel):
    tool_ids: list[int]
    policy: str          # allowed | approval | blocked


@router.post("/connections/{connection_id}/tool-policy")
def set_connection_tool_policy(connection_id: str, body: ConnToolPolicyBody, admin: dict = Depends(admin_auth)):
    if body.policy not in ("allowed", "approval", "blocked"):
        raise HTTPException(400, "policy must be allowed, approval or blocked")
    if not body.tool_ids:
        raise HTTPException(400, "tool_ids required")
    with db() as con:
        ctype, name = _org_connection(con, admin, connection_id)
        if ctype == "generic_mcp":
            raise HTTPException(400, "MCP server tools are managed on the MCP Servers page")
        if ctype in policy.DB_FAMILIES:
            raise HTTPException(400, "a database's single query tool is governed by its operation rules")
        changed = con.run(
            """update kryex.connection_tools set org_policy = :p, updated_at = now()
                where connection_id = cast(:c as uuid) and id = any(:ids) and org_policy <> :p
                returning tool_name""", p=body.policy, c=connection_id, ids=list(body.tool_ids))
        if changed:
            policy.audit_event(con, "admin", get_current_admin_email(admin), "connection.tool_policy",
                               {"connection_id": connection_id, "connection": name,
                                "tools": [r[0] for r in changed], "policy": body.policy})
            _bump_all_manifests(con)
    return {"ok": True, "changed": len(changed)}


class ConnRulesBody(BaseModel):
    operations: dict = {}
    tables: list = []


@router.post("/connections/{connection_id}/rules")
def set_connection_rules(connection_id: str, body: ConnRulesBody, admin: dict = Depends(admin_auth)):
    try:
        rules = policy.normalize_connection_rules({"operations": body.operations, "tables": body.tables})
    except ValueError as e:
        raise HTTPException(422, str(e))
    with db() as con:
        ctype, name = _org_connection(con, admin, connection_id)
        if ctype not in policy.DB_FAMILIES:
            raise HTTPException(400, "operation rules apply to SQL connections; use per-tool policy for this one")
        # Argument rules are saved separately (/arg-rules): keep them.
        prev = con.run("select rules from kryex.connections where id = cast(:c as uuid)", c=connection_id)[0][0] or {}
        if prev.get("args"):
            rules = {**rules, "args": prev["args"]}
        con.run("update kryex.connections set rules = cast(:r as jsonb) where id = cast(:c as uuid)",
                r=json.dumps(rules), c=connection_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connection.rules",
                           {"connection_id": connection_id, "connection": name, "rules": rules})
        _bump_all_manifests(con)
    return {"ok": True, "rules": rules}


class ConnRulesTestBody(BaseModel):
    sql: str
    operations: dict | None = None     # unsaved editor rules; None = the saved ones
    tables: list | None = None
    user_id: str = ""                  # also apply this person's own rules (saved)


@router.post("/connections/{connection_id}/rules/test")
def test_connection_rules(connection_id: str, body: ConnRulesTestBody, admin: dict = Depends(admin_auth)):
    """What the rules would do to one statement -- nothing runs."""
    with db() as con:
        ctype, _name = _org_connection(con, admin, connection_id)
        saved = con.run("select rules from kryex.connections where id = cast(:c as uuid)",
                        c=connection_id)[0][0] or {}
    if ctype not in policy.DB_FAMILIES:
        raise HTTPException(400, "not a SQL connection")
    raw = saved if body.operations is None and body.tables is None else \
        {"operations": body.operations or {}, "tables": body.tables or []}
    try:
        rules = policy.normalize_connection_rules(raw)
    except ValueError as e:
        raise HTTPException(422, str(e))
    sql = (body.sql or "")[:20000]
    stmts = policy.sql_statements(sql, ctype)
    ops = sorted({op for st in stmts for op in st["ops"]}, key=policy.SQL_OPERATIONS.index)
    ev = policy.evaluate_sql_rules(rules, sql, statements=stmts)
    if body.user_id:
        with db() as con:
            r = con.run("""select rules from kryex.user_connection_rules
                            where connection_id = cast(:c as uuid) and user_id = cast(:u as uuid)""",
                        c=connection_id, u=_person_in_org(con, admin, body.user_id))
        if r:
            ev = policy.stricter(ev, policy.evaluate_sql_rules(r[0][0] or {}, sql, personal=True, statements=stmts))
    return {"op_class": policy.classify_statements(stmts), "operations": ops,
            "action": ev["action"], "reason": ev["reason"]}


@router.get("/connections/signin-info")
def connection_signin_info(admin: dict = Depends(admin_auth)):
    """What an admin registers in the data platform's OAuth app for
    'each person signs in' (Databricks: Account console > App connections)."""
    from . import connection_signin
    return {"redirect_uri": connection_signin.redirect_uri(), "scopes": connection_signin._SCOPES}


@router.get("/connections/{connection_id}/signins")
def connection_signins(connection_id: str, admin: dict = Depends(admin_auth)):
    from . import connection_signin
    with db() as con:
        _org_connection(con, admin, connection_id)
        return {"signins": connection_signin.signins(con, connection_id)}


class SignOutBody(BaseModel):
    user_id: str


@router.post("/connections/{connection_id}/signins/revoke")
def connection_signin_revoke(connection_id: str, body: SignOutBody, admin: dict = Depends(admin_auth)):
    from . import connection_signin
    with db() as con:
        _ctype, name = _org_connection(con, admin, connection_id)
        if not connection_signin.sign_out(con, connection_id, body.user_id):
            raise HTTPException(404, "that person isn't signed in to this connection")
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connection.signed_out",
                           {"connection_id": connection_id, "connection": name, "user_id": body.user_id})
    return {"ok": True}


def _sign_out_if_moved(con, cid: str, before: dict, after: dict, changed: dict):
    """People's own sign-ins belong to one server / workspace / app / site and
    one sign-in method: if any of those change, sign everyone out."""
    if any(before.get(k) != after.get(k) for k in ("host", "port", "database", "site", "client_id", "auth_method")):
        from . import connection_signin
        n = connection_signin.sign_out_all(con, cid)
        if n:
            changed["signed_out"] = n


def _drop_signin_without_access(con, user_id: str, connection_id: str):
    """A person who no longer has access to a connection loses their own sign-in to it."""
    if policy._resolve_from_rows(policy._grants_for(con, user_id, connection_id), "read")["capability"] == "none":
        con.run("""delete from kryex.user_connection_tokens
                    where user_id = cast(:u as uuid) and connection_id = cast(:c as uuid)""",
                u=user_id, c=connection_id)


def _person_in_org(con, admin: dict, user_id: str) -> str:
    try:
        user_id = str(uuid.UUID(user_id))
    except ValueError:
        raise HTTPException(404, "person not found")
    if not con.run("""select 1 from kryex.profiles where user_id = cast(:u as uuid)
                       and org_id = cast(:o as uuid)""", u=user_id, o=_caller_org(con, admin)):
        raise HTTPException(404, "person not found")
    return user_id


@router.get("/connections/{connection_id}/people-rules")
def connection_people_rules(connection_id: str, admin: dict = Depends(admin_auth)):
    """Every person's own rules on this connection: {user_id: rules}."""
    with db() as con:
        _org_connection(con, admin, connection_id)
        rows = con.run("""select user_id::text, rules from kryex.user_connection_rules
                           where connection_id = cast(:c as uuid)""", c=connection_id)
    return {"rules": {r[0]: policy.normalize_connection_rules(r[1] or {}) for r in rows}}


class PersonRulesBody(BaseModel):
    operations: dict = {}
    tables: list = []
    tools: dict = {}
    args: list | None = None          # None = keep the person's argument rules as they are


@router.post("/connections/{connection_id}/people/{user_id}/rules")
def set_person_rules(connection_id: str, user_id: str, body: PersonRulesBody, admin: dict = Depends(admin_auth)):
    """One person's own rules on one connection (stricter of these and the
    org-wide rules wins on every call). Empty rules remove the row."""
    try:
        rules = policy.normalize_connection_rules(
            {"operations": body.operations, "tables": body.tables, "tools": body.tools, "args": body.args})
    except ValueError as e:
        raise HTTPException(422, str(e))
    with db() as con:
        ctype, name = _org_connection(con, admin, connection_id)
        uid = _person_in_org(con, admin, user_id)
        is_sql = ctype in policy.DB_FAMILIES
        if body.args is None:
            prev = con.run("""select rules from kryex.user_connection_rules
                               where connection_id = cast(:c as uuid) and user_id = cast(:u as uuid)""",
                           c=connection_id, u=uid)
            if prev and (prev[0][0] or {}).get("args"):
                rules = {**rules, "args": prev[0][0]["args"]}
        if ctype == "generic_mcp" and (rules["operations"] or rules["tables"] or rules.get("tools")):
            raise HTTPException(400, "MCP server tools are granted per person on the MCP Servers page; "
                                     "only argument rules can be set here")
        if is_sql and rules.get("tools"):
            raise HTTPException(422, "a database is governed by operations and tables, not tools")
        if not is_sql and (rules["operations"] or rules["tables"]):
            raise HTTPException(422, "operations and tables apply to SQL connections; use tools here")
        if rules.get("tools"):
            known = {r[0] for r in con.run("""select tool_name from kryex.connection_tools
                                               where connection_id = cast(:c as uuid)""", c=connection_id)}
            unknown = sorted(set(rules["tools"]) - known)
            if unknown:
                raise HTTPException(422, f"unknown tool(s): {', '.join(unknown)}")
        if rules.get("args"):
            _check_arg_rule_tools(con, connection_id, rules["args"])
        empty = not (rules["operations"] or rules["tables"] or rules.get("tools") or rules.get("args"))
        if empty:
            con.run("""delete from kryex.user_connection_rules
                        where connection_id = cast(:c as uuid) and user_id = cast(:u as uuid)""", c=connection_id, u=uid)
        else:
            con.run("""insert into kryex.user_connection_rules (user_id, connection_id, org_id, rules, updated_by)
                       values (cast(:u as uuid), cast(:c as uuid), cast(:o as uuid), cast(:r as jsonb), :by)
                       on conflict (user_id, connection_id) do update
                          set rules = excluded.rules, updated_by = excluded.updated_by, updated_at = now()""",
                    u=uid, c=connection_id, o=_caller_org(con, admin), r=json.dumps(rules),
                    by=get_current_admin_email(admin))
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connection.person_rules",
                           {"connection_id": connection_id, "connection": name, "user_id": uid, "rules": rules})
        policy.bump_manifests(con, [uid])
    return {"ok": True, "rules": rules}


def _check_arg_rule_tools(con, connection_id: str, rules: list):
    known = {r[0] for r in con.run("select tool_name from kryex.connection_tools where connection_id = cast(:c as uuid)",
                                   c=connection_id)}
    unknown = sorted({r["tool"] for r in rules if r["tool"] != "*"} - known)
    if unknown:
        raise HTTPException(422, f"unknown tool(s): {', '.join(unknown)}")


class ArgRulesBody(BaseModel):
    rules: list = []


class ArgRulesTestBody(BaseModel):
    rules: list = []
    tool: str
    arguments: dict = {}


@router.post("/arg-rules/test")
def test_arg_rules(body: ArgRulesTestBody, admin: dict = Depends(admin_auth)):
    """What these argument rules would do to one call -- nothing runs."""
    from . import arg_rules
    try:
        rules = arg_rules.normalize(body.rules)
    except ValueError as e:
        raise HTTPException(422, str(e))
    return arg_rules.evaluate(rules, body.tool, body.arguments)


@router.post("/connections/{connection_id}/arg-rules")
def set_connection_arg_rules(connection_id: str, body: ArgRulesBody, admin: dict = Depends(admin_auth)):
    """Org-wide argument rules on a connection or MCP server (app/arg_rules.py):
    allow / ask / block a tool call by what's in its arguments."""
    from . import arg_rules
    try:
        rules = arg_rules.normalize(body.rules)
    except ValueError as e:
        raise HTTPException(422, str(e))
    with db() as con:
        _ctype, name = _org_connection(con, admin, connection_id)
        _check_arg_rule_tools(con, connection_id, rules)
        prev = con.run("select rules from kryex.connections where id = cast(:c as uuid)", c=connection_id)[0][0] or {}
        nxt = {k: v for k, v in prev.items() if k != "args"}
        if rules:
            nxt["args"] = rules
        con.run("update kryex.connections set rules = cast(:r as jsonb) where id = cast(:c as uuid)",
                r=json.dumps(nxt), c=connection_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "connection.arg_rules",
                           {"connection_id": connection_id, "connection": name, "rules": rules})
        _bump_all_manifests(con)
    return {"ok": True, "rules": rules}


def _bump_all_manifests(con):
    policy.bump_manifests(con, [r[0] for r in con.run(
        "select user_id::text from kryex.profiles where status='active'")])


# ── Generic MCP connections ──────────────────────────────────────────────────
# Admin registers a real third-party MCP server's endpoint + per-tier
# credentials (read/write/admin tokens, modeling the "10 different
# credentials" case as credential PROFILES on one connection, not N
# connections — see migrations/025 + 026 and
# for_ur_refrence/KRYEX-FULL-REPO-AND-RELEASE-ARCHITECTURE.md for why).
# Reuses kryex.connections/connection_tools exactly as the builtin DB/
# browser/web_research types already do — type='generic_mcp' is the only
# new thing at the schema level. Grants on these tools reuse the EXISTING
# /admin/grants endpoint below unchanged (resource_kind='tool').
class McpCredentialItem(BaseModel):
    """One header to send on every call to this connection — NOT a tier.
    Real-world finding (migration 027's own comment has the full research):
    no MCP server anywhere scopes a credential by which tool is being
    called; the common case is exactly one of these (an API key or bearer
    token), occasionally two (e.g. a key plus a separate signing secret).
    header_name/scheme are admin-chosen to match whatever the specific
    server's own docs say — 'Authorization'/'Bearer' is the default
    because it's the overwhelmingly common real shape, not because
    anything here requires it."""
    header_name: str = "Authorization"
    scheme: str = "Bearer"
    value: str
    label: str = ""


class McpConnectionBody(BaseModel):
    name: str
    description: str = ""
    endpoint: str
    transport: str = "http"              # http | sse (Streamable HTTP vs legacy HTTP+SSE)
    allow_insecure_transport: bool = False
    credentials: list[McpCredentialItem] = []
    classifier_model_key: str = ""       # which model to remember for this connection's future re-discoveries
    # True for the OAuth "Sign in now" flow: the row is created BEFORE the
    # admin authorizes, so it has no credentials yet and a registration-time
    # discovery can only fail (it cost ~7s live -- several HTTPS round trips
    # to the provider just to get a 401). Discovery runs right after the
    # OAuth callback instead.
    skip_discovery: bool = False
    # Tiers the admin already reviewed/finalized in the registration wizard
    # BEFORE clicking Register (the discover -> group -> drag-and-drop-canvas
    # flow) — keyed by tool name. A tool named here lands APPROVED/active
    # immediately instead of quarantined, with op_class set to whatever the
    # admin finalized. Any tool _run_discovery finds that ISN'T in this map
    # (e.g. a race against the dry-run preview, or the admin just skipped
    # the wizard's grouping step entirely) falls back to the existing
    # quarantined-pending-review default -- never silently auto-approved.
    tool_tiers: dict[str, str] = {}


def _schema_hash(schema: dict) -> str:
    return hashlib.sha256(json.dumps(schema or {}, sort_keys=True).encode("utf-8")).hexdigest()


def _resolve_classifier_cfg(con, org_id: str, model_key: str) -> dict | None:
    """Turn an explicit model_key (already known to belong to/be visible
    to this org) into the gateway_models-row-shaped dict tool_classifier.
    classify_tool expects. None if the key is blank or the model is gone/
    disabled/not usable by this org."""
    if not model_key:
        return None
    # Only this org's own models, or Kryex platform models (no org). Another
    # org's model is never usable here, even if it's open_to_all inside that
    # org -- that would spend the other tenant's API key.
    model_row = con.run(
        """select provider, api_key, upstream_model, base_url, api_version, extra_headers,
                  org_id::text
           from kryex.gateway_models
           where key = :k and enabled = true
             and (org_id = cast(:o as uuid) or org_id is null)""",
        k=model_key, o=org_id)
    if not model_row:
        return None
    provider, api_key, upstream_model, base_url, api_version, extra_headers, owner = model_row[0]
    # Keys and header values are stored sealed under the owning org's data key
    # (same as the model gateway): open them, or fall back to the keyword
    # floor (return None) if they can't be opened.
    hdrs = extra_headers if isinstance(extra_headers, dict) else (json.loads(extra_headers) if extra_headers else {})
    if crypto_vault.is_sealed(api_key) or any(crypto_vault.is_sealed(v) for v in hdrs.values()):
        try:
            vault_org = owner or crypto_vault.PLATFORM_ORG_ID
            api_key = crypto_vault.open_value(con, vault_org, api_key)
            hdrs = crypto_vault.open_headers(con, vault_org, hdrs)
        except crypto_vault.VaultError:
            return None
    return {"provider": provider, "api_key": api_key, "model_id": upstream_model,
            "base_url": base_url, "api_version": api_version, "extra_headers": hdrs}


def _get_classifier_cfg(con, org_id: str, connection_id: str | None = None) -> dict | None:
    """The classifier model for generic-MCP tool tiering. Preference order:
    (1) THIS connection's own classifier_model_key, set when an admin picks
    a model in the registration wizard's grouping step — lets different
    connections use different models; (2) the org-wide default at
    orgs.settings->'mcp_classifier'->>'model_key' (the original, still-
    supported fallback); (3) None, which tool_classifier.classify_tool
    already degrades safely from (the deterministic floor alone)."""
    model_key = ""
    if connection_id:
        row = con.run(
            "select classifier_model_key from kryex.connections where id = cast(:c as uuid)",
            c=connection_id)
        if row and row[0][0]:
            model_key = row[0][0]
    if not model_key:
        row = con.run("select settings from kryex.orgs where id = cast(:o as uuid)", o=org_id)
        settings = (row[0][0] if row and row[0][0] else {}) or {}
        if isinstance(settings, str):
            settings = json.loads(settings)
        model_key = ((settings.get("mcp_classifier") or {}).get("model_key") or "") if isinstance(settings, dict) else ""
    return _resolve_classifier_cfg(con, org_id, model_key)


def _run_discovery(con, org_id: str, connection_id: str, skip_classify_for: set | None = None) -> dict:
    """Calls tools/list against a registered generic_mcp connection using
    its configured credentials (the SAME ones used for every live call —
    see policy.build_mcp_headers; there is no separate 'read-tier'
    credential, that concept is gone), upserts connection_tools rows. A
    brand-new tool is inserted quarantined; an EXISTING tool whose
    schema_hash changed is forced back to quarantined REGARDLESS of any
    prior approval (Flow C's re-quarantine-on-drift, no exceptions) —
    only an unchanged hash leaves a tool's current op_class/status alone.
    Returns {"ok": bool, "tools_found": int, "tools_changed": int, "error": str|None}."""
    row = con.run(
        """select endpoint, transport, allow_insecure_transport
           from kryex.connections
           where id = cast(:id as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
        id=connection_id, o=org_id)
    if not row:
        return {"ok": False, "error": "connection not found"}
    endpoint, transport, allow_insecure = row[0]

    # Credentials are OPTIONAL, not required — real-world testing against a
    # genuine public MCP server (DeepWiki, mcp.deepwiki.com, needs zero
    # auth) surfaced this: plenty of real MCP servers are public/read-only
    # and have no token at all. headers={} simply means no auth header is
    # sent — same as a user hitting a public API with curl and no
    # Authorization header.
    headers, _secrets = policy.build_mcp_headers(con, org_id, connection_id)
    init = mcp_client.initialize(endpoint, headers, allow_insecure=allow_insecure)
    if not init["ok"]:
        con.run("""update kryex.connections set discovery_status='error', discovery_error=:e
                   where id = cast(:id as uuid)""", e=init["error"], id=connection_id)
        return {"ok": False, "error": init["error"]}

    lt = mcp_client.list_tools(endpoint, headers, init["session_id"], allow_insecure=allow_insecure)
    if not lt["ok"]:
        con.run("""update kryex.connections set discovery_status='error', discovery_error=:e
                   where id = cast(:id as uuid)""", e=lt["error"], id=connection_id)
        return {"ok": False, "error": lt["error"]}

    classifier_cfg = _get_classifier_cfg(con, org_id, connection_id)

    # Phase 1 (cheap, sequential): figure out which tools are new or
    # actually changed -- this is just local hash comparisons against
    # already-fetched rows, no network calls, so there's no reason to
    # parallelize it.
    # ONE query for every already-stored tool's hash, not one query per
    # discovered tool -- a real, measured bottleneck: each individual DB
    # round-trip from kryex-cloud to Postgres costs real latency, and a
    # per-tool query compounds that N times for an N-tool connection (46
    # real GitHub tools = 46 round-trips here alone, before even touching
    # classification). A single query fetching the whole connection's
    # existing hashes, then comparing in memory, turns that into exactly 1.
    existing_hashes = dict(con.run(
        "select tool_name, schema_hash from kryex.connection_tools where connection_id = cast(:c as uuid)",
        c=connection_id))

    tools_found = 0
    pending = []   # tools that need a real classification + a DB write
    for tool in lt["tools"]:
        name = tool.get("name") or ""
        if not name:
            continue
        schema = tool.get("inputSchema") or {}
        descr = tool.get("description") or ""
        new_hash = _schema_hash(schema)
        tools_found += 1

        if name not in existing_hashes or existing_hashes[name] != new_hash:
            pending.append({"name": name, "descr": descr, "schema": schema,
                             "hash": new_hash, "is_insert": name not in existing_hashes})
        # else: unchanged hash -> leave status/op_class/suggestion exactly as before

    # Phase 2 (the slow part, now run CONCURRENTLY): a real bug hit live —
    # classify_tool makes a real, blocking LLM API call per tool (up to a
    # 25s timeout each), and with a real GitHub-scale connection (46+
    # tools) running these one at a time serially took the better part of
    # a minute, reading as frozen even with a "still working" note. The
    # classifier model is stateless/read-only per call (no shared mutable
    # state between tools), so a small thread pool is safe here — this is
    # the one piece of _run_discovery that's actually bound by an external
    # network round-trip rather than the local DB, so it's the only piece
    # worth parallelizing. Capped so one connection's discovery can't
    # exhaust every worker thread if several discoveries land at once.
    def _classify_one(item):
        if skip_classify_for and item["name"] in skip_classify_for:
            # The registration wizard already ran a real LLM classification
            # on this exact tool moments ago and the admin already
            # reviewed/finalized its tier -- a second real network+LLM
            # round-trip here would just be thrown away the instant
            # tool_tiers applies its override below.
            return item["name"], {"suggested_op_class": tool_classifier.tool_floor(
                {"name": item["name"], "description": item["descr"]}),
                "reason": "tier finalized via registration wizard"}
        return item["name"], tool_classifier.classify_tool(
            classifier_cfg, {"name": item["name"], "description": item["descr"], "schema": item["schema"]})

    # 16 workers (was 8): with a real model (opus) each call takes ~5-7s, so
    # 46 GitHub tools at 8-wide was 6 sequential waves (~40s measured live);
    # 16-wide is 3 waves. Still bounded so one discovery can't take every
    # thread when several run at once.
    suggestions = {}
    if pending:
        with ThreadPoolExecutor(max_workers=min(16, len(pending))) as pool:
            for name, suggestion in pool.map(_classify_one, pending):
                suggestions[name] = suggestion

    # Phase 3: the writes -- ONE statement for all inserts and ONE for all
    # updates (jsonb_to_recordset), not one query per tool. Each round trip
    # from Railway to Supabase is ~170ms measured, so per-tool writes cost
    # ~8s on their own for a 46-tool server. Still on the main connection:
    # pg8000 connections aren't safe to share across threads.
    def _rows(items):
        return json.dumps([{
            "n": it["name"], "d": it["descr"], "s": it["schema"], "h": it["hash"],
            "sug": suggestions[it["name"]]["suggested_op_class"],
            "reason": suggestions[it["name"]]["reason"],
        } for it in items])

    inserts = [it for it in pending if it["is_insert"]]
    updates = [it for it in pending if not it["is_insert"]]
    if inserts:
        con.run(
            """insert into kryex.connection_tools
                   (connection_id, tool_name, description, schema_json,
                    op_class, status, schema_hash, suggested_op_class, classifier_reason)
               select cast(:c as uuid), r.n, r.d, r.s, 'unknown', 'quarantined', r.h, r.sug, r.reason
                 from jsonb_to_recordset(cast(:rows as jsonb))
                      as r(n text, d text, s jsonb, h text, sug text, reason text)""",
            c=connection_id, rows=_rows(inserts))
    if updates:
        con.run(
            """update kryex.connection_tools t
                  set description = r.d, schema_json = r.s, schema_hash = r.h,
                      status = 'quarantined', updated_at = now(),
                      suggested_op_class = r.sug, classifier_reason = r.reason
                 from jsonb_to_recordset(cast(:rows as jsonb))
                      as r(n text, d text, s jsonb, h text, sug text, reason text)
                where t.connection_id = cast(:c as uuid) and t.tool_name = r.n""",
            c=connection_id, rows=_rows(updates))
    tools_changed = len(pending)

    con.run(
        """update kryex.connections
               set discovery_status = 'ok', discovery_error = null, last_introspected_at = now()
           where id = cast(:id as uuid)""",
        id=connection_id)
    return {"ok": True, "tools_found": tools_found, "tools_changed": tools_changed}


class McpDryRunDiscoverBody(BaseModel):
    endpoint: str
    transport: str = "http"
    allow_insecure_transport: bool = False
    credentials: list[McpCredentialItem] = []


def _dry_run_headers(credentials: list[McpCredentialItem]) -> dict:
    """Same shape as policy.build_mcp_headers' output, built directly from
    request-body credentials instead of decrypted vault rows — there is
    nothing to decrypt yet, the connection doesn't exist in the DB at all
    during a dry run. Last row wins on a header-name collision, same as
    the real (persisted) path."""
    headers = {}
    for item in credentials:
        value = f"{item.scheme} {item.value}".strip() if item.scheme else item.value
        headers[item.header_name or "Authorization"] = value
    return headers


@router.post("/mcp-connections/dry-run-discover")
def dry_run_discover_mcp_connection(body: McpDryRunDiscoverBody, admin: dict = Depends(admin_auth)):
    """Step 2 of the registration wizard: 'Discover tools'. Calls the real
    upstream MCP server's initialize/tools/list using the credentials the
    admin just typed in, exactly like _run_discovery does for an already-
    registered connection — but writes NOTHING to the DB. Nothing is
    persisted until the admin reviews/regroups/drags tools between tiers
    and clicks the final Register button; a wizard the admin abandons
    midway leaves no trace."""
    for item in body.credentials:
        if not item.header_name.strip():
            raise HTTPException(400, "a credential's header name cannot be blank")
        if not item.value:
            raise HTTPException(400, f"credential for header '{item.header_name}' is blank — omit it entirely if this server needs no auth")
    endpoint_err = mcp_client.check_endpoint(body.endpoint, body.allow_insecure_transport)
    if endpoint_err:
        raise HTTPException(400, endpoint_err["error"])

    headers = _dry_run_headers(body.credentials)
    init = mcp_client.initialize(body.endpoint, headers, allow_insecure=body.allow_insecure_transport)
    if not init["ok"]:
        return {"ok": False, "error": init["error"]}
    lt = mcp_client.list_tools(body.endpoint, headers, init["session_id"], allow_insecure=body.allow_insecure_transport)
    if not lt["ok"]:
        return {"ok": False, "error": lt["error"]}

    tools = []
    for tool in lt["tools"]:
        name = tool.get("name") or ""
        if not name:
            continue
        tools.append({
            "name": name,
            "description": tool.get("description") or "",
            "schema": tool.get("inputSchema") or {},
        })
    return {"ok": True, "tools": tools}


class McpDryRunClassifyBody(BaseModel):
    model_key: str = ""
    tools: list[dict] = []   # [{"name","description","schema"}, ...] — the dry-run-discover output, unmodified


@router.post("/mcp-connections/dry-run-classify")
def dry_run_classify_mcp_tools(body: McpDryRunClassifyBody, admin: dict = Depends(admin_auth)):
    """Step 3 of the wizard: 'Group tools'. Stateless — re-callable any
    number of times (a different model, or just asking again) since it
    writes nothing and the admin's finalized tiers only ever get persisted
    once, at Register time."""
    with db() as con:
        oid = _caller_org(con, admin)
        cfg = _resolve_classifier_cfg(con, oid, body.model_key)
    # Classified concurrently, outside the `with db()` block (nothing here
    # touches the DB) -- classify_tool is a blocking LLM API call per tool,
    # and running them one at a time made this step take the better part
    # of a minute for a real, many-tool server. Safe to parallelize: each
    # call is independent and read-only.
    if body.tools:
        with ThreadPoolExecutor(max_workers=min(8, len(body.tools))) as pool:
            results = list(pool.map(lambda t: tool_classifier.classify_tool(cfg, t), body.tools))
        suggestions = [{"name": t.get("name", ""), **r} for t, r in zip(body.tools, results)]
    else:
        suggestions = []
    return {"ok": True, "classifier_used": bool(cfg), "suggestions": suggestions}


@router.post("/mcp-connections")
def create_mcp_connection(body: McpConnectionBody, admin: dict = Depends(admin_auth)):
    # No tier is required — a genuinely public/no-auth MCP server (e.g.
    # DeepWiki) has nothing to give here, and that's a real, valid
    # registration, not an error. See _run_discovery's own comment for why.
    for item in body.credentials:
        if not item.header_name.strip():
            raise HTTPException(400, "a credential's header name cannot be blank")
        if not item.value:
            raise HTTPException(400, f"credential for header '{item.header_name}' is blank — omit it entirely if this server needs no auth")
    for name, tier in body.tool_tiers.items():
        if tier not in ("read", "write", "admin"):
            raise HTTPException(400, f"tool_tiers['{name}'] must be read|write|admin, got {tier!r}")

    # Same check a live call will make later (mcp_client.check_endpoint),
    # not a second copy of this logic — a connection that passes
    # registration is guaranteed to still pass this exact check at call
    # time (modulo DNS rebinding, which is why the real call path always
    # re-resolves rather than trusting this registration-time result).
    endpoint_err = mcp_client.check_endpoint(body.endpoint, body.allow_insecure_transport)
    if endpoint_err:
        raise HTTPException(400, endpoint_err["error"])

    with db() as con:
        oid = _caller_org(con, admin)
        # kryex.connections has a real unique(org_id, name) constraint --
        # re-registering the same name (a genuine thing to do: delete one
        # and immediately re-add it to test a fix, or just a naming clash)
        # would otherwise hit a raw, unhandled IntegrityError from pg8000
        # instead of a clean error the admin console can show.
        dupe = con.run(
            "select 1 from kryex.connections where org_id = cast(:o as uuid) and name = :n",
            o=oid, n=body.name)
        if dupe:
            raise HTTPException(409, f"a connection named '{body.name}' already exists in this org — "
                                      "delete or rename it first")
        row = con.run(
            """insert into kryex.connections
                   (org_id, type, name, description, endpoint, transport,
                    allow_insecure_transport, credentials, classifier_model_key)
               values (cast(:o as uuid), 'generic_mcp', :n, :d, :e, :t, :ai, '{}'::jsonb, :cm)
               returning id""",
            o=oid, n=body.name, d=body.description, e=body.endpoint,
            t=body.transport, ai=body.allow_insecure_transport,
            cm=body.classifier_model_key or None)
        cid = str(row[0][0])

        for item in body.credentials:
            enc_blob, wrap_key_id = crypto_vault.encrypt_secret(con, oid, {"token": item.value})
            con.run(
                """insert into kryex.connection_credentials
                       (connection_id, label, auth_header_name, auth_scheme, enc_blob, wrap_key_id)
                   values (cast(:c as uuid), :label, :hn, :sc, :b, :w)""",
                c=cid, label=item.label, hn=item.header_name, sc=item.scheme,
                b=enc_blob, w=wrap_key_id)

        policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_connection.created",
                           {"connection_id": cid, "name": body.name, "endpoint": body.endpoint})
        discovery = ({"ok": False, "skipped": True, "error": "discovery deferred until OAuth sign-in completes"}
                     if body.skip_discovery else
                     _run_discovery(con, oid, cid, skip_classify_for=set(body.tool_tiers.keys())))

        # Finalize tiers the admin already reviewed in the wizard (discover
        # -> group -> drag-and-drop canvas) BEFORE clicking Register — every
        # tool named in tool_tiers goes straight to active/approved instead
        # of sitting quarantined for a second manual approval pass that
        # already happened, in spirit, in the wizard itself.
        approved_names = []
        if body.tool_tiers and discovery.get("ok"):
            for name, tier in body.tool_tiers.items():
                rows = con.run(
                    """update kryex.connection_tools
                           set op_class = :op, status = 'active',
                               org_policy = case when :op = 'admin' and status = 'quarantined' and org_policy = 'allowed'
                                                 then 'approval' else org_policy end,
                               approved_by = :by, approved_at = now(), updated_at = now()
                       where connection_id = cast(:c as uuid) and tool_name = :n
                       returning id""",
                    op=tier, by=get_current_admin_email(admin), c=cid, n=name)
                if rows:
                    approved_names.append(name)
            if approved_names:
                policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_connection.tiers_finalized",
                                   {"connection_id": cid, "tools": approved_names})

    return {"ok": True, "id": cid, "discovery": discovery, "tiers_finalized": approved_names if body.tool_tiers else []}


@router.post("/mcp-connections/{connection_id}/discover")
def discover_mcp_connection(connection_id: str, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        result = _run_discovery(con, oid, connection_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_connection.discovery_run",
                           {"connection_id": connection_id, **result})
    if not result["ok"]:
        raise HTTPException(502, result.get("error", "discovery failed"))
    return result


@router.post("/mcp-connections/{connection_id}/delete")
def delete_mcp_connection(connection_id: str, admin: dict = Depends(admin_auth)):
    """Full removal, not a disable — kryex.connections has no generic delete
    anywhere else in this codebase (every other connection type only ever
    gets toggled active/disabled, keeping its audit/grant history around),
    but an admin removing a third-party MCP server they registered by
    mistake, or that's gone for good, has no equivalent use for a disabled-
    forever row cluttering the list. Scoped deliberately narrow — only
    type='generic_mcp' — rather than a general delete-any-connection
    endpoint, since that broader one was never asked for and a disable-only
    policy may still be the right call for the builtin DB/browser types.
    connection_tools and connection_credentials cascade-delete via their
    own FKs; grants do NOT (resource_id is a polymorphic text column with
    no FK across resource kinds) so they're deleted explicitly first,
    rather than left as permanently dangling rows."""
    with db() as con:
        oid = _caller_org(con, admin)
        row = con.run(
            """select name from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not row:
            raise HTTPException(404, "connection not found")
        name = row[0][0]

        tool_ids = [str(r[0]) for r in con.run(
            "select id from kryex.connection_tools where connection_id = cast(:c as uuid)",
            c=connection_id)]
        con.run(
            """update kryex.grants set revoked_at = now(), revoked_by = 'admin (connection deleted)'
                where resource_kind = 'connection' and resource_id = :cid and revoked_at is null""",
            cid=connection_id)
        if tool_ids:
            con.run(
                """update kryex.grants set revoked_at = now(), revoked_by = 'admin (connection deleted)'
                    where resource_kind = 'tool' and resource_id = any(:tids) and revoked_at is null""",
                tids=tool_ids)

        con.run("delete from kryex.connections where id = cast(:c as uuid)", c=connection_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_connection.deleted",
                           {"connection_id": connection_id, "name": name, "tools_removed": len(tool_ids)})
        _bump_all_manifests(con)
    return {"ok": True}


@router.get("/oauth/providers")
def oauth_providers(admin: dict = Depends(admin_auth)):
    with db() as con:
        return {"providers": oauth_broker.list_providers(con)}


class McpOAuthStartBody(BaseModel):
    provider: str                         # a built-in provider, 'mcp' (automatic) or 'custom'
    client_mode: str = "kryex_identity"   # 'kryex_identity' | 'own_client' ('mcp': kryex_identity = self-register)
    client_id: str = ""                   # required when client_mode='own_client'
    client_secret: str = ""               # required when client_mode='own_client' (optional for 'mcp')
    scopes: str = ""                      # blank = provider's default_scopes
    authorize_url: str = ""               # 'custom' only
    token_url: str = ""                   # 'custom' only
    token_auth: str = "body"              # 'custom' only: body | basic


@router.post("/mcp-connections/{connection_id}/oauth/start")
def start_mcp_oauth(connection_id: str, body: McpOAuthStartBody, admin: dict = Depends(admin_auth)):
    """Begins the admin's OWN authorization-code+PKCE flow for this
    connection. Returns an authorize_url the admin console opens in a new
    tab; nothing here ever sees the provider's consent screen itself --
    that happens entirely on the provider's own domain. The client_secret
    (Kryex's own, from server config, or the admin's own, encrypted here)
    is never sent to the browser at any point in this flow, only used
    server-side at /connectors/{provider}/callback."""
    from . import mcp_oauth
    provider = body.provider
    if provider not in oauth_broker.OAUTH_PROVIDERS and provider not in oauth_broker.CALLBACK_KINDS:
        raise HTTPException(400, f"unknown provider '{provider}'")
    if body.client_mode not in ("kryex_identity", "own_client"):
        raise HTTPException(400, "client_mode must be kryex_identity|own_client")
    if provider == "custom" and body.client_mode != "own_client":
        raise HTTPException(400, "a custom OAuth provider needs your own client ID and secret")
    if body.client_mode == "own_client" and not body.client_id.strip():
        raise HTTPException(400, "client_id is required for 'Use your own OAuth client'")
    if body.client_mode == "own_client" and provider != "mcp" and not body.client_secret:
        raise HTTPException(400, "client_id and client_secret are required for 'Use your own OAuth client'")

    oauth_config = {}
    if provider == "custom":
        au, tu = body.authorize_url.strip(), body.token_url.strip()
        if not (au.lower().startswith("https://") and tu.lower().startswith("https://")):
            raise HTTPException(400, "a custom OAuth provider needs https:// authorize and token URLs")
        bad = mcp_client.check_endpoint(tu, False)
        if bad:
            raise HTTPException(400, f"token URL: {bad['error']}")
        if body.token_auth not in ("body", "basic"):
            raise HTTPException(400, "token_auth must be body|basic")
        oauth_config = {"authorize_url": au, "token_url": tu, "token_auth_style": body.token_auth}

    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select endpoint from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")

        client_mode = body.client_mode
        if provider == "mcp":
            # Ask the MCP server itself how to sign in; with no client given,
            # Kryex registers itself there (once per server).
            d = mcp_oauth.discover(owned[0][0])
            if not d["ok"]:
                raise HTTPException(400, d["error"])
            oauth_config = d["config"]
            if client_mode == "kryex_identity":
                reg = mcp_oauth.ensure_client(con, oauth_config)
                if not reg["ok"]:
                    raise HTTPException(400, reg["error"] + (" Choose 'Use your own OAuth client' instead."
                                                             if reg["code"] == "no_registration" else ""))
                client_mode, client_id = "dcr", reg["client"]["client_id"]
            else:
                client_id = body.client_id.strip()
        elif client_mode == "kryex_identity":
            platform_creds = oauth_broker._kryex_identity_creds(con, provider)
            if not platform_creds:
                raise HTTPException(400, f"Kryex doesn't have its own registered app for '{provider}' yet -- use 'Use your own OAuth client' instead")
            client_id = platform_creds[0]
        else:
            client_id = body.client_id.strip()
        oauth_broker.store_client(con, oid, connection_id, provider, client_mode,
                                   client_id, body.client_secret, body.scopes, oauth_config=oauth_config)
        con.run("update kryex.connections set auth_mode = 'oauth' where id = cast(:c as uuid)", c=connection_id)
        state, challenge = oauth_broker.create_state(con, connection_id, oid, get_current_admin_email(admin))
        policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_connection.oauth_start",
                           {"connection_id": connection_id, "provider": provider, "client_mode": client_mode})
        client = oauth_broker.resolve_row_client(con, oid, oauth_broker.get_oauth_row(con, connection_id))
        if not client["ok"]:
            raise HTTPException(400, client["error"])
    authorize_url = oauth_broker.authorize_url_cfg(client["cfg"], client["client_id"], state, challenge, body.scopes)
    return {"ok": True, "authorize_url": authorize_url}


@router.post("/mcp-connections/{connection_id}/oauth/reconnect")
def reconnect_mcp_oauth(connection_id: str, admin: dict = Depends(admin_auth)):
    """Sign in again on an EXISTING OAuth server with the same sign-in setup
    (provider, client, scopes) -- for an expired or revoked shared sign-in,
    or a sign-in that was never finished. The current token keeps working
    (if it still does) until the new sign-in replaces it."""
    from . import mcp_oauth
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")
        row = oauth_broker.get_oauth_row(con, connection_id)
        if not row:
            raise HTTPException(400, "This server doesn't use a sign-in — nothing to reconnect.")
        if row["client_mode"] == "dcr":
            # The server may have forgotten Kryex's registration since.
            reg = mcp_oauth.ensure_client(con, row["oauth_config"])
            if not reg["ok"]:
                raise HTTPException(400, reg["error"])
            if reg["client"]["client_id"] != row["client_id"]:
                con.run("update kryex.connection_oauth set client_id = :c where connection_id = cast(:i as uuid)",
                        c=reg["client"]["client_id"], i=connection_id)
                row = oauth_broker.get_oauth_row(con, connection_id)
        client = oauth_broker.resolve_row_client(con, oid, row)
        if not client["ok"]:
            raise HTTPException(400, client["error"])
        state, challenge = oauth_broker.create_state(con, connection_id, oid, get_current_admin_email(admin))
        policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_connection.oauth_reconnect_started",
                           {"connection_id": connection_id, "provider": row["provider"]})
    url = oauth_broker.authorize_url_cfg(client["cfg"], client["client_id"], state, challenge, row["scopes"])
    return {"ok": True, "authorize_url": url}


@router.get("/mcp-connections/{connection_id}/oauth/status")
def mcp_oauth_status(connection_id: str, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")
        row = oauth_broker.get_oauth_row(con, connection_id)
    if not row:
        return {"configured": False}
    return {
        "configured": True, "provider": row["provider"], "client_mode": row["client_mode"],
        "status": row["status"], "authorized_by": row["authorized_by"],
        "authorized_at": row["authorized_at"].isoformat() if row["authorized_at"] else None,
        "last_error": row["last_error"],
    }


@router.get("/mcp-connections/{connection_id}/tools")
def list_mcp_connection_tools(connection_id: str, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")
        rows = con.run(
            """select id, tool_name, description, schema_hash, op_class, status,
                      suggested_op_class, classifier_reason, approved_by, approved_at, org_policy
               from kryex.connection_tools
               where connection_id = cast(:c as uuid)
               order by tool_name""",
            c=connection_id)
    return {"tools": [
        {"id": r[0], "name": r[1], "description": r[2], "schema_hash": r[3],
         "op_class": r[4], "status": r[5], "suggested_op_class": r[6],
         "classifier_reason": r[7], "approved_by": r[8],
         "approved_at": r[9].isoformat() if r[9] else None,
         "org_policy": r[10] or "allowed"}
        for r in rows
    ]}


class McpToolPolicyBody(BaseModel):
    tool_ids: list[int]
    policy: str   # allowed | approval | blocked


@router.post("/mcp-connections/{connection_id}/tools/policy")
def set_mcp_tool_policy(connection_id: str, body: McpToolPolicyBody, admin: dict = Depends(admin_auth)):
    """Org-wide ceiling per tool: 'allowed' (grants decide), 'approval'
    (every call held for an admin), 'blocked' (nobody, whatever their grants
    say). Applies to everyone in the org on their next call."""
    if body.policy not in ("allowed", "approval", "blocked"):
        raise HTTPException(400, "policy must be allowed|approval|blocked")
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")
        rows = con.run(
            """update kryex.connection_tools set org_policy = :p, updated_at = now()
                where connection_id = cast(:c as uuid) and id = any(:ids) and org_policy <> :p
            returning id, tool_name""",
            p=body.policy, c=connection_id, ids=[int(t) for t in body.tool_ids])
        if rows:
            policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_tool.policy_changed",
                               {"connection_id": connection_id, "policy": body.policy,
                                "tools": [r[1] for r in rows]})
            _bump_org_manifests(con, oid)
    return {"ok": True, "changed": len(rows)}


def _bump_org_manifests(con, oid: str):
    """Every active user of ONE org picks a change up on their next turn."""
    policy.bump_manifests(con, [r[0] for r in con.run(
        """select user_id::text from kryex.profiles
            where status = 'active'
              and (org_id = cast(:o as uuid) or (org_id is null and cast(:o as uuid) = cast(:d as uuid)))""",
        o=oid, d=DEFAULT_ORG)])


# ── Groups ──────────────────────────────────────────────────────────────────
# Local groups (kryex.groups / group_members, migration 006). The policy
# engine already resolves a user's grants through their groups
# (policy._grants_for); these endpoints let an admin manage them. Rules
# (unchanged engine): the most specific grant wins; at equal specificity an
# explicit deny wins; otherwise a person's own and their groups' grants add
# up. The org-wide per-tool policy is a ceiling over all of it.
class GroupBody(BaseModel):
    name: str


class GroupMembersBody(BaseModel):
    add: list[str] = []
    remove: list[str] = []


def _owned_group(con, oid: str, group_id: str):
    row = con.run("select id, name from kryex.groups where id = cast(:g as uuid) and org_id = cast(:o as uuid)",
                  g=group_id, o=oid)
    if not row:
        raise HTTPException(404, "group not found")
    return row[0]


def _group_member_ids(con, group_id: str) -> list:
    return [str(r[0]) for r in con.run("select user_id from kryex.group_members where group_id = cast(:g as uuid)",
                                       g=group_id)]


@router.get("/groups")
def list_groups(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        groups = con.run(
            """select g.id, g.name, g.source, g.created_at,
                      (select count(*) from kryex.grants gr where gr.principal_kind = 'group'
                          and gr.principal_id = g.id and gr.revoked_at is null)
                 from kryex.groups g where g.org_id = cast(:o as uuid) order by lower(g.name)""", o=oid)
        members = con.run(
            """select gm.group_id, gm.user_id, p.email from kryex.group_members gm
                 join kryex.groups g on g.id = gm.group_id
                 join kryex.profiles p on p.user_id = gm.user_id
                where g.org_id = cast(:o as uuid) order by p.email""", o=oid)
    by = {}
    for gid, uid, email in members:
        by.setdefault(str(gid), []).append({"user_id": str(uid), "email": email})
    return {"groups": [{"id": str(r[0]), "name": r[1], "source": r[2],
                        "created_at": r[3].isoformat() if r[3] else None, "grants": r[4],
                        "members": by.get(str(r[0]), [])} for r in groups]}


@router.post("/groups")
def create_group(body: GroupBody, admin: dict = Depends(admin_auth)):
    name = body.name.strip()
    if not name or len(name) > 80:
        raise HTTPException(400, "group name is required (max 80 characters)")
    with db() as con:
        oid = _caller_org(con, admin)
        if con.run("select 1 from kryex.groups where org_id = cast(:o as uuid) and lower(name) = lower(:n)", o=oid, n=name):
            raise HTTPException(409, f"a group named '{name}' already exists")
        gid = str(con.run("""insert into kryex.groups (org_id, source, name) values (cast(:o as uuid), 'local', :n)
                              returning id""", o=oid, n=name)[0][0])
        policy.audit_event(con, "admin", get_current_admin_email(admin), "group.created", {"group_id": gid, "name": name})
    return {"ok": True, "id": gid}


@router.post("/groups/{group_id}/rename")
def rename_group(group_id: str, body: GroupBody, admin: dict = Depends(admin_auth)):
    name = body.name.strip()
    if not name or len(name) > 80:
        raise HTTPException(400, "group name is required (max 80 characters)")
    with db() as con:
        oid = _caller_org(con, admin)
        _, old = _owned_group(con, oid, group_id)
        if con.run("""select 1 from kryex.groups where org_id = cast(:o as uuid) and lower(name) = lower(:n)
                       and id <> cast(:g as uuid)""", o=oid, n=name, g=group_id):
            raise HTTPException(409, f"a group named '{name}' already exists")
        con.run("update kryex.groups set name = :n where id = cast(:g as uuid)", n=name, g=group_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "group.renamed",
                           {"group_id": group_id, "from": old, "to": name})
    return {"ok": True}


@router.post("/groups/{group_id}/members")
def update_group_members(group_id: str, body: GroupMembersBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        _owned_group(con, oid, group_id)
        ids = list({*body.add, *body.remove})
        valid = {str(r[0]) for r in con.run(
            """select user_id from kryex.profiles
                where user_id = any(cast(:u as uuid[]))
                  and (org_id = cast(:o as uuid) or (org_id is null and cast(:o as uuid) = cast(:d as uuid)))""",
            u=ids, o=oid, d=DEFAULT_ORG)} if ids else set()
        bad = [u for u in ids if u not in valid]
        if bad:
            raise HTTPException(404, "user not found in this organization")
        added = [u for u in body.add if con.run(
            """insert into kryex.group_members (group_id, user_id) values (cast(:g as uuid), cast(:u as uuid))
               on conflict do nothing returning user_id""", g=group_id, u=u)]
        removed = [u for u in body.remove if con.run(
            """delete from kryex.group_members where group_id = cast(:g as uuid) and user_id = cast(:u as uuid)
               returning user_id""", g=group_id, u=u)]
        if added or removed:
            policy.audit_event(con, "admin", get_current_admin_email(admin), "group.members_updated",
                               {"group_id": group_id, "added": added, "removed": removed})
            for u in added + removed:
                policy.bump_manifest(con, u)
    return {"ok": True, "added": added, "removed": removed}


@router.post("/groups/{group_id}/delete")
def delete_group(group_id: str, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        _, name = _owned_group(con, oid, group_id)
        members = _group_member_ids(con, group_id)
        revoked = con.run(
            """update kryex.grants set revoked_at = now(), revoked_by = 'admin (group deleted)'
                where principal_kind = 'group' and principal_id = cast(:g as uuid) and revoked_at is null
            returning id""", g=group_id)
        con.run("delete from kryex.groups where id = cast(:g as uuid)", g=group_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "group.deleted",
                           {"group_id": group_id, "name": name, "members": len(members), "grants_revoked": len(revoked)})
        for u in members:
            policy.bump_manifest(con, u)
    return {"ok": True, "grants_revoked": len(revoked)}


class McpToolApproveBody(BaseModel):
    op_class: str   # read | write | admin — the admin's final call; may agree or disagree with the suggestion


@router.post("/mcp-connections/{connection_id}/tools/{tool_id}/approve")
def approve_mcp_tool(connection_id: str, tool_id: int, body: McpToolApproveBody,
                     admin: dict = Depends(admin_auth)):
    if body.op_class not in ("read", "write", "admin"):
        raise HTTPException(400, "op_class must be read|write|admin")
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")
        rows = con.run(
            """update kryex.connection_tools
                   set op_class = :op, status = 'active',
                       org_policy = case when :op = 'admin' and status = 'quarantined' and org_policy = 'allowed'
                                         then 'approval' else org_policy end,
                       approved_by = :by, approved_at = now(), updated_at = now()
               where id = :t and connection_id = cast(:c as uuid)
               returning id""",
            op=body.op_class, by=get_current_admin_email(admin), t=tool_id, c=connection_id)
        if not rows:
            raise HTTPException(404, "tool not found")
        policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_tool.approved",
                           {"connection_id": connection_id, "tool_id": tool_id, "op_class": body.op_class})
        # Scoped manifest bump: only users who ALREADY have a grant on this
        # specific tool need their manifest refreshed (a newly-approved
        # tool nobody is granted on yet has nothing for anyone to pick up).
        # Deliberately scoped rather than _bump_all_manifests — bumping
        # every active user for a single tool's approval would be wasteful
        # at the "100s of MCP configs" scale this feature targets.
        granted_uids = con.run(
            """select distinct principal_id from kryex.grants
               where resource_kind = 'tool' and resource_id = :tid and revoked_at is null""",
            tid=str(tool_id))
        policy.bump_manifests(con, [r[0] for r in granted_uids])
    return {"ok": True}


class McpToolsReclassifyBody(BaseModel):
    model_key: str = ""   # "" = floor only
    # False (default) = quarantined tools only, the original behavior.
    # True = also ACTIVE tools, for the "Regroup in canvas" flow. Even then
    # this only refreshes the suggestion fields (suggested_op_class /
    # classifier_reason) -- it never touches an approved tool's op_class or
    # status; changing those still takes an explicit retier-bulk call.
    include_active: bool = False


@router.post("/mcp-connections/{connection_id}/tools/reclassify")
def reclassify_mcp_connection_tools(connection_id: str, body: McpToolsReclassifyBody,
                                    admin: dict = Depends(admin_auth)):
    """Re-runs the classifier against tools ALREADY discovered and stored —
    no network round-trip to the upstream MCP server (unlike /discover).
    This is what lets the post-OAuth review canvas offer the same
    're-classify with a different model' action the dry-run wizard already
    has, without needing live credentials to hit the server again (OAuth
    connections only have real credentials, nothing to dry-run with).
    Only touches QUARANTINED tools — a tool a human has already approved
    keeps that decision; reclassifying can never silently override an
    approval. Also remembers model_key on the connection (the same field
    the registration wizard's grouping step already sets), so a later
    /discover run classifies anything newly added with the same model."""
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")

        con.run(
            "update kryex.connections set classifier_model_key = :m where id = cast(:c as uuid)",
            m=body.model_key or None, c=connection_id)

        cfg = _resolve_classifier_cfg(con, oid, body.model_key)
        rows = con.run(
            """select id, tool_name, description, schema_json
               from kryex.connection_tools
               where connection_id = cast(:c as uuid) and status = any(:st)
               order by tool_name""",
            c=connection_id,
            st=["quarantined", "active"] if body.include_active else ["quarantined"])
        items = [{"id": tid, "name": name, "descr": descr,
                  "schema": (s if isinstance(s, dict) else (json.loads(s) if s else {}))}
                 for tid, name, descr, s in rows]

        # Classify concurrently -- same real bug, same fix as _run_discovery:
        # classify_tool is a blocking LLM API call per tool (up to 25s each),
        # and the admin console's "Re-classify" button on a real GitHub-scale
        # connection was taking the better part of a minute running these
        # one at a time. A small thread pool is safe here since each call is
        # independent and read-only (no shared mutable state between tools).
        def _classify_one(item):
            return item, tool_classifier.classify_tool(
                cfg, {"name": item["name"], "description": item["descr"], "schema": item["schema"]})

        suggestions = []
        if items:
            with ThreadPoolExecutor(max_workers=min(8, len(items))) as pool:
                for item, suggestion in pool.map(_classify_one, items):
                    con.run(
                        """update kryex.connection_tools
                               set suggested_op_class = :sug, classifier_reason = :reason, updated_at = now()
                           where id = :t""",
                        sug=suggestion["suggested_op_class"], reason=suggestion["reason"], t=item["id"])
                    suggestions.append({"name": item["name"], **suggestion})
        policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_connection.reclassified",
                           {"connection_id": connection_id, "model_key": body.model_key, "tool_count": len(suggestions),
                            "include_active": body.include_active})
    return {"ok": True, "classifier_used": bool(cfg), "suggestions": suggestions}


class McpToolsRetierBulkBody(BaseModel):
    tiers: dict[str, str] = {}   # {tool_name: op_class} -- the regroup canvas's final layout


@router.post("/mcp-connections/{connection_id}/tools/retier-bulk")
def retier_mcp_tools_bulk(connection_id: str, body: McpToolsRetierBulkBody,
                          admin: dict = Depends(admin_auth)):
    """The "Regroup in canvas" Save action: moves ALREADY-APPROVED (active)
    tools to a different tier in one request -- the bulk form of changing
    the per-row "Approved tier" dropdown, with the same side effects
    (approved_by/at re-stamped, audit, scoped manifest bump). Deliberately
    a separate endpoint from approve-bulk, which skips anything not
    quarantined so a post-OAuth review can never override another admin's
    approval; here overriding an approval is the whole point, so it's an
    explicit, separately-audited action. Only tools whose tier actually
    changes are written; quarantined/unknown names are skipped."""
    for name, tier in body.tiers.items():
        if tier not in ("read", "write", "admin"):
            raise HTTPException(400, f"tiers['{name}'] must be read|write|admin, got {tier!r}")
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")

        current = {name: (tid, op) for tid, name, op in con.run(
            """select id, tool_name, op_class from kryex.connection_tools
               where connection_id = cast(:c as uuid) and status = 'active'""",
            c=connection_id)}
        changed = []
        for name, tier in body.tiers.items():
            if name in current and current[name][1] != tier:
                tid, before = current[name]
                con.run(
                    """update kryex.connection_tools
                           set op_class = :op, approved_by = :by, approved_at = now(), updated_at = now()
                       where id = :t and status = 'active'""",
                    op=tier, by=get_current_admin_email(admin), t=tid)
                changed.append({"id": tid, "name": name, "from": before, "to": tier})
        if changed:
            policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_connection.tools_retiered_bulk",
                               {"connection_id": connection_id,
                                "changes": [{"name": c["name"], "from": c["from"], "to": c["to"]} for c in changed]})
            # Same scoped bump as approve-bulk: a tier change can flip what an
            # existing per-tool grant allows, so those users refetch.
            granted_uids = con.run(
                """select distinct principal_id from kryex.grants
                   where resource_kind = 'tool' and resource_id = any(:tids) and revoked_at is null""",
                tids=[str(c["id"]) for c in changed])
            policy.bump_manifests(con, [r[0] for r in granted_uids])
    return {"ok": True, "changed": changed}


class McpToolsApproveBulkBody(BaseModel):
    tiers: dict[str, str] = {}   # {tool_name: op_class} — the post-OAuth review canvas's final groupings


@router.post("/mcp-connections/{connection_id}/tools/approve-bulk")
def approve_mcp_tools_bulk(connection_id: str, body: McpToolsApproveBulkBody,
                           admin: dict = Depends(admin_auth)):
    """The post-OAuth review canvas's 'Activate tools' action — same
    semantics as approve_mcp_tool (op_class set, status flips to active,
    approved_by/approved_at stamped), applied to every tool the admin
    sorted in the canvas in one request instead of N. Tools are matched by
    name within this connection; anything not currently QUARANTINED
    (already approved by someone else in the meantime, or no longer
    exists) is silently skipped rather than erroring the whole batch —
    same forgiving-on-drift spirit as _run_discovery's own re-quarantine
    logic."""
    for name, tier in body.tiers.items():
        if tier not in ("read", "write", "admin"):
            raise HTTPException(400, f"tiers['{name}'] must be read|write|admin, got {tier!r}")
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")

        approved = []
        for name, tier in body.tiers.items():
            rows = con.run(
                """update kryex.connection_tools
                       set op_class = :op, status = 'active',
                           org_policy = case when :op = 'admin' and status = 'quarantined' and org_policy = 'allowed'
                                             then 'approval' else org_policy end,
                           approved_by = :by, approved_at = now(), updated_at = now()
                   where connection_id = cast(:c as uuid) and tool_name = :n and status = 'quarantined'
                   returning id""",
                op=tier, by=get_current_admin_email(admin), c=connection_id, n=name)
            if rows:
                approved.append({"id": rows[0][0], "name": name, "op_class": tier})
        if approved:
            policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_connection.tools_approved_bulk",
                               {"connection_id": connection_id, "tools": [a["name"] for a in approved]})
            # Same scoped-bump reasoning as the single-tool approve path —
            # only users who already have a grant on one of these specific
            # tools need their manifest refreshed.
            tool_ids = [str(a["id"]) for a in approved]
            granted_uids = con.run(
                """select distinct principal_id from kryex.grants
                   where resource_kind = 'tool' and resource_id = any(:tids) and revoked_at is null""",
                tids=tool_ids)
            policy.bump_manifests(con, [r[0] for r in granted_uids])
    return {"ok": True, "approved": approved}


# ── Grants ───────────────────────────────────────────────────────────────────
# resource_kind='tool' (resource_id=connection_tools.id, as text) is new —
# for per-tool MCP grants (one generic-MCP connection can have many tools,
# each individually grantable, unlike a DB connection which is granted as
# one whole unit). migrations/006's grants table was already built generic
# over resource_kind — this is a code change, not a schema change.
class GrantToolBody(BaseModel):
    user_id: str
    connection_id: str | None = None   # back-compat: implies resource_kind='connection'
    resource_kind: str = "connection"  # 'connection' | 'tool'
    resource_id: str | None = None     # required when resource_kind='tool' (connection_tools.id)
    capability: str              # none | read | write | admin
    approve_first: bool = False


@router.post("/grants")
def create_grant(body: GrantToolBody, admin: dict = Depends(admin_auth)):
    if body.capability not in policy.CAP:
        raise HTTPException(400, "bad capability")
    if body.resource_kind not in ("connection", "tool"):
        raise HTTPException(400, "resource_kind must be connection|tool")
    resource_id = body.resource_id or body.connection_id
    if not resource_id:
        raise HTTPException(400, "resource_id (or connection_id) is required")

    with db() as con:
        oid = _caller_org(con, admin)
        # The person receiving the grant must be one of this org's people too
        # (same 404 as an unknown user, so other orgs' members can't be probed).
        _assert_user_in_org(con, body.user_id, oid)
        # LIVE GAP closed: org was hardcoded to DEFAULT_ORG with no check
        # that the target connection/tool actually belongs to the caller's
        # org -- an admin in org A could grant access to a resource that
        # belongs to org B. Both kinds are scoped to the caller's own org.
        if body.resource_kind == "connection":
            owned = con.run(
                """select type from kryex.connections
                    where id = cast(:cid as uuid) and org_id = cast(:org as uuid)""",
                cid=resource_id, org=oid)
            if not owned:
                raise HTTPException(404, "connection not found")
            # REAL LIVE GAP closed: a connection-level grant on a generic_mcp
            # connection bypasses every per-tool tier/quarantine this whole
            # feature exists to enforce -- it satisfies EVERY tool at or
            # below its capability, present or future, with no admin review
            # per tool. Confirmed live: the legacy Connections page still
            # listed generic_mcp connections and let an admin grant one this
            # way; later revoking the per-tool grants the MCP Servers page
            # created left this broader grant active and silently restored
            # full access -- "revoke" did not actually revoke anything.
            # Blocked at the API itself so it can never happen again
            # regardless of which UI (or a future one) calls it.
            if owned[0][0] == "generic_mcp":
                raise HTTPException(400, "generic MCP connections only support per-tool grants — "
                                          "grant access to specific tools from the MCP Servers page instead")
        else:
            owned = con.run(
                """select 1 from kryex.connection_tools ct
                   join kryex.connections c on c.id = ct.connection_id
                   where ct.id = :tid and c.org_id = cast(:org as uuid)""",
                tid=resource_id, org=oid)
            if not owned:
                raise HTTPException(404, "tool not found")

        # One active grant per (user, resource): revoke any prior first so
        # the history stays queryable and the PDP never sees conflicts.
        con.run(
            """update kryex.grants
                  set revoked_at = now(), revoked_by = 'admin (superseded)'
                where principal_kind = 'user'
                  and principal_id = cast(:uid as uuid)
                  and resource_kind = :rk
                  and resource_id = :rid and revoked_at is null""",
            uid=body.user_id, rk=body.resource_kind, rid=str(resource_id))
        row = con.run(
            """insert into kryex.grants
                   (org_id, principal_kind, principal_id, resource_kind,
                    resource_id, capability, approve_first, scope_id,
                    created_by)
               values (cast(:org as uuid), 'user', cast(:uid as uuid),
                       :rk, :rid, :cap, :appr,
                       cast(:scope as uuid), 'admin')
               returning id""",
            org=oid, uid=body.user_id, rk=body.resource_kind, rid=str(resource_id),
            cap=body.capability, appr=body.approve_first,
            scope=_caller_root_scope(con, oid))
        gid = row[0][0]
        if body.resource_kind == "connection" and body.capability == "none":
            _drop_signin_without_access(con, body.user_id, str(resource_id))
        policy.audit_event(con, "admin", get_current_admin_email(admin), "grant.created",
                           {"grant_id": gid, "user_id": body.user_id,
                            "resource_kind": body.resource_kind, "resource_id": resource_id,
                            "capability": body.capability,
                            "approve_first": body.approve_first})
        policy.bump_manifest(con, body.user_id)
        # auto-resolve any pending access request this grant satisfies
        # (access requests are connection-level only today — tool-level
        # requests don't exist yet, so this stays scoped to that kind)
        if body.resource_kind == "connection":
            con.run(
                """update kryex.approvals
                      set status = 'approved', decided_by = 'admin (via grant)',
                          decided_at = now()
                    where kind = 'access_request' and status = 'pending'
                      and requested_by = cast(:uid as uuid)
                      and subject->>'connection_id' = :cid""",
                uid=body.user_id, cid=resource_id)
    return {"ok": True, "grant_id": gid}


class McpGrantTierBody(BaseModel):
    user_id: str
    op_class: str                      # read | write | admin — grants every APPROVED tool at this exact tier
    exclude_tool_ids: list[int] = []    # tier tools the admin unchecked for this one user
    approve_first: bool = False


def _grant_mcp_tools(con, oid: str, user_id: str, tools: "list[tuple[int, str]]",
                     approve_first: bool = False) -> list:
    """Write one per-tool grant per (tool_id, capability), superseding any
    active grant on that tool for this user (one active grant per resource).
    The single implementation behind the tier grant and an approved Inbox
    access request for an MCP connection."""
    granted = []
    scope = _caller_root_scope(con, oid)
    for tid, cap in tools:
        con.run(
            """update kryex.grants
                  set revoked_at = now(), revoked_by = 'admin (superseded)'
                where principal_kind = 'user'
                  and principal_id = cast(:uid as uuid)
                  and resource_kind = 'tool'
                  and resource_id = :rid and revoked_at is null""",
            uid=user_id, rid=str(tid))
        con.run(
            """insert into kryex.grants
                   (org_id, principal_kind, principal_id, resource_kind,
                    resource_id, capability, approve_first, scope_id, created_by)
               values (cast(:org as uuid), 'user', cast(:uid as uuid),
                       'tool', :rid, :cap, :appr, cast(:scope as uuid), 'admin')""",
            org=oid, uid=user_id, rid=str(tid), cap=cap, appr=approve_first, scope=scope)
        granted.append(tid)
    return granted


_MCP_TIER_RANK = {"read": 1, "write": 2, "admin": 3}


@router.post("/mcp-connections/{connection_id}/grant-tier")
def grant_mcp_tier(connection_id: str, body: McpGrantTierBody, admin: dict = Depends(admin_auth)):
    """Bulk per-tier grant: an admin reviewing access for a connection with
    15 tools doesn't pick them one by one — they pick a user, a tier
    (read/write/admin), and every APPROVED tool currently at that tier gets
    granted in one action. exclude_tool_ids is the one piece of real
    per-user customization this needs: a tool that's tier-READ for
    everyone else can still be withheld from THIS one user by listing its
    id here, without changing the tool's tier or anyone else's access.
    Each included tool gets the exact same (user, tool) grant create_grant
    would -- superseding any prior grant on that tool, same one-active-
    grant-per-resource invariant -- just looped, in one request."""
    if body.op_class not in ("read", "write", "admin"):
        raise HTTPException(400, "op_class must be read|write|admin")
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")
        _assert_user_in_org(con, body.user_id, oid)
        tool_rows = con.run(
            """select id from kryex.connection_tools
               where connection_id = cast(:c as uuid) and op_class = :op and status = 'active'""",
            c=connection_id, op=body.op_class)
        excluded = {int(x) for x in body.exclude_tool_ids}
        tool_ids = [int(r[0]) for r in tool_rows if int(r[0]) not in excluded]

        granted = _grant_mcp_tools(con, oid, body.user_id,
                                   [(tid, body.op_class) for tid in tool_ids],
                                   approve_first=body.approve_first)

        if granted:
            policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_tier.bulk_granted",
                               {"connection_id": connection_id, "user_id": body.user_id,
                                "op_class": body.op_class, "tool_ids": granted,
                                "excluded_tool_ids": sorted(excluded)})
            policy.bump_manifest(con, body.user_id)
    return {"ok": True, "granted_tool_ids": granted}


class McpUserToolsBody(BaseModel):
    user_id: str = ""             # exactly one of user_id / group_id
    group_id: str = ""
    grant: list[dict] = []        # [{"tool_id": int, "approve_first": bool}]
    revoke: list[int] = []        # tool ids whose active grant for this user is removed


@router.post("/mcp-connections/{connection_id}/user-tools")
def set_mcp_user_tools(connection_id: str, body: McpUserToolsBody, admin: dict = Depends(admin_auth)):
    """The Access tab's per-user editor "Apply": grants and revokes for ONE
    user on ONE connection in a single transaction, instead of N separate
    /grants + /grants/revoke round trips (each ~350ms+ against Supabase).
    Same invariants as create_grant / grant_mcp_tier: one active grant per
    (user, tool), a new one supersedes the old. The capability is always
    the tool's CURRENT approved tier, read here server-side -- never taken
    from the client -- so a grant can't be minted above a tool's tier.
    Only ACTIVE tools can be granted (quarantined ones are skipped);
    revoking works on any tool of this connection. READ/WRITE/ADMIN tools
    are granted independently: holding WRITE tools never implies the READ
    ones, the admin picks each."""
    with db() as con:
        oid = _caller_org(con, admin)
        owned = con.run(
            """select 1 from kryex.connections
               where id = cast(:c as uuid) and org_id = cast(:o as uuid) and type = 'generic_mcp'""",
            c=connection_id, o=oid)
        if not owned:
            raise HTTPException(404, "connection not found")
        if bool(body.user_id) == bool(body.group_id):
            raise HTTPException(400, "give exactly one of user_id or group_id")
        kind = "group" if body.group_id else "user"
        pid = body.group_id or body.user_id
        if kind == "group":
            _owned_group(con, oid, pid)
        else:
            # Same org rule as /admin/users (_ORG_SCOPE): legacy profiles with a
            # NULL org_id belong to DEFAULT_ORG.
            in_org = con.run(
                """select 1 from kryex.profiles
                    where user_id = cast(:u as uuid)
                      and (org_id = cast(:o as uuid)
                           or (org_id is null and cast(:o as uuid) = cast(:d as uuid)))""",
                u=pid, o=oid, d=DEFAULT_ORG)
            if not in_org:
                raise HTTPException(404, "user not found")
        tools = {int(tid): (op, st) for tid, op, st in con.run(
            """select id, op_class, status from kryex.connection_tools
               where connection_id = cast(:c as uuid)""", c=connection_id)}

        def _supersede(tid: int, by: str) -> int:
            return len(con.run(
                """update kryex.grants
                      set revoked_at = now(), revoked_by = :by
                    where principal_kind = :pk and principal_id = cast(:uid as uuid)
                      and resource_kind = 'tool' and resource_id = :rid and revoked_at is null
                   returning id""",
                by=by, pk=kind, uid=pid, rid=str(tid)))

        granted, revoked, skipped = [], [], []
        for item in body.grant:
            try:
                tid = int(item.get("tool_id"))
            except (TypeError, ValueError):
                raise HTTPException(400, "grant[].tool_id must be an integer")
            if tid not in tools or tools[tid][1] != "active" or tools[tid][0] not in ("read", "write", "admin"):
                skipped.append(tid)
                continue
            _supersede(tid, "admin (superseded)")
            con.run(
                """insert into kryex.grants
                       (org_id, principal_kind, principal_id, resource_kind,
                        resource_id, capability, approve_first, scope_id, created_by)
                   values (cast(:org as uuid), :pk, cast(:uid as uuid),
                           'tool', :rid, :cap, :appr, cast(:scope as uuid), 'admin')""",
                org=oid, pk=kind, uid=pid, rid=str(tid), cap=tools[tid][0],
                appr=bool(item.get("approve_first")), scope=_caller_root_scope(con, oid))
            granted.append({"tool_id": tid, "capability": tools[tid][0]})
        for tid in body.revoke:
            tid = int(tid)
            if tid in tools and _supersede(tid, "admin"):
                revoked.append(tid)

        if granted or revoked:
            policy.audit_event(con, "admin", get_current_admin_email(admin),
                               "mcp_group_tools.updated" if kind == "group" else "mcp_user_tools.updated",
                               {"connection_id": connection_id, f"{kind}_id": pid,
                                "granted": granted, "revoked_tool_ids": revoked})
            for u in (_group_member_ids(con, pid) if kind == "group" else [pid]):
                policy.bump_manifest(con, u)
    return {"ok": True, "granted": granted, "revoked": revoked, "skipped": skipped}


class RevokeBody(BaseModel):
    grant_id: int


@router.post("/grants/revoke")
def revoke_grant(body: RevokeBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        # LIVE GAP closed: scoped by org_id so a cross-org grant id simply
        # matches zero rows instead of being silently revoked.
        row = con.run(
            """update kryex.grants
                  set revoked_at = now(), revoked_by = 'admin'
                where id = :gid and org_id = cast(:org as uuid) and revoked_at is null
               returning principal_id, principal_kind, resource_kind, resource_id""", gid=body.grant_id, org=oid)
        if not row:
            raise HTTPException(404, "grant not found or already revoked")
        if row[0][1] == "user" and row[0][2] == "connection":
            _drop_signin_without_access(con, str(row[0][0]), row[0][3])
        policy.audit_event(con, "admin", get_current_admin_email(admin), "grant.revoked",
                           {"grant_id": body.grant_id})
        policy.bump_manifest(con, str(row[0][0]))
    return {"ok": True}


@router.get("/grants/groups")
def list_group_grants(resource_kind: str = "tool", admin: dict = Depends(admin_auth)):
    """Active grants held by GROUPS (the user list endpoint below stays
    people-only, so existing pages are unchanged)."""
    with db() as con:
        oid = _caller_org(con, admin)
        rows = con.run(
            """select g.id, g.principal_id, gr.name, g.resource_kind, g.resource_id, ct.tool_name,
                      g.capability, g.approve_first, g.created_at
                 from kryex.grants g
                 join kryex.groups gr on gr.id = g.principal_id
                 left join kryex.connection_tools ct on g.resource_kind = 'tool' and cast(ct.id as text) = g.resource_id
                where g.revoked_at is null and g.principal_kind = 'group' and g.org_id = cast(:o as uuid)
                  and g.resource_kind = :rk
                order by gr.name""", o=oid, rk=resource_kind)
    return [{"grant_id": r[0], "group_id": str(r[1]), "group": r[2], "resource_kind": r[3], "resource_id": r[4],
             "tool_name": r[5], "capability": r[6], "approve_first": r[7], "created_at": str(r[8])} for r in rows]


@router.get("/grants")
def list_grants(connection_id: str = "", resource_kind: str = "", admin: dict = Depends(admin_auth)):
    # LIVE GAP closed: this had zero org filter -- returned grants across
    # every org to any admin. Scoped by the caller's own org via g.org_id.
    #
    # resource_kind='tool' rows are now also returned (left-joined through
    # connection_tools -> its owning connection) so the MCP Servers tab can
    # fetch ?resource_kind=tool once and filter client-side by which tool
    # ids belong to the connection it's showing — same shape the existing
    # Connections page already gets for resource_kind='connection', not a
    # second response format. 'connection_id' is kept as a top-level field
    # (populated only for connection-kind rows) so the EXISTING Connections
    # page's `grants.filter(g => g.connection_id === sel)` keeps working
    # completely unchanged.
    q = """select g.id, g.principal_id, p.email, g.resource_kind, g.resource_id,
                  coalesce(c.name, ct_conn.name) as connection, ct.tool_name,
                  g.capability, g.approve_first, g.created_at
             from kryex.grants g
             join kryex.profiles p on p.user_id = g.principal_id
             left join kryex.connections c
               on g.resource_kind = 'connection' and cast(c.id as text) = g.resource_id
             left join kryex.connection_tools ct
               on g.resource_kind = 'tool' and cast(ct.id as text) = g.resource_id
             left join kryex.connections ct_conn on ct_conn.id = ct.connection_id
            where g.revoked_at is null and g.principal_kind = 'user'
              and g.org_id = cast(:org as uuid)"""
    clauses, params = [], {}
    if resource_kind:
        clauses.append("and g.resource_kind = :rk")
        params["rk"] = resource_kind
    if connection_id:
        clauses.append("and g.resource_kind = 'connection' and g.resource_id = :cid")
        params["cid"] = connection_id
    with db() as con:
        oid = _caller_org(con, admin)
        rows = con.run(q + " " + " ".join(clauses) + " order by p.email", org=oid, **params)
    return [{"grant_id": r[0], "user_id": str(r[1]), "email": r[2],
             "resource_kind": r[3], "resource_id": r[4],
             "connection_id": r[4] if r[3] == "connection" else None,
             "connection": r[5], "tool_name": r[6],
             "capability": r[7], "approve_first": r[8], "created_at": str(r[9])} for r in rows]


# ── Approvals (tool access requests + held actions) ──────────────────────────
@router.get("/approvals")
def list_approvals(status: str = "pending", admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        # A held agent call nobody decided within a day has expired (the
        # agent was told; the request no longer waits on anyone).
        con.run("""update kryex.approvals set status = 'expired'
                    where org_id = cast(:org as uuid) and kind = 'action_approval' and status = 'pending'
                      and created_at < now() - interval '24 hours'""", org=oid)
        # LIVE GAP closed: zero org filter previously -- any admin could see
        # every org's pending/decided approvals. kryex.approvals.org_id is
        # NOT NULL, now used to scope this to the caller's own org.
        rows = con.run(
            """select a.id, a.kind, a.subject, a.requested_by, p.email,
                      a.status, a.created_at
                 from kryex.approvals a
                 join kryex.profiles p on p.user_id = a.requested_by
                where a.status = :st and a.org_id = cast(:org as uuid)
                order by a.created_at desc limit 100""",
            st=status, org=oid)
    return [{"id": r[0], "kind": r[1], "subject": r[2],
             "user_id": str(r[3]), "email": r[4], "status": r[5],
             "created_at": str(r[6])} for r in rows]


class DecideBody(BaseModel):
    id: int
    approve: bool
    capability: str = "read"     # for access_request approvals


@router.post("/approvals/decide")
def decide_approval(body: DecideBody, admin: dict = Depends(admin_auth)):
    """Decide a pending approval.

    kind='access_request': approving creates the grant (unchanged).

    kind='action_approval': this is a HELD TOOL CALL — the agent already
    proposed a specific SQL statement and is blocked waiting. Approving
    must not just flip a status flag; the whole point of approve-first is
    that the call actually runs once a human signs off. So on approve we
    EXECUTE the held query right here, against the connection's real
    credentials, and store the result on the approval row — the agent's
    next retry of the identical call (matched below in gateway.py) picks
    up that stored result instead of creating another stuck pending
    approval. Denying stores no result; the agent's retry sees 'denied'
    and stops asking."""
    with db() as con:
        oid = _caller_org(con, admin)
        # LIVE GAP closed: scoped by org_id so an admin cannot decide (or
        # even discover the existence of) another org's approval.
        row = con.run(
            """select kind, subject, requested_by from kryex.approvals
                where id = :id and status = 'pending' and org_id = cast(:org as uuid)""",
            id=body.id, org=oid)
        if not row:
            raise HTTPException(404, "approval not found or already decided")
        kind, subject, uid = row[0][0], row[0][1], str(row[0][2])

        if kind == "action_approval" and body.approve and subject.get("kind") == "connector":
            from . import connectors as _connectors
            result = _connectors.run_approved_call(con, subject, uid)
            subject = {**subject, "result": result}
            policy.audit_event(con, "admin", get_current_admin_email(admin), "tool.decision",
                               {"connection": subject.get("connection"), "tool": subject.get("tool"),
                                "decision": "allow", "via": "approval", "approval_id": body.id,
                                "args_hash": subject.get("args_hash"), "ok": result.get("ok")},
                               session_id=subject.get("session_id"))
        elif kind == "action_approval" and body.approve:
            cid = subject.get("connection_id")
            # Also confirm the held connection still belongs to this org --
            # otherwise a cross-org connection_id could get its SQL executed
            # here using another tenant's credentials.
            conn_row = con.run(
                """select type, credentials from kryex.connections
                    where id = cast(:cid as uuid) and org_id = cast(:org as uuid)""",
                cid=cid, org=oid)
            if not conn_row:
                raise HTTPException(404, "connection no longer exists")
            ctype = conn_row[0][0]
            creds = crypto_vault.open_creds(con, oid, conn_row[0][1] or {})
            from . import connection_signin
            person = connection_signin.person_mode(ctype, creds)
            run_creds, signin_err = creds, None
            if person:
                # Runs as the person who asked, with their own sign-in.
                uc = connection_signin.user_creds(con, cid, uid, oid, creds, ctype)
                if uc["ok"]:
                    run_creds = uc["creds"]
                else:
                    signin_err = {"ok": False, "error": "the person's sign-in to this connection is missing or expired; "
                                                        "they need to sign in again and repeat the request"}
            if ctype in (BROWSER_CONN_TYPE, WEB_RESEARCH_CONN_TYPE):
                # Nothing runs on the server: approving lets the person's own
                # desktop perform the action when the agent continues.
                subject = {**subject, "result": {"ok": True, "approved_action": True}}
                policy.audit_event(
                    con, "admin", get_current_admin_email(admin), "tool.decision",
                    {"connection": subject.get("connection"), "tool": subject.get("tool"),
                     "decision": "allow", "via": "approval", "approval_id": body.id, "url": subject.get("url")},
                    session_id=subject.get("session_id"))
            elif ctype == data_sources.DATADOG:
                result = signin_err or data_sources.datadog_call(run_creds or {}, subject.get("tool", ""), subject.get("args") or {})
                subject = {**subject, "result": result}
                policy.audit_event(
                    con, "admin", get_current_admin_email(admin), "tool.decision",
                    {"connection": subject.get("connection"),
                     "tool": subject.get("tool"), "decision": "allow",
                     "via": "approval", "approval_id": body.id,
                     "args_hash": subject.get("args_hash"),
                     "ok": result.get("ok")},
                    session_id=subject.get("session_id"))
            elif ctype == "generic_mcp":
                # Same real execution path as gateway.py's live ALLOW
                # branch (policy.mcp_execute) — approving a held generic-
                # MCP call must actually run it and store the result here,
                # exactly like the SQL branch below already does; without
                # this, the agent's retry (gateway.py's dedup check looks
                # for "result" in the subject) would see status='approved'
                # forever with no result and stay stuck at pending_approval.
                result = policy.mcp_execute(
                    con, oid, cid, subject.get("tool", ""),
                    subject.get("args") or {}, subject.get("op_class", "admin"))
                subject = {**subject, "result": result}
                policy.audit_event(
                    con, "admin", get_current_admin_email(admin), "tool.decision",
                    {"connection": subject.get("connection"),
                     "tool": subject.get("tool"), "decision": "allow",
                     "via": "approval", "approval_id": body.id,
                     "args_hash": subject.get("args_hash"),
                     "ok": result.get("ok")},
                    session_id=subject.get("session_id"))
            else:
                result = signin_err or policy.db_execute(ctype, run_creds, subject.get("sql", ""),
                                                         read_only=subject.get("op_class") == "read")
                subject = {**subject, "result": result}
                policy.audit_event(
                    con, "admin", get_current_admin_email(admin), "tool.decision",
                    {"connection": subject.get("connection"),
                     "tool": subject.get("tool"), "decision": "allow",
                     "via": "approval", "approval_id": body.id,
                     "sql_head": subject.get("sql", "")[:200],
                     "ok": result.get("ok")},
                    session_id=subject.get("session_id"))

        # Approving a request for connection access creates the grant FIRST, and hands over the deciding admin's own
        # identity (create_grant is an endpoint function: called bare it received FastAPI's Depends placeholder instead
        # of an admin and crashed with a 500 -- and, because the approval used to be marked approved before this ran,
        # left the request "approved" with no grant behind it). If the grant cannot be made the request stays pending.
        if kind == "access_request" and body.approve:
            ctype_row = con.run(
                """select type from kryex.connections
                    where id = cast(:c as uuid) and org_id = cast(:o as uuid)""",
                c=subject["connection_id"], o=oid)
            if ctype_row and ctype_row[0][0] == "generic_mcp":
                # MCP servers are granted per tool (a connection-level grant is
                # refused for them by create_grant), so this used to fail with a
                # 400 and grant nothing. Grant every active tool at or below the
                # approved tier, each at its own tier -- what the server's Access
                # tab tier grant does.
                cap_rank = _MCP_TIER_RANK.get(body.capability, 0)
                if cap_rank == 0:
                    raise HTTPException(400, "choose read, write or admin to grant an MCP server")
                tool_rows = con.run(
                    """select id, op_class from kryex.connection_tools
                        where connection_id = cast(:c as uuid) and status = 'active'""",
                    c=subject["connection_id"])
                tools = [(int(r[0]), r[1]) for r in tool_rows
                         if 0 < _MCP_TIER_RANK.get(r[1], 0) <= cap_rank]
                if not tools:
                    raise HTTPException(400, "this MCP server has no approved tools at or below that tier yet")
                _grant_mcp_tools(con, oid, uid, tools)
                policy.audit_event(con, "admin", get_current_admin_email(admin), "mcp_tier.bulk_granted",
                                   {"connection_id": subject["connection_id"], "user_id": uid,
                                    "op_class": body.capability, "tool_ids": [t for t, _ in tools],
                                    "via": "approval", "approval_id": body.id})
                policy.bump_manifest(con, uid)
            else:
                create_grant(GrantToolBody(
                    user_id=uid, connection_id=subject["connection_id"],
                    capability=body.capability), admin)

        con.run(
            """update kryex.approvals
                  set status = :st, decided_by = :who, decided_at = now(),
                      subject = cast(:subj as jsonb)
                where id = :id""",
            st="approved" if body.approve else "denied", id=body.id, who=get_current_admin_email(admin),
            subj=json.dumps(subject))
        policy.audit_event(con, "admin", get_current_admin_email(admin), "approval.decided",
                           {"approval_id": body.id, "approved": body.approve,
                            "kind": kind})
        # Live: the person's desktop is waiting on this (it continues the
        # conversation by itself). Its own check catches anything missed.
        policy.notify_user_event(uid, {"type": "approval", "id": body.id,
                                       "status": "approved" if body.approve else "denied", "kind": kind})
        # Tell the person who asked (approved or declined). Background, never raises, never affects this answer.
        notify.approval_answered(con, body.id, uid, kind, subject, body.approve, body.capability)
    return {"ok": True}


# ── Org structure (scopes, teams, chart) ─────────────────────────────────────
class ScopeBody(BaseModel):
    name: str
    kind: str = "team"           # dept | team | project
    parent_id: str = ROOT_SCOPE


@router.post("/scopes")
def create_scope(body: ScopeBody, admin: dict = Depends(admin_auth)):
    if body.kind not in ("dept", "team", "project"):
        raise HTTPException(400, "kind must be dept|team|project")
    with db() as con:
        oid = _caller_org(con, admin)
        # ScopeBody's default parent_id is the hardcoded ROOT_SCOPE constant
        # (a Pydantic default is fixed at class-definition time, so it can't
        # itself be per-caller) -- that sentinel value means "my org's root
        # scope," resolved for real here so a non-default-org caller who
        # never overrode parent_id lands under THEIR org's root, not the
        # original org's.
        parent_id = (_caller_root_scope(con, oid)
                    if body.parent_id == ROOT_SCOPE else body.parent_id)
        row = con.run(
            """insert into kryex.scopes (org_id, parent_id, kind, name)
               values (cast(:org as uuid), cast(:parent as uuid), :kind, :name)
               on conflict (org_id, parent_id, name) do nothing
               returning id""",
            org=oid, parent=parent_id, kind=body.kind,
            name=body.name)
        if not row:
            raise HTTPException(409, "a sibling scope with that name exists")
        policy.audit_event(con, "admin", get_current_admin_email(admin), "scope.created",
                           {"scope_id": str(row[0][0]), "name": body.name,
                            "kind": body.kind, "parent": body.parent_id})
    return {"ok": True, "id": str(row[0][0])}


class AssignBody(BaseModel):
    user_id: str
    scope_id: str
    role: str = "developer"      # builtin role name


@router.post("/org/assign")
def assign_user(body: AssignBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        role = con.run(
            """select id from kryex.roles
                where org_id is null and name = :name""", name=body.role)
        if not role:
            raise HTTPException(400, f"unknown role '{body.role}'")
        # LIVE GAP closed: previously bound a user to any scope_id supplied,
        # with no check it belongs to the caller's own org -- confirm it
        # here before binding.
        scope_row = con.run(
            """select 1 from kryex.scopes
                where id = cast(:sid as uuid) and org_id = cast(:org as uuid)""",
            sid=body.scope_id, org=oid)
        if not scope_row:
            raise HTTPException(404, "scope not found")
        # ...and the person must be one of this org's people (checked before
        # their existing placement is removed below).
        _assert_user_in_org(con, body.user_id, oid)
        # A user sits in ONE scope on the chart: replace prior placements.
        con.run(
            """delete from kryex.role_bindings
                where principal_kind = 'user'
                  and principal_id = cast(:uid as uuid)""", uid=body.user_id)
        con.run(
            """insert into kryex.role_bindings
                   (principal_kind, principal_id, role_id, scope_id)
               values ('user', cast(:uid as uuid), :rid,
                       cast(:sid as uuid))
               on conflict do nothing""",
            uid=body.user_id, rid=str(role[0][0]), sid=body.scope_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "org.assigned",
                           {"user_id": body.user_id, "scope_id": body.scope_id,
                            "role": body.role})
    return {"ok": True}


@router.get("/org/tree")
def org_tree(admin: dict = Depends(admin_auth)):
    """Everything the org-chart canvas needs in one call: the scope tree,
    every user with their placement + role, and a per-user access summary
    (model count + per-connection capability)."""
    with db() as con:
        oid = _caller_org(con, admin)
        org_row = con.run("select name from kryex.orgs where id = cast(:org as uuid)", org=oid)
        org_name = org_row[0][0] if org_row else "Your organization"
        # LIVE GAP closed: scopes were pulled from a hardcoded DEFAULT_ORG
        # with no override even accepted -- now the caller's own org.
        scopes = con.run(
            """select id, parent_id, kind, name from kryex.scopes
                where org_id = cast(:org as uuid) order by created_at""",
            org=oid)
        # profiles.org_id is nullable and not yet backfilled for existing
        # accounts (Phase 1 of org-per-signup assigns it going forward) --
        # a NULL row is, by the same read-time convention used everywhere
        # else in this codebase, treated as belonging to the shared
        # DEFAULT_ORG. Once every profile has a real org_id this OR clause
        # becomes a no-op.
        # LIVE GAP closed: the displayed role ignored kryex.admins entirely
        # and fell back to the literal string "developer" for anyone with
        # no kryex.role_bindings row -- which is EVERYONE today, since
        # nothing has ever written to that table (it's a designed-but-
        # unused per-scope RBAC layer, a separate concept from console-
        # admin status). A real console admin (e.g. a tenant's admin #0,
        # created by app/tenancy.py's join_org_as_admin) was shown as a
        # plain "Developer" with no way to tell them apart from anyone
        # else. kryex.admins membership now takes priority when present.
        users = con.run(
            """select p.user_id, p.email, p.status, p.created_at,
                      rb.scope_id, r.name, a.status
                 from kryex.profiles p
                 left join kryex.role_bindings rb
                        on rb.principal_kind = 'user'
                       and rb.principal_id = p.user_id
                 left join kryex.roles r on r.id = rb.role_id
                 left join kryex.admins a
                        on a.user_id = p.user_id and a.org_id = cast(:org as uuid)
                       and a.status <> 'revoked'
                where p.org_id = cast(:org as uuid)
                   or (p.org_id is null and cast(:org as uuid) = cast(:default as uuid))
                order by p.email""",
            org=oid, default=DEFAULT_ORG)
        # LIVE GAP closed: multi-org admins are real (kryex.admins has
        # allowed one person to administer more than one org since
        # migration 010, and this session added the picker to actually
        # use it) -- but this org's chart is built entirely from
        # kryex.profiles, which represents ENGINEER placement, not admin
        # membership. An admin whose own engineer profile lives in a
        # DIFFERENT org (the common shape: they signed up once, somewhere,
        # then were later made admin of a second org they have no
        # engineer profile in) was a real, active admin who simply never
        # appeared on their own org's chart -- access worked correctly,
        # the chart just lied about who was there. Any admin of this org
        # not already covered by the profiles query above is added here,
        # at the scope root, with no scope_id (no team placement makes
        # sense for someone with no engineer profile in this org at all).
        covered = {str(u[0]) for u in users}
        admin_only = con.run(
            """select user_id, email, status, created_at from kryex.admins
                where org_id = cast(:org as uuid) and status <> 'revoked'""",
            org=oid)
        extra_admins = [a for a in admin_only if str(a[0]) not in covered]
        model_counts = dict(
            (str(r[0]), r[1]) for r in con.run(
                """select user_id, count(*) from kryex.user_model_access
                    group by user_id"""))
        open_models = con.run(
            """select count(*) from kryex.gateway_models
                where enabled and open_to_all
                  and (org_id is null or org_id = cast(:org as uuid))""", org=oid)[0][0]
        tool_grants = con.run(
            """select g.principal_id, c.name, g.capability, g.approve_first
                 from kryex.grants g
                 join kryex.connections c on cast(c.id as text) = g.resource_id
                where g.revoked_at is null and g.principal_kind = 'user'
                  and g.resource_kind = 'connection'""")
    tg = {}
    for uid, cname, cap, appr in tool_grants:
        tg.setdefault(str(uid), []).append(
            {"connection": cname, "capability": cap, "approve_first": appr})
    return {
        "org_name": org_name,
        "scopes": [{"id": str(s[0]),
                    "parent_id": str(s[1]) if s[1] else None,
                    "kind": s[2], "name": s[3]} for s in scopes],
        "users": [{"user_id": str(u[0]), "email": u[1], "status": u[2],
                   "created_at": str(u[3]),
                   "scope_id": str(u[4]) if u[4] else None,
                   "role": "admin" if u[6] else (u[5] or "developer"),
                   "models": model_counts.get(str(u[0]), 0) + open_models,
                   "tools": tg.get(str(u[0]), [])} for u in users] + [
                  {"user_id": str(a[0]), "email": a[1], "status": a[2],
                   "created_at": str(a[3]), "scope_id": None, "role": "admin",
                   "models": model_counts.get(str(a[0]), 0) + open_models,
                   "tools": tg.get(str(a[0]), [])} for a in extra_admins],
    }


_SEAL_ON_READ = {"at": 0.0}


def _seal_now(force: bool = False) -> None:
    """Seal anything pending before the log is read, so what an admin sees is sealed.
    At most every few seconds per server (the page polls every 5s); always when forced
    (verify, export). Its own connection: sealing commits its own transaction. Never raises."""
    import time as _t
    if not force and _t.time() - _SEAL_ON_READ["at"] < 4:
        return
    _SEAL_ON_READ["at"] = _t.time()
    try:
        from . import audit_seal as _audit_seal
        with db() as c:
            _audit_seal.seal_all(c, max_rounds=5)
    except Exception:
        pass


@router.get("/audit")
def audit_log(limit: int = 100, kind: str = "", session_id: str = "", admin: dict = Depends(admin_auth)):
    # LIVE GAP closed: zero org filter previously -- any admin could see
    # every org's entire audit trail. audit_events.org_id is NOT NULL,
    # now used to scope this to the caller's own org.
    _seal_now()
    q = """select id, ts, actor_kind, actor_id, kind, session_id, payload,
                  prev_hash, hash, seq, seal_hash, sealed_at
             from kryex.audit_events where org_id = cast(:org as uuid)"""
    with db() as con:
        args = {"org": _caller_org(con, admin)}
        if kind:
            q += " and kind = :kind"; args["kind"] = kind
        if session_id:
            q += " and session_id = :sid"; args["sid"] = session_id
        q += " order by id desc limit :lim"; args["lim"] = min(limit, 500)
        rows = con.run(q, **args)
    return [{"id": r[0], "ts": str(r[1]), "actor_kind": r[2],
             "actor_id": r[3], "kind": r[4], "session_id": r[5],
             "payload": r[6], "prev_hash": r[7], "hash": r[8],
             "seq": r[9], "seal": r[10], "sealed_at": str(r[11]) if r[11] else None}
            for r in rows]


@router.get("/audit/integrity")
def audit_integrity(manual: bool = False, admin: dict = Depends(admin_auth)):
    """Check this org's whole audit chain: every event's seal recomputed, the numbering and
    links, and every signed checkpoint. Seals anything pending first. Read-only otherwise."""
    from . import audit_seal as _audit_seal
    _seal_now(force=True)
    with db() as con:
        oid = _caller_org(con, admin)
        res = _audit_seal.verify(con, oid, seal_first=False)
        # The page's automatic check on open isn't worth an event; a click, or a break, is.
        if manual or res["status"] == "broken":
            try:
                from . import policy as _policy
                _policy.audit_event(con, "admin", get_current_admin_email(admin), "audit.verified",
                                    {"status": res["status"], "events": res["events"],
                                     "problems": len(res["problems"])}, org_id=oid)
            except Exception:
                pass
    return res


@router.get("/audit/export")
def audit_export(date_from: str = "", date_to: str = "", admin: dict = Depends(admin_auth)):
    """A signed JSON-lines export of this org's audit chain (optionally a date range), with
    every checkpoint and the public key, for scripts/verify_audit_export.py or an auditor."""
    from fastapi.responses import StreamingResponse
    from . import audit_seal as _audit_seal
    from datetime import date as _date
    def _d(v):
        if not v:
            return None
        try:
            return _date.fromisoformat(v[:10]).isoformat()
        except ValueError:
            raise HTTPException(422, "Dates must be YYYY-MM-DD.")
    f, t = _d(date_from), _d(date_to)
    with db() as con:
        oid = _caller_org(con, admin)
        try:
            from . import policy as _policy
            _policy.audit_event(con, "admin", get_current_admin_email(admin), "audit.exported",
                                {"from": f, "to": t}, org_id=oid)
        except Exception:
            pass
    _seal_now(force=True)

    def gen():
        with db() as con:
            yield from _audit_seal.export_lines(con, oid, f, t)

    name = f"kryex-audit-{oid[:8]}-{(f or 'start')}-{(t or 'now')}.jsonl"
    return StreamingResponse(gen(), media_type="application/x-ndjson",
                             headers={"Content-Disposition": f'attachment; filename="{name}"'})


@router.get("/audit/public-key")
def audit_public_key(admin: dict = Depends(admin_auth)):
    """The key checkpoints and exports are signed with -- keep a copy outside Kryex."""
    from .main import PUB_KEY_PEM
    pem = PUB_KEY_PEM if isinstance(PUB_KEY_PEM, str) else PUB_KEY_PEM.decode()
    import hashlib as _h
    return {"public_key_pem": pem, "fingerprint": _h.sha256(pem.strip().encode()).hexdigest()[:32]}


# ── Audit search: the whole history, server-side ────────────────────────────
# GET /audit above returns the latest <=500 rows and the console used to filter that window
# in the browser, so anything older was unreachable. /audit/search filters, counts and pages
# the caller's ENTIRE org history in SQL: keyset pages on id desc, exact totals while cheap,
# and per-dimension facets (each facet ignores its own filter, so a dropdown always shows what
# picking another value would give). Every query is pinned to the caller's org by
# _caller_org; user input only ever travels as bind parameters -- the SQL text below is built
# from fixed fragments chosen by which filters are present, never from the values themselves.
AUDIT_GROUPS = ("tool", "access", "connection", "approval", "mcp", "connector", "artifact", "other")
AUDIT_ACTOR_KINDS = ("agent", "admin", "user", "system")
AUDIT_SEARCH_MAX = 500
AUDIT_EXACT_TOTAL_MAX = 50_000      # count exactly up to here; beyond it, the planner's estimate
AUDIT_FACET_WINDOW = 50_000         # facets scan at most this many (most recent) matching rows
AUDIT_SEARCH_TIMEOUT = "20s"        # a pathological payload search can't hold a connection forever
AUDIT_SESSION_MAX = 10_000

# Same bucketing as the console's kindGroup() (app/audit/page.jsx) -- keep the two in step.
_AU_GROUP = """(case when starts_with(e.kind, 'tool.') then 'tool'
       when starts_with(e.kind, 'grant.') or starts_with(e.kind, 'access_request.') then 'access'
       when starts_with(e.kind, 'connection.') then 'connection'
       when starts_with(e.kind, 'approval.') then 'approval'
       when e.kind ~ '^mcp_(connection|tool|tier|user_tools)\\.' then 'mcp'
       when starts_with(e.kind, 'connector.') then 'connector'
       when starts_with(e.kind, 'artifact.') or starts_with(e.kind, 'artifact_policy.') then 'artifact'
       else 'other' end)"""
# Same as the console's isDenial().
_AU_DENY = "(lower(coalesce(e.payload->>'decision', '')) in ('deny', 'denied', 'denied_by_policy'))"
# Team = the actor's scope name, exactly as the console derived it from /admin/org/tree:
# actor email -> kryex.profiles (this org; NULL org = DEFAULT_ORG) -> role_bindings scope ->
# that org's scope name; the root scope, no placement or an unknown email is 'Unassigned';
# admin actors have no placement and form their own pseudo-team '__admin__'.
_AU_TEAM = "(case when e.actor_kind = 'admin' then '__admin__' else coalesce(tm.team, 'Unassigned') end)"
_AU_TEAM_CTE = """team_map as (
    select distinct on (lower(p.email)) lower(p.email) as email,
           case when s.id is null or s.name = 'root' then 'Unassigned' else s.name end as team
      from kryex.profiles p
      left join kryex.role_bindings rb
             on rb.principal_kind = 'user' and rb.principal_id = p.user_id
      left join kryex.scopes s
             on s.id = rb.scope_id and s.org_id = cast(:org as uuid)
     where p.email is not null
       and (p.org_id = cast(:org as uuid)
            or (p.org_id is null and cast(:org as uuid) = cast(:default_org as uuid)))
     order by lower(p.email), (s.id is null or s.name = 'root'), s.name)"""
_AU_TEAM_JOIN = " left join team_map tm on tm.email = lower(e.actor_id)"
_AU_COLS = ("e.id, e.ts, e.actor_kind, e.actor_id, e.kind, e.session_id, e.payload, "
            "e.prev_hash, e.hash, e.seq, e.seal_hash, e.sealed_at")


def _au_event(r) -> dict:
    """One event in the exact shape GET /admin/audit returns."""
    return {"id": r[0], "ts": str(r[1]), "actor_kind": r[2], "actor_id": r[3], "kind": r[4],
            "session_id": r[5], "payload": r[6], "prev_hash": r[7], "hash": r[8],
            "seq": r[9], "seal": r[10], "sealed_at": str(r[11]) if r[11] else None}


def _au_like(text: str) -> str:
    """A case-insensitive 'contains' pattern with LIKE's own wildcards taken literally."""
    return "%" + text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _au_day(v: str, name: str):
    from datetime import date as _date
    v = (v or "").strip()
    if not v:
        return None
    try:
        return _date.fromisoformat(v[:10])
    except ValueError:
        raise HTTPException(422, f"{name} must be YYYY-MM-DD.")


def _au_filters(org: str, q: str = "", kind: str = "", group: str = "", actor_kind: str = "",
                actor: str = "", outcome: str = "", session_id: str = "", date_from: str = "",
                date_to: str = "", team: str = "", client: str = "") -> dict:
    """Validated filters -> {'shared': [sql], 'dims': {dimension: sql}, 'args': {...}, 'team': bool}.
    'shared' always applies (org, text, session, date range); each 'dims' entry is one facet
    dimension, left out when computing that dimension's own facet."""
    from datetime import timedelta as _td
    group, actor_kind, outcome = (group or "").strip(), (actor_kind or "").strip(), (outcome or "").strip().lower()
    if group and group not in AUDIT_GROUPS:
        raise HTTPException(422, f"group must be one of {', '.join(AUDIT_GROUPS)}")
    if actor_kind and actor_kind not in AUDIT_ACTOR_KINDS:
        raise HTTPException(422, f"actor_kind must be one of {', '.join(AUDIT_ACTOR_KINDS)}")
    if outcome and outcome not in ("deny", "allow"):
        raise HTTPException(422, "outcome must be deny or allow")
    d_from, d_to = _au_day(date_from, "date_from"), _au_day(date_to, "date_to")
    if d_from and d_to and d_from > d_to:
        raise HTTPException(422, "date_from is after date_to")
    shared = ["e.org_id = cast(:org as uuid)"]
    args = {"org": org}
    q = (q or "").strip()[:200]
    if q:
        shared.append("(e.kind ilike :q or e.actor_id ilike :q or coalesce(e.session_id, '') ilike :q"
                      " or e.payload::text ilike :q)")
        args["q"] = _au_like(q)
    if session_id:
        shared.append("e.session_id = :sid"); args["sid"] = session_id
    if d_from:   # whole UTC days, both ends inclusive
        shared.append("e.ts >= cast(:dfrom as timestamptz)"); args["dfrom"] = f"{d_from.isoformat()}T00:00:00+00:00"
    if d_to:
        shared.append("e.ts < cast(:dto as timestamptz)"); args["dto"] = f"{(d_to + _td(days=1)).isoformat()}T00:00:00+00:00"
    # client: events from the desktop app or from web machines (app/client_filter.py; fixed SQL, no input in it).
    from . import client_filter as _cf
    if _cf.audit_scope(client):
        shared.append(_cf.audit_scope(client))
    dims = {}
    if kind:
        dims["group"] = "e.kind = :kind"; args["kind"] = kind
    elif group:
        dims["group"] = f"{_AU_GROUP} = :grp"; args["grp"] = group
    if actor_kind:
        dims["actor_kind"] = "e.actor_kind = :akind"; args["akind"] = actor_kind
    if outcome:
        dims["outcome"] = _AU_DENY if outcome == "deny" else f"not {_AU_DENY}"
    if actor:
        dims["actor"] = "e.actor_id = :actor"; args["actor"] = actor
    if team:
        dims["team"] = f"{_AU_TEAM} = :team"; args["team"] = team; args["default_org"] = DEFAULT_ORG
    return {"shared": shared, "dims": dims, "args": args, "team": bool(team), "range": (d_from, d_to)}


def _au_from(f: dict, with_team: bool) -> tuple:
    """(cte prefix, from clause) -- the team join only when something needs it."""
    if with_team:
        return "with " + _AU_TEAM_CTE + " ", "from kryex.audit_events e" + _AU_TEAM_JOIN
    return "", "from kryex.audit_events e"


def _au_where(f: dict) -> str:
    return " and ".join(f["shared"] + list(f["dims"].values()))


def _au_page(con, f: dict, limit: int, cursor: int = 0, since_id: int = 0) -> tuple:
    """One keyset page, newest first. Returns (events, next_cursor)."""
    args = dict(f["args"])
    cte, frm = _au_from(f, f["team"])
    where = _au_where(f)
    if cursor:
        where += " and e.id < :cursor"; args["cursor"] = cursor
    if since_id:
        where += " and e.id > :since"; args["since"] = since_id
    args["lim"] = limit + 1
    rows = con.run(f"{cte}select {_AU_COLS} {frm} where {where} order by e.id desc limit :lim", **args)
    more = len(rows) > limit
    rows = rows[:limit]
    return [_au_event(r) for r in rows], (rows[-1][0] if more and rows else None)


def _au_estimate(con, sql: str, args: dict) -> int | None:
    try:
        plan = con.run("explain (format json) " + sql, **args)[0][0]
        if isinstance(plan, str):
            plan = json.loads(plan)
        return int(plan[0]["Plan"]["Plan Rows"])
    except Exception:
        return None


def _au_total(con, f: dict):
    """Exact count up to AUDIT_EXACT_TOTAL_MAX; past that {'approx': n} (planner estimate)."""
    args = dict(f["args"])
    cte, frm = _au_from(f, f["team"])
    where = _au_where(f)
    args["cap"] = AUDIT_EXACT_TOTAL_MAX + 1
    n = con.run(f"{cte}select count(*) from (select 1 {frm} where {where} limit :cap) x", **args)[0][0]
    if n <= AUDIT_EXACT_TOTAL_MAX:
        return int(n)
    est = _au_estimate(con, f"{cte}select 1 {frm} where {where}", {k: v for k, v in args.items() if k != "cap"})
    return {"approx": max(int(n), est or 0)}


def _au_facets(con, f: dict) -> tuple:
    """Every facet in ONE scan of the rows matching the shared filters (most recent
    AUDIT_FACET_WINDOW of them): each row carries one flag per active dimension, and each
    facet counts the rows whose OTHER flags all hold. Returns (facets, total_or_None, sampled);
    the total is exact whenever the window covered every row."""
    args = dict(f["args"]); args["default_org"] = DEFAULT_ORG; args["win"] = AUDIT_FACET_WINDOW + 1
    dims = ("group", "actor_kind", "outcome", "actor", "team")
    flags = ", ".join(f"({f['dims'].get(d, 'true')}) as f_{d}" for d in dims)
    def others(d):
        return " and ".join(f"f_{o}" for o in dims if o != d)
    every = " and ".join(f"f_{d}" for d in dims)
    sql = f"""with {_AU_TEAM_CTE},
        base as (
          select {_AU_GROUP} as g, e.actor_kind as ak,
                 case when {_AU_DENY} then 'deny' else 'allow' end as o,
                 e.actor_id as a, {_AU_TEAM} as t, {flags}
            from kryex.audit_events e{_AU_TEAM_JOIN}
           where {" and ".join(f["shared"])}
           order by e.id desc limit :win)
        select case when grouping(g) = 0 then 'group' when grouping(ak) = 0 then 'actor_kind'
                    when grouping(o) = 0 then 'outcome' when grouping(a) = 0 then 'actor'
                    when grouping(t) = 0 then 'team' else 'all' end as facet,
               coalesce(g, ak, o, a, t) as val,
               count(*) filter (where {others('group')}),
               count(*) filter (where {others('actor_kind')}),
               count(*) filter (where {others('outcome')}),
               count(*) filter (where {others('actor')}),
               count(*) filter (where {others('team')}),
               count(*) filter (where {every}),
               count(*)
          from base
         group by grouping sets ((g), (ak), (o), (a), (t), ())"""
    col = {"group": 2, "actor_kind": 3, "outcome": 4, "actor": 5, "team": 6}
    out = {"groups": {}, "actor_kinds": {}, "outcomes": {"deny": 0, "allow": 0}, "actors": [], "teams": []}
    total, scanned = 0, 0
    for r in con.run(sql, **args):
        facet, val = r[0], r[1]
        if facet == "all":
            total, scanned = int(r[7]), int(r[8])
            continue
        n = int(r[col[facet]])
        if not n:
            continue
        if facet == "group":
            out["groups"][val] = n
        elif facet == "actor_kind":
            out["actor_kinds"][val] = n
        elif facet == "outcome":
            out["outcomes"][val] = n
        elif facet == "actor" and val is not None:
            out["actors"].append({"actor_id": val, "n": n})
        elif facet == "team":
            out["teams"].append({"team": val, "n": n})
    out["actors"] = sorted(out["actors"], key=lambda x: (-x["n"], x["actor_id"]))[:50]
    out["teams"].sort(key=lambda x: (-x["n"], x["team"]))
    sampled = scanned > AUDIT_FACET_WINDOW
    if sampled:
        out["window"] = AUDIT_FACET_WINDOW
    return out, (None if sampled else total), sampled


class _au_timeout:
    """Bound the search queries on this connection when a free-text search is in play (the
    one filter whose cost grows with payload size; everything else is org-indexed and cheap),
    then put the setting back -- the pooled connection outlives the request. No BEGIN/COMMIT
    here: the caller's transaction (if any) is left exactly as it was."""
    def __init__(self, con, active: bool = True):
        self.con, self.prev, self.active = con, None, active

    def __enter__(self):
        if not self.active:
            return self
        self.prev = self.con.run("select current_setting('statement_timeout'), "
                                 "set_config('statement_timeout', :t, false)", t=AUDIT_SEARCH_TIMEOUT)[0][0]
        return self

    def __exit__(self, et, ev, tb):
        if self.active and et is None:
            self.con.run("select set_config('statement_timeout', :t, false)", t=self.prev or "0")
        # On an error db() discards the connection, setting and all.
        return False


@router.get("/audit/search")
def audit_search(q: str = "", kind: str = "", group: str = "", actor_kind: str = "", actor: str = "",
                 outcome: str = "", session_id: str = "", date_from: str = "", date_to: str = "",
                 team: str = "", cursor: int = 0, since_id: int = 0, limit: int = 100,
                 facets: bool = True, client: str = "", admin: dict = Depends(admin_auth)):
    """Search the caller's whole audit history. Newest first; `cursor` (an event id) returns
    the page after it, `since_id` only events newer than it (the console's live poll).
    Totals and facets cover every page (skip them with facets=false when only paging)."""
    limit = max(1, min(int(limit or 100), AUDIT_SEARCH_MAX))
    _seal_now()
    with db() as con:
        org = _caller_org(con, admin)
        f = _au_filters(org, q, kind, group, actor_kind, actor, outcome, session_id, date_from, date_to, team, client)
        with _au_timeout(con, "q" in f["args"]):
            events, next_cursor = _au_page(con, f, limit, max(0, int(cursor or 0)), max(0, int(since_id or 0)))
            out = {"events": events, "next_cursor": next_cursor}
            if facets:
                fac, total, sampled = _au_facets(con, f)
                out["facets"] = fac
                out["total"] = total if total is not None else _au_total(con, f)
    return out


@router.get("/audit/session/{session_id}")
def audit_session(session_id: str, admin: dict = Depends(admin_auth)):
    """Every event of one session in the caller's org, oldest first (the session timeline)."""
    with db() as con:
        org = _caller_org(con, admin)
        rows = con.run(f"""select {_AU_COLS} from kryex.audit_events e
                            where e.org_id = cast(:org as uuid) and e.session_id = :sid
                            order by e.id limit :lim""", org=org, sid=session_id, lim=AUDIT_SESSION_MAX + 1)
    return {"session_id": session_id, "events": [_au_event(r) for r in rows[:AUDIT_SESSION_MAX]],
            "truncated": len(rows) > AUDIT_SESSION_MAX}


def audit_check_event(row: dict, prev_seal: str | None, org_id: str) -> dict:
    """Pure check of ONE sealed event (audit_seal row dict): its seal recomputed with
    audit_seal.row_seal, and its seal_prev against the seal of the event before it in the org
    chain (`prev_seal`; the org's genesis value for #1; None when that event is missing)."""
    from . import audit_seal as _audit_seal
    seq = row.get("seq")
    if seq is None:
        return {"id": row.get("id"), "sealed": False, "seq": None, "seal_ok": None, "link_ok": None, "prev_seq": None}
    seq = int(seq)
    seal_ok = _audit_seal.row_seal(row, seq, row.get("seal_prev") or "") == (row.get("seal_hash") or "")
    expected = _audit_seal.genesis(org_id) if seq == 1 else prev_seal
    link_ok = expected is not None and (row.get("seal_prev") or "") == expected
    out = {"id": row.get("id"), "sealed": True, "seq": seq, "seal_ok": seal_ok, "link_ok": link_ok,
           "prev_seq": seq - 1 if seq > 1 else None}
    if not seal_ok:
        out["detail"] = "the event's contents no longer match its seal"
    elif not link_ok:
        out["detail"] = ("the event before it is missing" if expected is None
                         else "this event does not point at the event before it")
    return out


@router.get("/audit/event/{event_id}/verify")
def audit_event_verify(event_id: int, admin: dict = Depends(admin_auth)):
    """Re-check one event: its seal and its link to the previous event. Read-only."""
    from . import audit_seal as _audit_seal
    with db() as con:
        org = _caller_org(con, admin)
        rows = con.run(f"select {_audit_seal._COLS} from kryex.audit_events "
                       "where id = :i and org_id = cast(:org as uuid)", i=event_id, org=org)
        row, prev_seal = (_audit_seal._row(rows[0]) if rows else None), None
        if row and row.get("seq") is not None and int(row["seq"]) > 1:
            p = con.run("select seal_hash from kryex.audit_events where org_id = cast(:org as uuid) and seq = :s",
                        org=org, s=int(row["seq"]) - 1)
            prev_seal = p[0][0] if p else None
    if not row:
        raise HTTPException(404, "No such event in this organization.")
    return audit_check_event(row, prev_seal, org)


def audit_summary(payload) -> str:
    """One-line payload summary -- the console's summarize(), for the CSV."""
    if isinstance(payload, str):
        try:
            payload = json.loads(payload)
        except ValueError:
            return payload[:110]
    if not isinstance(payload, dict):
        return ""
    p, bits = payload, []
    for k, up in (("connection", False), ("tool", False), ("decision", True), ("capability", True),
                  ("url", False)):
        if p.get(k):
            bits.append(str(p[k]).upper() if up else str(p[k]))
    if p.get("sql_head"):
        bits.append(f"sql: {p['sql_head']}")
    if p.get("name") and not p.get("connection"):
        bits.append(str(p["name"]))
    for k in ("scope", "role", "status"):
        if p.get(k):
            bits.append(str(p[k]))
    if bits:
        return " · ".join(bits)
    s = json.dumps(p, separators=(",", ":"), ensure_ascii=False)
    return s[:110] + "…" if len(s) > 110 else s


AUDIT_CSV_COLUMNS = ("ID", "Timestamp", "Actor kind", "Actor", "Event kind", "Outcome", "Summary",
                     "Payload", "Session", "Chain #", "Seal", "Sealed at")


def audit_csv_rows(con, f: dict, batch: int = 2000):
    """Every row matching `f`, newest first, as CSV cell lists (formula-injection-safe)."""
    from .insights_api import _cell
    cursor = 0
    while True:
        events, cursor = _au_page(con, f, batch, cursor)
        for e in events:
            p = e["payload"]
            if isinstance(p, str):
                try:
                    p = json.loads(p)
                except ValueError:
                    pass
            d = str((p or {}).get("decision") or "").lower() if isinstance(p, dict) else ""
            yield [_cell(v) for v in (
                e["id"], e["ts"], e["actor_kind"], e["actor_id"], e["kind"],
                "deny" if d in ("deny", "denied", "denied_by_policy") else "allow",
                audit_summary(p), json.dumps(p, ensure_ascii=False, sort_keys=True),
                e["session_id"] or "", e["seq"] if e["seq"] is not None else "", e["seal"] or "",
                e["sealed_at"] or "")]
        if not cursor:
            break


@router.get("/audit/search/export")
def audit_search_export(q: str = "", kind: str = "", group: str = "", actor_kind: str = "", actor: str = "",
                        outcome: str = "", session_id: str = "", date_from: str = "", date_to: str = "",
                        team: str = "", format: str = "csv", client: str = "", admin: dict = Depends(admin_auth)):
    """Every event matching the search filters as CSV, streamed (the signed, verifiable
    export is /audit/export -- this one is for spreadsheets)."""
    import csv as _csv
    import io as _io
    from datetime import datetime as _dt, timezone as _tz
    from fastapi.responses import StreamingResponse
    if (format or "csv").lower() != "csv":
        raise HTTPException(422, "format must be csv")
    with db() as con:
        org = _caller_org(con, admin)
        f = _au_filters(org, q, kind, group, actor_kind, actor, outcome, session_id, date_from, date_to, team, client)
        try:
            policy.audit_event(con, "admin", get_current_admin_email(admin), "audit.exported_csv",
                               {"filters": {k: v for k, v in (
                                   ("q", q), ("kind", kind), ("group", group), ("actor_kind", actor_kind),
                                   ("actor", actor), ("outcome", outcome), ("session_id", session_id),
                                   ("date_from", date_from), ("date_to", date_to), ("team", team)) if v}},
                               org_id=org)
        except Exception:
            pass
    _seal_now()

    def gen():
        buf = _io.StringIO()
        w = _csv.writer(buf, lineterminator="\n")
        w.writerow(AUDIT_CSV_COLUMNS)
        yield "﻿" + buf.getvalue()
        with db() as con:
            with _au_timeout(con, "q" in f["args"]):
                for cells in audit_csv_rows(con, f):
                    buf.seek(0); buf.truncate()
                    w.writerow(cells)
                    yield buf.getvalue()

    stamp = _dt.now(_tz.utc).strftime("%Y%m%d-%H%M")
    d_from, d_to = f["range"]   # validated dates only -- nothing raw reaches the header
    rng = (f"-{d_from.isoformat() if d_from else 'start'}-to-{d_to.isoformat() if d_to else 'now'}"
           if (d_from or d_to) else "")
    name = f"kryex-audit-search-{org[:8]}{rng}-{stamp}.csv"
    return StreamingResponse(gen(), media_type="text/csv; charset=utf-8",
                             headers={"Content-Disposition": f'attachment; filename="{name}"',
                                      "Cache-Control": "no-store"})


def _anomaly_acks(con, org_id: str) -> dict:
    rows = con.run(
        """select fingerprint, status, note, acted_by, acted_at
             from kryex.anomaly_acks where org_id = cast(:o as uuid)""",
        o=org_id)
    return {r[0]: {"status": r[1], "note": r[2], "acted_by": r[3], "acted_at": str(r[4])}
            for r in rows}


@router.get("/anomalies")
def anomalies(hours: int = 24, org_id: str = "", include_reviewed: bool = False, admin: dict = Depends(admin_auth)):
    """Five heuristics over the audit trail — see app/anomaly.py for what each
    one means and why it exists. Computed fresh on every call (no worker
    infrastructure exists in this service; every other feature here is
    request-driven the same way), so this is a few indexed queries, not a
    background scan — safe to call as often as the console wants to poll it.

    `hours` is clamped so a request cannot ask for an unbounded table scan;
    24h is what every detector's own window reasoning assumes.

    A finding an admin has already acted on (POST /anomalies/ack) is left
    out of `findings` so the page doesn't keep showing something already
    handled — findings aren't stored rows, so this is a content-hash lookup
    against kryex.anomaly_acks, not a status flip on anything. Pass
    `include_reviewed=true` to also get the reviewed ones back, for the
    Security page's "Reviewed" toggle.
    """
    from . import anomaly as _anomaly
    win = max(1, min(int(hours), 168))
    with db() as con:
        # LIVE GAP closed: org_id used to be trusted straight from the
        # query string -- now resolved from the caller's own identity;
        # the param is still accepted but ignored for scoping.
        oid = _caller_org(con, admin)
        findings = _anomaly.run_all(con, oid, hours=win)
        acks = _anomaly_acks(con, oid)
    for f in findings:
        f["ack"] = acks.get(f["fingerprint"])
    active = [f for f in findings if not f["ack"]]
    reviewed = [f for f in findings if f["ack"]]
    return {
        "window_hours": win, "count": len(active), "findings": active,
        "reviewed_count": len(reviewed),
        "reviewed": reviewed if include_reviewed else [],
    }


class AnomalyAckBody(BaseModel):
    fingerprint: str
    kind: str = ""
    status: str = "resolved"   # 'resolved' | 'dismissed'
    note: str = ""


@router.post("/anomalies/ack")
def ack_anomaly(b: AnomalyAckBody, org_id: str = "", admin: dict = Depends(admin_auth)):
    """Record an admin's call on one finding. Upserts on (org_id,
    fingerprint) — re-acking the same finding (e.g. changing resolved ->
    dismissed) overwrites the previous decision rather than stacking rows;
    only the latest call on a given finding matters."""
    if b.status not in ("resolved", "dismissed"):
        raise HTTPException(400, "status must be 'resolved' or 'dismissed'")
    with db() as con:
        oid = _caller_org(con, admin)
        con.run(
            """insert into kryex.anomaly_acks
                   (org_id, fingerprint, kind, status, note, acted_by)
               values (cast(:o as uuid), :fp, :kind, :status, :note, 'admin')
               on conflict (org_id, fingerprint) do update
                   set status = excluded.status, note = excluded.note,
                       acted_by = excluded.acted_by, acted_at = now()""",
            o=oid, fp=b.fingerprint, kind=b.kind, status=b.status, note=b.note)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "anomaly.reviewed",
                            {"fingerprint": b.fingerprint, "kind": b.kind,
                             "status": b.status, "note": b.note}, org_id=oid)
    return {"ok": True}


@router.delete("/anomalies/ack")
def unack_anomaly(fingerprint: str, org_id: str = "", admin: dict = Depends(admin_auth)):
    """Reopen a previously-reviewed finding — puts it back in the active
    list on the next fetch."""
    with db() as con:
        oid = _caller_org(con, admin)
        con.run(
            """delete from kryex.anomaly_acks
                where org_id = cast(:o as uuid) and fingerprint = :fp""",
            o=oid, fp=fingerprint)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "anomaly.reopened",
                            {"fingerprint": fingerprint}, org_id=oid)
    return {"ok": True}


# ── Team invites (the design-partner path: invite an ENGINEER into this
#    org, not a console admin -- see migration 012 and app/tenancy.py) ───────
class TeamInviteBody(BaseModel):
    email: str


@router.post("/team/invite")
def invite_team_member(body: TeamInviteBody, admin: dict = Depends(admin_auth)):
    """Invite an email to join the caller's org as an ordinary engineer.

    Reuses the exact invite-link/email machinery already proven live for
    console-admin invites (_issue_invite_link, _send_invite_email) -- same
    Supabase generate_link + Vercel-relayed send, different copy and a
    different outcome once the invite is completed: verify_supabase_user
    checks kryex.pending_org_invites for this email BEFORE deciding whether
    a first-ever signup should get a brand-new org (see app/tenancy.py). No
    kryex.admins row is created here -- that's a console-operator concept,
    kept separate on purpose, same as everywhere else in this codebase.

    Requires a real per-admin Bearer session, not the legacy break-glass
    token -- an invite needs a real person to attribute it to
    (pending_org_invites.invited_by is NOT NULL), and the break-glass path
    has no underlying Supabase user_id to use."""
    email = body.email.strip().lower()
    if not email or "@" not in email:
        raise HTTPException(422, "valid email required")
    # LIVE INCIDENT: this used to re-fetch `admin` from the _current_admin
    # ContextVar here, shadowing the correctly-passed parameter with a
    # call guaranteed to return None under real HTTP dispatch -- see the
    # ContextVar note above admin_api.py's _caller_org.
    inviter_id = (admin or {}).get("user_id")
    if not inviter_id:
        raise HTTPException(400, "sign in with your own admin account to invite teammates")

    with db() as con:
        oid = _caller_org(con, admin)
        # Deliberately still blocked, unlike platform_api.onboard_tenant's
        # equivalent check (relaxed this session): kryex.profiles.org_id is
        # what the DESKTOP APP's license issuance reads to decide which
        # org governs an engineer's agent -- a single column, not a
        # membership table. An admin can genuinely belong to more than one
        # org today (kryex.admins was designed for that from the start,
        # migration 010), but an ENGINEER cannot yet: there is no org
        # picker in kryex-desktop, and no membership model underneath one.
        # Relaxing this here would silently let a second org's invite
        # reassign someone's existing engineer license out from under
        # them. Revisit together if/when engineer-side multi-org membership
        # is actually built.
        existing_profile = con.run(
            "select org_id from kryex.profiles where lower(email) = :e", e=email)
        if existing_profile:
            raise HTTPException(409, "this email already has a Kryex account")

        _, invite_link = _issue_invite_link(email)
        # Sent before committing, same ordering principle as invite_admin:
        # a failed send must never leave a pending_org_invites row that
        # looks like it reached someone when it didn't.
        _send_invite_email(email, invite_link, get_current_admin_email(admin),
                           kind="team_member")

        con.run(
            """insert into kryex.pending_org_invites (email, org_id, invited_by)
               values (:e, cast(:o as uuid), cast(:by as uuid))
               on conflict (email) do update
                   set org_id = excluded.org_id, invited_by = excluded.invited_by,
                       created_at = now()""",
            e=email, o=oid, by=inviter_id)
        policy.audit_event(con, "admin", get_current_admin_email(admin), "team.invited",
                           {"email": email, "org_id": oid}, org_id=oid)
    return {"ok": True, "email": email, "org_id": oid}
