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
import json

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .admin_api import (admin_auth, get_current_admin_email, _caller_org,
                        _issue_invite_link, _send_invite_email)
from .main import db
from . import policy, tenancy, notify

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
    for k in ("host", "database", "user", "password"):
        if not credentials.get(k):
            raise HTTPException(400, f"credentials.{k} required")
    credentials.setdefault("port", policy._default_port(ctype))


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
]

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
            row = con.run("""select credentials from kryex.connections
                              where id = cast(:id as uuid)""", id=body.id)
        if row:
            creds = {**(row[0][0] or {}), **{k: v for k, v in creds.items() if v}}
    if body.type == BROWSER_CONN_TYPE:
        _validate_browser_conn_input(creds)
        return {"ok": True}
    if body.type == WEB_RESEARCH_CONN_TYPE:
        _validate_web_research_conn_input(creds)
        return {"ok": True}
    _validate_conn_input(body.type, creds)
    return policy.db_test(body.type, creds)


@router.post("/connections")
def create_connection(body: ConnBody, admin: dict = Depends(admin_auth)):
    is_browser = body.type == BROWSER_CONN_TYPE
    is_web_research = body.type == WEB_RESEARCH_CONN_TYPE
    if is_browser:
        _validate_browser_conn_input(body.credentials)
    elif is_web_research:
        _validate_web_research_conn_input(body.credentials)
    else:
        _validate_conn_input(body.type, body.credentials)
        # Prove the connection works BEFORE registering — a dead connection
        # in the registry would surface to developers as confusing tool
        # failures. No equivalent live check exists for a domain policy.
        t = policy.db_test(body.type, body.credentials)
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
            org=_caller_org(con, admin), type=body.type, name=body.name,
            descr=body.description, creds=json.dumps(body.credentials))
        cid = str(row[0][0])
        if is_browser or is_web_research:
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


_SAFE_CRED_FIELDS = ("host", "port", "database", "user")  # never 'password'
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
                        where g.resource_kind = 'connection'
                          and g.resource_id = cast(c.id as text)
                          and g.revoked_at is null)                  as grants
                 from kryex.connections c
                where c.org_id = cast(:org as uuid)
                order by c.name""", org=oid)
    return [{"id": str(r[0]), "name": r[1], "description": r[2],
             "type": r[3], "status": r[4], "created_at": str(r[5]),
             "last_introspected_at": str(r[6]) if r[6] else None,
             "credentials": _safe_creds(r[3], r[7] or {}),
             "tools": r[8], "grants": r[9]} for r in rows]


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
        ctype, old_name, existing_creds = row[0][0], row[0][1], (row[0][2] or {})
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
            else:
                merged = {**existing_creds, **{k: v for k, v in body.credentials.items() if v}}
                _validate_conn_input(ctype, merged)
                t = policy.db_test(ctype, merged)
                if not t.get("ok"):
                    raise HTTPException(400, f"connection test failed: {t.get('error')}")
            con.run("""update kryex.connections
                          set credentials = cast(:c as jsonb),
                              last_introspected_at = now()
                        where id = cast(:id as uuid)""",
                    c=json.dumps(merged), id=body.id)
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


def _bump_all_manifests(con):
    uids = con.run("select user_id from kryex.profiles where status='active'")
    for (uid,) in uids:
        policy.bump_manifest(con, str(uid))


# ── Grants ───────────────────────────────────────────────────────────────────
class GrantToolBody(BaseModel):
    user_id: str
    connection_id: str
    capability: str              # none | read | write | admin
    approve_first: bool = False


@router.post("/grants")
def create_grant(body: GrantToolBody, admin: dict = Depends(admin_auth)):
    if body.capability not in policy.CAP:
        raise HTTPException(400, "bad capability")
    with db() as con:
        oid = _caller_org(con, admin)
        # LIVE GAP closed: org was hardcoded to DEFAULT_ORG with no check
        # that the target connection actually belongs to the caller's org
        # -- an admin in org A could grant access to a connection that
        # belongs to org B. Both are now scoped to the caller's own org.
        conn_row = con.run(
            """select 1 from kryex.connections
                where id = cast(:cid as uuid) and org_id = cast(:org as uuid)""",
            cid=body.connection_id, org=oid)
        if not conn_row:
            raise HTTPException(404, "connection not found")
        # One active grant per (user, connection): revoke any prior first so
        # the history stays queryable and the PDP never sees conflicts.
        con.run(
            """update kryex.grants
                  set revoked_at = now(), revoked_by = 'admin (superseded)'
                where principal_kind = 'user'
                  and principal_id = cast(:uid as uuid)
                  and resource_kind = 'connection'
                  and resource_id = :cid and revoked_at is null""",
            uid=body.user_id, cid=body.connection_id)
        row = con.run(
            """insert into kryex.grants
                   (org_id, principal_kind, principal_id, resource_kind,
                    resource_id, capability, approve_first, scope_id,
                    created_by)
               values (cast(:org as uuid), 'user', cast(:uid as uuid),
                       'connection', :cid, :cap, :appr,
                       cast(:scope as uuid), 'admin')
               returning id""",
            org=oid, uid=body.user_id, cid=body.connection_id,
            cap=body.capability, appr=body.approve_first,
            scope=_caller_root_scope(con, oid))
        gid = row[0][0]
        policy.audit_event(con, "admin", get_current_admin_email(admin), "grant.created",
                           {"grant_id": gid, "user_id": body.user_id,
                            "connection_id": body.connection_id,
                            "capability": body.capability,
                            "approve_first": body.approve_first})
        policy.bump_manifest(con, body.user_id)
        # auto-resolve any pending access request this grant satisfies
        con.run(
            """update kryex.approvals
                  set status = 'approved', decided_by = 'admin (via grant)',
                      decided_at = now()
                where kind = 'access_request' and status = 'pending'
                  and requested_by = cast(:uid as uuid)
                  and subject->>'connection_id' = :cid""",
            uid=body.user_id, cid=body.connection_id)
    return {"ok": True, "grant_id": gid}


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
               returning principal_id""", gid=body.grant_id, org=oid)
        if not row:
            raise HTTPException(404, "grant not found or already revoked")
        policy.audit_event(con, "admin", get_current_admin_email(admin), "grant.revoked",
                           {"grant_id": body.grant_id})
        policy.bump_manifest(con, str(row[0][0]))
    return {"ok": True}


@router.get("/grants")
def list_grants(connection_id: str = "", admin: dict = Depends(admin_auth)):
    # LIVE GAP closed: this had zero org filter -- returned grants across
    # every org to any admin. Scoped by the caller's own org via g.org_id.
    q = """select g.id, g.principal_id, p.email, g.resource_id, c.name,
                  g.capability, g.approve_first, g.created_at
             from kryex.grants g
             join kryex.profiles p on p.user_id = g.principal_id
             left join kryex.connections c on cast(c.id as text) = g.resource_id
            where g.revoked_at is null and g.principal_kind = 'user'
              and g.resource_kind = 'connection' and g.org_id = cast(:org as uuid)"""
    with db() as con:
        oid = _caller_org(con, admin)
        rows = (con.run(q + " and g.resource_id = :cid order by p.email",
                        cid=connection_id, org=oid)
                if connection_id else con.run(q + " order by p.email", org=oid))
    return [{"grant_id": r[0], "user_id": str(r[1]), "email": r[2],
             "connection_id": r[3], "connection": r[4], "capability": r[5],
             "approve_first": r[6], "created_at": str(r[7])} for r in rows]


# ── Approvals (tool access requests + held actions) ──────────────────────────
@router.get("/approvals")
def list_approvals(status: str = "pending", admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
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

        if kind == "action_approval" and body.approve:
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
            ctype, creds = conn_row[0][0], conn_row[0][1]
            result = policy.db_execute(ctype, creds, subject.get("sql", ""))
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
            create_grant(GrantToolBody(
                user_id=uid, connection_id=subject["connection_id"],
                capability=body.capability), admin)

        con.run(
            """update kryex.approvals
                  set status = :st, decided_by = 'admin', decided_at = now(),
                      subject = cast(:subj as jsonb)
                where id = :id""",
            st="approved" if body.approve else "denied", id=body.id,
            subj=json.dumps(subject))
        policy.audit_event(con, "admin", get_current_admin_email(admin), "approval.decided",
                           {"approval_id": body.id, "approved": body.approve,
                            "kind": kind})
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


@router.get("/audit")
def audit_log(limit: int = 100, kind: str = "", session_id: str = "", admin: dict = Depends(admin_auth)):
    # LIVE GAP closed: zero org filter previously -- any admin could see
    # every org's entire audit trail. audit_events.org_id is NOT NULL,
    # now used to scope this to the caller's own org.
    q = """select id, ts, actor_kind, actor_id, kind, session_id, payload,
                  prev_hash, hash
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
             "payload": r[6], "prev_hash": r[7], "hash": r[8]}
            for r in rows]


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
