"""
Kryex policy engine (PDP) + manifest resolver + audit writer.

This is the single decision engine described in Architecture Spec v1.0 Â§3.2:
the Tool Proxy (gateway /v1/tools/call), the control plane (admin_api), and —
later — the local runtime all ask the same three questions here:

    classify_sql(sql)                       what class of operation is this?
    resolve(con, user_id, connection_id, c) may THIS user do THIS class here?
    build_manifest(con, user_id)            what should this user's agent see?

Design invariants (see migrations/006):
  * default DENY — no grant row means no access
  * explicit 'none' grant beats everything (explicit deny > allow)
  * most-specific resource wins: tool > tool_class > connection
  * approve_first on the winning grant turns ALLOW into PENDING_APPROVAL
  * every decision is audit-able: resolve() returns the grant that fired and
    a human-readable reason, and audit_event() hash-chains it per session
"""
import contextvars
import hashlib
import json
import logging
import re
import time

import pg8000.native

from . import crypto_vault as _crypto_vault

log = logging.getLogger("kryex.policy")
from . import mcp_client as _mcp_client

CAP = {"none": 0, "read": 1, "write": 2, "admin": 3}
DEFAULT_ORG = "00000000-0000-0000-0000-000000000001"

# Where a genuinely first-ever signup with NO pending invite lands, as an
# ordinary engineer -- individual developers downloading kryex-desktop
# from the website with no company/team behind them yet. Deliberately
# NOT the same thing as the old (pre-invite-only) org-per-signup default:
# that gave every uninvited signup its OWN brand-new org, uncontrolled and
# unbounded. This is ONE admin-managed org (kryex.admins already has a
# real person watching it), matching how a free tier is actually meant to
# work -- self-serve access, but not self-serve TENANT CREATION. Every
# invite-only org (a real design partner) is completely unaffected: this
# constant is ONLY ever consulted as the last-resort fallback when
# tenancy.pending_invite() finds nothing at all -- see app/main.py's
# verify_supabase_user.
FREE_ORG = "32b85f71-cf17-4cb1-b330-fb587d37839a"   # "kryex-free-users"

def pg_connect(creds: dict, timeout=10):
    """Open a connection to a REGISTERED (customer) database using the
    registry credentials — used by the connection test and the tool proxy.
    Never used for Kryex's own DB (that's main.db())."""
    return pg8000.native.Connection(
        creds["user"], host=creds["host"], port=int(creds.get("port", 5432)),
        database=creds["database"], password=creds["password"],
        timeout=timeout, ssl_context=True)


# â”€â”€ Multi-database support  â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# One governed 'query' tool, several wire protocols. A connection's `type`
# maps to a driver family; anything wire-compatible shares a family (TiDB
# and MariaDB speak MySQL protocol; Supabase and CockroachDB speak Postgres).
# MSSQL/Oracle are NOT here on purpose — no bundled driver yet, and faking
# support would surface as confusing runtime failures instead of an honest
# "not yet" at registration time.
DB_FAMILIES = {
    "postgres": "pg", "supabase": "pg", "cockroachdb": "pg",
    "mysql": "mysql", "tidb": "mysql", "mariadb": "mysql",
    "databricks": "databricks",      # HTTPS Statement Execution API (app/data_sources.py)
}
SUPPORTED_DB_TYPES = sorted(DB_FAMILIES)


def _default_port(ctype: str) -> int:
    fam = DB_FAMILIES.get(ctype, "pg")
    if fam == "databricks":
        return 443
    if fam == "mysql":
        return 4000 if ctype == "tidb" else 3306
    return 5432


def _mysql_connect(creds: dict, timeout=10):
    import pymysql  # pure-python, in requirements; imported lazily so the
    #                 postgres path never depends on it being importable
    return pymysql.connect(
        host=creds["host"], port=int(creds.get("port") or 3306),
        user=creds["user"], password=creds["password"],
        database=creds["database"], connect_timeout=timeout,
        read_timeout=timeout * 4, write_timeout=timeout * 4,
        ssl={"ssl": True} if creds.get("ssl", True) else None,
        autocommit=True)


def db_execute(ctype: str, creds: dict, sql: str, row_cap: int = 200, read_only: bool = False) -> dict:
    """Execute SQL against a registered connection of any supported type.
    Returns the tool-proxy result shape: {ok, columns, rows, row_count,
    truncated} on success, {ok: False, error} on failure. Never raises."""
    fam = DB_FAMILIES.get(ctype or "postgres")
    if fam is None:
        return {"ok": False, "error": f"unsupported connection type '{ctype}'"}
    if fam == "databricks":
        from . import data_sources
        return data_sources.databricks_execute(creds, sql, row_cap=row_cap)
    try:
        if fam == "pg":
            con = pg_connect(creds)
            try:
                if read_only:
                    # A call graded READ runs where the database itself refuses
                    # any write (sql_guard layer 4) -- even one hidden in a function.
                    con.run("START TRANSACTION READ ONLY")
                rows = con.run(sql)
                cols = [c["name"] for c in (con.columns or [])]
                rc = (con.row_count if con.row_count is not None
                      and con.row_count >= 0 else len(rows or []))
                if read_only:
                    try:
                        con.run("ROLLBACK")
                    except Exception:
                        pass
            finally:
                con.close()
        else:
            con = _mysql_connect(creds)
            try:
                cur = con.cursor()
                if read_only:
                    cur.execute("START TRANSACTION READ ONLY")
                cur.execute(sql)
                cols = [d[0] for d in (cur.description or [])]
                rows = list(cur.fetchall()) if cur.description else []
                rc = cur.rowcount if cur.rowcount >= 0 else len(rows)
                if read_only:
                    try:
                        con.rollback()
                    except Exception:
                        pass
                cur.close()
            finally:
                con.close()
        out_rows = [[None if v is None else str(v) for v in r]
                    for r in (rows or [])[:row_cap]]
        return {"ok": True, "columns": cols, "rows": out_rows,
                "row_count": rc, "truncated": bool(rows and len(rows) > row_cap)}
    except Exception as e:
        return {"ok": False, "error": str(e)[:500]}


def db_test(ctype: str, creds: dict) -> dict:
    """Live connectivity test. {ok, latency_ms} or {ok: False, error}."""
    import time as _t
    t0 = _t.time()
    r = db_execute(ctype, creds, "select 1", row_cap=1)
    ms = int((_t.time() - t0) * 1000)
    if r.get("ok"):
        return {"ok": True, "latency_ms": ms}
    return {"ok": False, "error": r.get("error", "unknown"), "latency_ms": ms}


# ── Generic MCP execution ─────────────────────────────────────────────────────
# Shared by gateway.py's live /v1/tools/call ALLOW path and org_api.py's
# decide_approval (approving a held generic-MCP call must actually RUN it
# and store the result, exactly like the SQL path's db_execute call already
# does there — a single implementation, not two, so the two call sites
# can never quietly drift apart on credential selection or secret
# redaction). Neither caller needs mcp_client/crypto_vault details of its
# own; both just get back the same {ok, content, is_error, truncated} or
# {ok: False, error} shape db_execute's callers already expect from a
# tool-proxy result.
_MCP_RESPONSE_SIZE_CAP = 200_000   # bytes, same "context not a dump" spirit as db_execute's row_cap


def build_mcp_headers(con, org_id: str, cid: str) -> tuple[dict, list]:
    """Every credential row registered on this connection is just a header
    to send on EVERY call — there is no tier dimension here at all (see
    migration 027's own comment for the real-world research behind
    removing it: no MCP server or gateway anywhere scopes a credential by
    which TOOL is being called; Kryex's read/write/admin tiering is a
    separate, user-facing policy question, entirely independent of which
    upstream secret gets used — there is exactly one set of credentials
    per connection, used for every call regardless of who's calling or
    what they're calling). Returns (headers_dict, secret_values) — the
    secret list is for the caller's own redaction scan, not reused here.
    A connection with zero rows (a genuinely public server) returns
    ({}, []), which is correct, not degraded.

    auth_mode='oauth' connections (migration 029) take a completely
    different path here: the single outbound credential is a live,
    lazily-refreshed OAuth access token (oauth_broker.ensure_fresh_token)
    instead of a static connection_credentials row. Deliberately a local
    import — oauth_broker pulls in main.db, and importing it at this
    module's top would risk a load-order cycle policy.py has never had to
    care about before; every other cross-module import in this codebase
    that touches main.db is deferred the same way."""
    auth_mode_row = con.run("select auth_mode from kryex.connections where id = cast(:c as uuid)", c=cid)
    auth_mode = auth_mode_row[0][0] if auth_mode_row else "headers"
    if auth_mode == "oauth":
        from . import oauth_broker as _oauth_broker
        result = _oauth_broker.ensure_fresh_token(con, org_id, cid)
        if not result["ok"]:
            return {}, []
        token = result["access_token"]
        return {"Authorization": f"{_oauth_broker.auth_scheme(result['token_type'])} {token}".strip()}, [token]

    rows = con.run(
        """select enc_blob, auth_header_name, auth_scheme
           from kryex.connection_credentials where connection_id = cast(:c as uuid)""",
        c=cid)
    headers, secrets = {}, []
    for enc_blob, auth_header_name, auth_scheme in rows:
        try:
            secret = _crypto_vault.decrypt_secret(con, org_id, enc_blob)
        except _crypto_vault.VaultError:
            continue
        token = secret.get("token", "")
        if not token:
            continue
        value = f"{auth_scheme} {token}".strip() if auth_scheme else token
        headers[auth_header_name] = value
        secrets.append(token)
    return headers, secrets


def _redact_mcp_secrets(obj, secrets: list):
    """Treats the upstream MCP's response as untrusted: scans it for any
    credential value on this connection (not just the one actually used —
    an error payload could echo a DIFFERENT tier's secret) and redacts
    before this is ever returned to a client or written to the audit log."""
    if not secrets:
        return obj
    text = json.dumps(obj)
    for s in secrets:
        if s and len(s) >= 6:
            text = text.replace(s, "[REDACTED]")
    try:
        return json.loads(text)
    except Exception:
        return obj


def _explain_mcp_failure(con, cid: str, error) -> str:
    """Raw error + what it means for an org MCP server, so the agent tells
    the user the right thing (who must act) instead of guessing. The shared
    sign-in / credentials belong to an admin, never to the user."""
    from . import connector_health as _ch
    err = str(error or "unknown error")
    try:
        row = con.run("select name, auth_mode from kryex.connections where id = cast(:c as uuid)", c=cid)
        name, mode = (row[0][0], row[0][1]) if row else ("This server", "headers")
        kind = _ch.classify(err)
        if kind == "auth":
            hint = (f"{name} rejected the shared sign-in. A Kryex admin needs to reconnect it in the admin console "
                    f"(MCP Servers → {name} → Reconnect sign-in). The user can't fix this themselves; do not retry."
                    if mode == "oauth" else
                    f"{name} rejected the credentials configured for it. A Kryex admin needs to update them in the "
                    f"admin console (MCP Servers → {name}). The user can't fix this themselves; do not retry.")
        elif kind in ("forbidden", "rate_limited", "unavailable", "not_found"):
            hint = _ch.advice(kind, name, err)
        else:
            return err
        return f"{err} — {hint}"
    except Exception:
        return err


def mcp_execute(con, org_id: str, cid: str, tool: str, args: dict, required: str,
                timeout: int = 30) -> dict:
    """Actually calls a real generic-MCP tool server-to-server: builds the
    connection's configured headers (same set for every call — see
    build_mcp_headers), establishes a session (initialize), calls the
    tool, caps the response size, and redacts every known secret from the
    result. `required` is accepted for the caller's own audit/signature
    symmetry with the rest of this module but no longer selects anything
    here — access control already happened in resolve()/_resolve_from_rows
    before this function is ever called; by the time execution reaches
    here the call is already authorized. Never raises ->
    {"ok": True, "content", "is_error", "truncated"} or
    {"ok": False, "error"}."""
    row = con.run(
        """select endpoint, allow_insecure_transport from kryex.connections
           where id = cast(:c as uuid)""", c=cid)
    if not row:
        return {"ok": False, "error": "connection no longer exists"}
    endpoint, allow_insecure = row[0]

    headers, secrets_to_scrub = build_mcp_headers(con, org_id, cid)

    # Session-based servers reject tools/call with no prior initialize —
    # not every real server is stateless, so this always establishes one
    # fresh rather than assuming it isn't needed.
    init = _mcp_client.initialize(endpoint, headers, timeout=timeout, allow_insecure=allow_insecure)
    if not init["ok"]:
        return {"ok": False, "error": _explain_mcp_failure(con, cid, f"could not establish session: {init['error']}")}
    out = _mcp_client.call_tool(endpoint, headers, init.get("session_id"), tool, args,
                                timeout=timeout, allow_insecure=allow_insecure)
    if not out["ok"]:
        return {"ok": False, "error": _explain_mcp_failure(con, cid, out.get("error"))}

    content = out.get("content") or []
    truncated = False
    if len(json.dumps(content)) > _MCP_RESPONSE_SIZE_CAP:
        combined = "".join(
            (b.get("text") or "") for b in content if isinstance(b, dict) and b.get("type") == "text"
        )
        content = [{"type": "text", "text": combined[:_MCP_RESPONSE_SIZE_CAP]}]
        truncated = True
    content = _redact_mcp_secrets(content, secrets_to_scrub)
    return {"ok": True, "content": content, "is_error": out.get("is_error", False), "truncated": truncated}


# â”€â”€ SQL classifier â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# Fail closed: anything we can't confidently call read/write is 'admin'.
# Transaction-control verbs are read-class: they can't touch data by
# themselves (the statements INSIDE the transaction each get classified on
# their own — multi-statement = worst class wins), and every /v1/tools/call
# runs on a fresh connection anyway so a lone BEGIN is a no-op. Without
# this, an agent that politely opens a transaction before its INSERT gets
# told it needs ADMIN for the BEGIN — observed live, very confusing.
_READ_KW = {"select", "show", "explain", "table", "values",
            "begin", "commit", "rollback", "savepoint", "release",
            "start", "end", "abort"}
_WRITE_KW = {"insert", "update", "merge", "copy"}
# delete is grouped with DDL on purpose: destroying rows is the exact action
# the vertical-slice demo must block for read/write-only users.
_ADMIN_KW = {"delete", "drop", "alter", "truncate", "create", "grant",
             "revoke", "vacuum", "reindex", "cluster", "comment", "set",
             "call", "do", "lock", "reset", "security"}


def _strip_sql(sql: str) -> str:
    """Remove comments and string literals so keyword sniffing can't be fooled
    by  /* delete */ select ...  or  select 'drop table' ..."""
    out, i, n = [], 0, len(sql)
    while i < n:
        ch = sql[i]
        if ch == "-" and sql[i:i + 2] == "--":
            j = sql.find("\n", i)
            i = n if j < 0 else j + 1
        elif ch == "/" and sql[i:i + 2] == "/*":
            j = sql.find("*/", i)
            i = n if j < 0 else j + 2
        elif ch == "'":
            j = i + 1
            while j < n:
                if sql[j] == "'" and sql[j:j + 2] == "''":
                    j += 2
                elif sql[j] == "'":
                    break
                else:
                    j += 1
            out.append("''")
            i = j + 1
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def classify_sql(sql: str, ctype: str | None = None) -> str:
    """Return 'read' | 'write' | 'admin' for a SQL string (multi-statement =
    the most privileged class of any statement — one governed call can't
    smuggle a DROP behind a SELECT). ctype picks the parser's SQL dialect."""
    return classify_statements(sql_statements(sql, ctype))


def classify_statements(stmts: list) -> str:
    """The op class ('read' | 'write' | 'admin') of an already-analyzed call."""
    if not stmts:
        return "admin"
    worst = "read"
    for st in stmts:
        for op in st["ops"]:
            cls = SQL_OPERATION_CLASS[op]
            if cls == "admin":
                return "admin"
            if cls == "write":
                worst = "write"
    return worst


# ── SQL operations (admin rules per database connection) ────────────────────
# Finer than read/write/admin: what an admin can allow, hold for approval or
# block per connection, independently of anyone's grant ("WRITE, but never a
# schema change"). classify_sql above is derived from these, so the two can
# never disagree about what a statement is.
SQL_OPERATIONS = ("read", "insert", "update", "delete", "schema", "truncate", "permissions", "other")
SQL_OPERATION_CLASS = {"read": "read", "insert": "write", "update": "write", "delete": "admin",
                       "schema": "admin", "truncate": "admin", "permissions": "admin", "other": "admin"}
SQL_OPERATION_LABELS = {"read": "reading rows", "insert": "INSERT", "update": "UPDATE / MERGE",
                        "delete": "DELETE", "schema": "schema changes (CREATE / ALTER / DROP)",
                        "truncate": "TRUNCATE", "permissions": "permission changes (GRANT / REVOKE)",
                        "other": "maintenance and session commands (SET, VACUUM, CALL, LOCK, ...)"}
_KW_OPERATION = {"insert": "insert", "copy": "insert", "update": "update", "merge": "update",
                 "delete": "delete", "create": "schema", "alter": "schema", "drop": "schema",
                 "comment": "schema", "truncate": "truncate", "grant": "permissions",
                 "revoke": "permissions", "security": "permissions"}
_IDENT_RX = re.compile(r'[A-Za-z0-9_$."`\[\]]+')


def _kw_operation(kw: str) -> str:
    if kw in _READ_KW:
        return "read"
    return _KW_OPERATION.get(kw, "other")     # unknown verb -> 'other' (an ADMIN class): fail closed


def sql_statements(sql: str, ctype: str | None = None) -> list:
    """Each statement's operations, the identifiers it mentions and the
    functions it calls: [{"ops", "idents", "functions", "opaque", "parsed"}].
    Read by a real SQL parser AND the keyword tokenizer below, stricter wins
    (app/sql_guard.py has the layers)."""
    from . import sql_guard
    return sql_guard.analyze(sql, ctype)


def _tokenizer_statements(sql: str) -> list:
    """The keyword reading: each statement's operations and the identifiers it
    mentions. Comments and string literals are stripped first (_strip_sql)."""
    out = []
    for stmt in _strip_sql(sql or "").split(";"):
        words = stmt.split()
        if not words:
            continue
        lowered = [w.lower() for w in words]
        kw = lowered[0].strip("(")
        ops = set()
        if kw == "with":
            # The top-level verb after the CTEs decides the main operation...
            top = "select"
            depth = 0
            for w in lowered[1:]:
                depth += w.count("(") - w.count(")")
                base = w.strip("(),")
                if depth <= 0 and base in (_WRITE_KW | _ADMIN_KW | {"select"}):
                    top = base
                    break
            ops.add(_kw_operation(top))
            # ...and a data-modifying CTE body counts too: in Postgres
            # "with x as (delete from t returning *) select * from x" deletes.
            for w in lowered[1:]:
                base = w.strip("(),")
                if base in ("insert", "update", "delete", "merge"):
                    ops.add(_kw_operation(base))
        elif kw == "explain" and "analyze" in [w.strip("(),") for w in lowered[1:4]]:
            # EXPLAIN ANALYZE really runs the statement: grade what it runs.
            inner = next((w.strip("(),") for w in lowered[1:]
                          if w.strip("(),") not in ("analyze", "verbose", "buffers", "costs", "timing", "format",
                                                     "true", "false", "on", "off", "json", "text", "summary", "")), "")
            ops.add(_kw_operation(inner) if inner else "other")
        else:
            ops.add(_kw_operation(kw))
            if kw == "select" and "into" in lowered:
                # SELECT ... INTO new_table creates a table; MySQL's INTO OUTFILE writes a file.
                ops.add("schema" if "outfile" not in lowered and "dumpfile" not in lowered else "other")
        idents = set()
        for tok in _IDENT_RX.findall(stmt):
            t = re.sub(r'["`\[\]]', "", tok).lower().strip(".")
            if t:
                idents.add(t)
                if "." in t:
                    idents.add(t.rsplit(".", 1)[1])
        out.append({"ops": ops, "idents": idents})
    return out


TABLE_RULES = ("blocked", "read_only", "ask_changes")
RULE_ACTIONS = ("allow", "ask", "block")
_ACTION_RANK = {"allow": 0, "ask": 1, "block": 2}


def normalize_connection_rules(raw) -> dict:
    """Validated, canonical rules. Raises ValueError with the problem."""
    raw = raw or {}
    if not isinstance(raw, dict):
        raise ValueError("rules must be an object")
    ops_in = raw.get("operations") or {}
    if not isinstance(ops_in, dict):
        raise ValueError("operations must be an object")
    ops = {}
    for k, v in ops_in.items():
        if k not in SQL_OPERATIONS:
            raise ValueError(f"unknown operation '{k}'")
        if v not in RULE_ACTIONS:
            raise ValueError(f"operation '{k}': action must be allow, ask or block")
        if v != "allow":
            ops[k] = v
    tables, seen = [], set()
    for t in raw.get("tables") or []:
        if not isinstance(t, dict):
            raise ValueError("each table rule must be an object")
        name = re.sub(r'["`\[\]]', "", str(t.get("name") or "").strip()).lower()
        if not name or len(name) > 200 or not re.match(r"^[a-z0-9_$.]+$", name):
            raise ValueError(f"table rule: '{t.get('name')}' is not a table name")
        if t.get("rule") not in TABLE_RULES:
            raise ValueError(f"table '{name}': rule must be blocked, read_only or ask_changes")
        if name in seen:
            raise ValueError(f"table '{name}' is listed twice")
        seen.add(name)
        tables.append({"name": name, "rule": t["rule"]})
    if len(tables) > 200:
        raise ValueError("at most 200 table rules")
    tools_in = raw.get("tools") or {}
    if not isinstance(tools_in, dict):
        raise ValueError("tools must be an object")
    tools = {}
    for k, v in tools_in.items():
        if not isinstance(k, str) or not re.match(r"^[A-Za-z0-9_.:-]{1,128}$", k):
            raise ValueError(f"'{k}' is not a tool name")
        if v not in RULE_ACTIONS:
            raise ValueError(f"tool '{k}': action must be allow, ask or block")
        if v != "allow":
            tools[k] = v
    out = {"operations": ops, "tables": tables}
    if tools:
        out["tools"] = tools
    from . import arg_rules as _arg_rules
    args = _arg_rules.normalize(raw.get("args"))
    if args:
        out["args"] = args
    return out


def stricter(a: dict | None, b: dict | None) -> dict:
    """The stricter of two rule results ({"action", "reason"}); a tie keeps the first."""
    a = a or {"action": "allow", "reason": ""}
    b = b or {"action": "allow", "reason": ""}
    return b if _ACTION_RANK[b["action"]] > _ACTION_RANK[a["action"]] else a


def evaluate_tool_rule(rules: dict, tool: str, personal: bool = False) -> dict:
    """A per-tool action from a rules dict ("tools": {name: action})."""
    a = ((rules or {}).get("tools") or {}).get(tool, "allow")
    if a == "allow":
        return {"action": "allow", "reason": ""}
    who = " for you" if personal else ""
    return {"action": a, "reason": f"{tool} " + ("is blocked" if a == "block" else "needs an admin's approval")
            + f"{who} on this connection"}


def evaluate_sql_rules(rules: dict, sql: str, personal: bool = False, ctype: str | None = None,
                       statements: list | None = None, view_bases: dict | None = None) -> dict:
    """The connection's own rules for one SQL call, independent of grants:
    {"action": "allow"|"ask"|"block", "reason": str}. Stricter always wins,
    across every statement in the call. personal: the rules set for this one
    person (Connections > Access > a person > Rules); the reason says so."""
    who = " for you" if personal else ""
    rules = rules or {}
    op_rules = rules.get("operations") or {}
    table_rules = rules.get("tables") or []
    action, reason = "allow", ""

    def bump(a, why):
        nonlocal action, reason
        if _ACTION_RANK[a] > _ACTION_RANK[action]:
            action, reason = a, why

    for st in (statements if statements is not None else sql_statements(sql, ctype)):
        changes = any(op != "read" for op in st["ops"])
        idents = set(st["idents"])
        for name in list(idents):
            # A view names the tables behind it (sql_guard.view_bases).
            idents |= (view_bases or {}).get(name, set())
        for op in st["ops"]:
            a = op_rules.get(op, "allow")
            if a != "allow":
                bump(a, f"{SQL_OPERATION_LABELS[op]} "
                        + ("is blocked" if a == "block" else "needs an admin's approval")
                        + f"{who} on this connection")
        if st.get("opaque") and table_rules:
            # A function Kryex can't see inside could touch a protected table.
            # Reads run in a read-only transaction, so only reading an
            # off-limits table (or any change) is in question.
            if changes or any(t["rule"] == "blocked" for t in table_rules):
                bump("ask", "the statement calls a function Kryex can't see inside, and this connection has "
                            f"protected tables{who}")
        for t in table_rules:
            name = t["name"]
            if name not in idents:
                continue
            if t["rule"] == "blocked":
                bump("block", f"table '{name}' is off limits{who} on this connection")
            elif changes and t["rule"] == "read_only":
                bump("block", f"table '{name}' is read-only{who} on this connection")
            elif changes and t["rule"] == "ask_changes":
                bump("ask", f"changes to table '{name}' need an admin's approval{who}")
    return {"action": action, "reason": reason}


def describe_connection_rules(rules: dict, personal: bool = False) -> str:
    """One line the agent reads in its manifest, so it doesn't try what an
    admin rule will refuse anyway. '' when there are no rules."""
    rules = rules or {}
    tools = rules.get("tools") or {}
    ops = rules.get("operations") or {}
    blocked = [SQL_OPERATION_LABELS[o] for o in SQL_OPERATIONS if ops.get(o) == "block"]
    asked = [SQL_OPERATION_LABELS[o] for o in SQL_OPERATIONS if ops.get(o) == "ask"]
    parts = []
    if blocked:
        parts.append("blocked: " + ", ".join(blocked))
    if asked:
        parts.append("needs approval: " + ", ".join(asked))
    for t in rules.get("tables") or []:
        parts.append({"blocked": f"table {t['name']} off limits",
                      "read_only": f"table {t['name']} read-only",
                      "ask_changes": f"changes to table {t['name']} need approval"}[t["rule"]])
    tb = sorted(k for k, v in tools.items() if v == "block")
    ta = sorted(k for k, v in tools.items() if v == "ask")
    if tb:
        parts.append("tools blocked: " + ", ".join(tb))
    if ta:
        parts.append("tools needing approval: " + ", ".join(ta))
    label = "Your own rules (set by your admin): " if personal else "Admin rules: "
    return (label + "; ".join(parts) + ".") if parts else ""


def apply_tool_policy(d: dict, org_policy: str, rule: dict | None = None) -> tuple[dict, bool]:
    """Put the org-wide ceilings over a grant decision: the tool's own policy
    (allowed / approval / blocked) and, for SQL, the connection's rules.
    Returns (decision, blocked_by_org). Grants can only be narrowed here."""
    if org_policy == "blocked":
        return ({"decision": "deny", "capability": d.get("capability", "none"), "grant_id": d.get("grant_id"),
                 "reason": "this tool is blocked for everyone by your organization's policy"}, True)
    if rule and rule.get("action") == "block":
        return ({"decision": "deny", "capability": d.get("capability", "none"), "grant_id": d.get("grant_id"),
                 "reason": f"blocked by your organization's rules: {rule['reason']}"}, True)
    if d["decision"] == "allow":
        if org_policy == "approval":
            return (dict(d, decision="approve", approve_first=True,
                         reason=f"{d['capability'].upper()} allowed — your organization requires an admin "
                                "to approve every call to this tool"), False)
        if rule and rule.get("action") == "ask":
            return (dict(d, decision="approve", approve_first=True,
                         reason=f"{d['capability'].upper()} allowed — {rule['reason']}"), False)
    return d, False


# -- Browser access ----------------------------------------------------------
# Governs the agent's browser tool (browser_navigate/click/type/...) the same
# way classify_sql+resolve govern SQL, with one structural difference: there
# is nothing for kryex-cloud to itself EXECUTE here. The real <webview> runs
# on the user's own desktop machine — this is a pure decision point. A
# browser_mcp tool_call's "allowed" response carries no result payload; it
# just means the desktop app may proceed to perform the action locally.
#
# A browser_mcp connection's `credentials` jsonb holds a domain policy
# instead of DB creds:
#   {"domain_mode": "blocked" | "allowlist" | "full",
#    "domains": ["example.com", "*.example.com"],
#    "allow_localhost": true}
# INTERACT (write): acting on the page as the person would -- clicking, typing, pressing keys, hovering.
# OBSERVE (read): looking at it -- loading, reading, screenshots at any device size, inspecting, waiting, scrolling,
# going back/forward/reload, and tab management. Device emulation only changes how the page is shown to the agent.
BROWSER_WRITE_ACTIONS = {"click", "type", "press_key", "hover", "apply_style", "clear_site_data"}
BROWSER_READ_ACTIONS = {"navigate", "read_page", "get_console",
                        "network_requests", "screenshot", "list_tabs",
                        "new_tab", "switch_tab", "close_tab",
                        "scroll", "set_viewport", "responsive_check", "history", "wait_for", "inspect",
                        "list_devices", "annotate"}
BROWSER_DOMAIN_MODES = ("blocked", "allowlist", "full")


def classify_browser_action(tool: str) -> str:
    """Return 'read' | 'write' | 'admin' for a browser tool name. An
    unrecognized name fails closed to 'admin' (the highest bar) — same
    invariant as classify_sql's unknown-verb handling: a future desktop-app
    update that adds a new browser action must never silently resolve as
    low-privilege just because this classifier hasn't been taught it yet."""
    t = (tool or "").strip().lower()
    if t in BROWSER_WRITE_ACTIONS:
        return "write"
    if t in BROWSER_READ_ACTIONS:
        return "read"
    return "admin"


_LOCALHOST_HOSTS = {"localhost", "127.0.0.1", "0.0.0.0", "::1"}


def _host_matches(host: str, pattern: str) -> bool:
    """Exact match, or a '*.example.com' pattern matching any subdomain —
    deliberately NOT the bare apex too (an explicit 'example.com' entry
    covers that separately), matching the convention most enterprise proxy
    allowlists already use so admins aren't learning a new syntax.

    One deliberate exception to "no implicit apex/subdomain coverage": a
    bare 'www.' prefix is treated as the same site as its apex in EITHER
    direction. Reproduced live: an admin added 'youtube.com' to an
    allowlist and a real navigate to it got redirected/typed as
    'www.youtube.com' (the overwhelmingly common real-world address for
    that and most consumer sites) and was denied as "not on the approved
    domain list" despite the admin's obvious intent. Every OTHER subdomain
    still requires its own explicit '*.sub.example.com' entry — only the
    single 'www.' case is folded in, since it's not really a different
    site, just the historical default hostname convention."""
    host = (host or "").lower()
    pattern = (pattern or "").lower().strip()
    if not pattern:
        return False
    if pattern.startswith("*."):
        suffix = pattern[1:]                      # ".example.com"
        return host.endswith(suffix) and host != suffix.lstrip(".")
    if host == pattern:
        return True
    strip_www = lambda h: h[4:] if h.startswith("www.") else h
    return strip_www(host) == strip_www(pattern)


def browser_domain_check(credentials: dict, url: str) -> dict:
    """Evaluate a target URL against a browser_mcp connection's stored
    domain policy. Returns {"allowed": bool, "reason": str}. Fails CLOSED
    on anything unparseable rather than letting a malformed URL slip
    through — the same default-deny invariant every grant resolution in
    this file already follows."""
    from urllib.parse import urlparse
    creds = credentials or {}
    mode = creds.get("domain_mode", "full")
    raw = (url or "").strip()
    # urlparse only recognizes a host when a scheme is present — "youtube.com"
    # parses with hostname=None (the whole string lands in .path instead),
    # so every schemeless call was failing closed as "no navigable host"
    # regardless of domain_mode/allowlist content. Reproduced live: a real
    # session got "[Browser access denied by org policy] no navigable host
    # in URL" for both 'youtube.com' and 'github.com', even though both were
    # on the allowlist — the desktop's own browser_navigate tool explicitly
    # documents bare hosts as valid ("scheme is added automatically" by the
    # LOCAL navigate()), so this check must normalize the same way or it's
    # strictly stricter than what actually gets navigated to.
    if raw and "://" not in raw:
        raw = "https://" + raw
    try:
        host = (urlparse(raw).hostname or "").lower()
    except Exception:
        host = ""
    if not host:
        return {"allowed": False, "reason": "no navigable host in URL"}

    if host in _LOCALHOST_HOSTS and creds.get("allow_localhost", True):
        return {"allowed": True,
                "reason": "localhost is always allowed unless explicitly disabled"}

    if mode == "full":
        return {"allowed": True, "reason": "policy mode is full (open internet)"}
    if mode == "blocked":
        return {"allowed": False,
                "reason": "policy mode is blocked — no external browsing permitted"}
    if mode == "allowlist":
        for pattern in (creds.get("domains") or []):
            if _host_matches(host, pattern):
                return {"allowed": True,
                        "reason": f"host matches allowlist entry '{pattern}'"}
        return {"allowed": False,
                "reason": f"'{host}' is not on the approved domain list"}
    # Unknown/malformed mode — fail closed rather than silently allowing.
    return {"allowed": False, "reason": f"unrecognized domain_mode '{mode}'"}


# See for_ur_refrence/GOVERNED-WEB-RESEARCH.md §2 — web_research is a
# second instantiation of the SAME connection/grant/domain-policy system
# browser_mcp already uses. Both tools are read-only by nature (no
# click/type equivalent exists for a search-and-fetch tool), so both
# classify to 'read' — an unrecognized tool name still fails closed to
# 'admin', same invariant as classify_browser_action.
WEB_RESEARCH_ACTIONS = {"search", "fetch"}


def classify_web_research_action(tool: str) -> str:
    t = (tool or "").strip().lower()
    if t in WEB_RESEARCH_ACTIONS:
        return "read"
    return "admin"


# See for_ur_refrence/GOVERNED-WEB-RESEARCH.md §4 — the AUTHORITATIVE SSRF
# guard (the desktop's own web_research.py carries an independent second
# copy of this same check as defense in depth, never as a substitute for
# this one). Resolves the hostname and checks the RESOLVED address, not
# the hostname string, so a DNS-rebind attack (a public-looking domain
# that resolves to a private/loopback/metadata address) is still caught —
# checking the string alone would miss exactly that case.
_SSRF_METADATA_IP = "169.254.169.254"


def ssrf_check(url: str) -> dict:
    """Returns {"allowed": bool, "reason": str}. Fails CLOSED on any
    resolution error or unparseable input — same default-deny invariant
    every other check in this file follows."""
    import ipaddress
    import socket
    from urllib.parse import urlparse

    raw = (url or "").strip()
    if raw and "://" not in raw:
        raw = "https://" + raw
    try:
        hostname = urlparse(raw).hostname or ""
    except Exception:
        hostname = ""
    if not hostname:
        return {"allowed": False, "reason": "no resolvable host in URL"}

    try:
        infos = socket.getaddrinfo(hostname, None)
    except Exception as e:
        return {"allowed": False, "reason": f"DNS resolution failed: {e}"}
    if not infos:
        return {"allowed": False, "reason": "DNS resolution returned no addresses"}

    for info in infos:
        ip_str = info[4][0]
        try:
            ip = ipaddress.ip_address(ip_str)
        except ValueError:
            return {"allowed": False, "reason": f"unparseable resolved address ({ip_str})"}
        # not is_global also covers carrier-grade NAT (100.64.0.0/10), documentation and benchmarking ranges
        if (str(ip) == _SSRF_METADATA_IP or not ip.is_global or ip.is_private or ip.is_loopback
                or ip.is_link_local or ip.is_reserved or ip.is_multicast):
            return {"allowed": False,
                    "reason": f"'{hostname}' resolves to a blocked address ({ip_str})"}
    return {"allowed": True, "reason": "resolves to a public address"}


# ── Grant resolution ─────────────────────────────────────────────────────
def _principal_ids(con, user_id: str):
    """user_id plus every group the user belongs to."""
    gids = con.run(
        "select group_id from kryex.group_members where user_id = :uid",
        uid=user_id)
    return [str(user_id)] + [str(g[0]) for g in gids]


# "Everyone in the organization" on a connection (migration 061): one connection-level row per such connection in the
# person's own org, shaped exactly like a grant row (id 0, principal_kind 'org'). Resolved like any connection-level
# grant, so a person's explicit 'none' at the same level, or a more specific tool / tool-class grant, still wins.
_EVERYONE_SQL = """select 0, 'org', 'connection', cast(c.id as text), c.everyone_capability, false
             from kryex.connections c
            where c.everyone_capability in ('read', 'write', 'admin') and c.status = 'active'
              and c.org_id = coalesce((select p.org_id from kryex.profiles p where p.user_id = cast(:uid as uuid)),
                                      cast(:dorg as uuid))"""


def _grants_for(con, user_id: str, connection_id: str):
    """Active grant rows for this user (direct or via groups) touching this
    connection at any specificity. Merged into one round-trip (was
    _principal_ids's own query + this one, 2 RTT) via a CTE — real
    production timing (kryex-desktop's TEMPORARY _debug_timing round)
    showed round-trip COUNT, not query complexity, dominates cost here
    (Supabase in ap-southeast-1, Railway compute elsewhere, no query
    pipelining — every extra query pays a full cross-region RTT)."""
    return con.run(
        """with pids as (
               select cast(:uid as uuid) as pid
               union
               select group_id from kryex.group_members where user_id = :uid
           )
           select id, principal_kind, resource_kind, resource_id,
                  capability, approve_first
             from kryex.grants
            where revoked_at is null
              and principal_id in (select pid from pids)
              and (   (resource_kind = 'connection' and resource_id = :cid)
                   or (resource_kind = 'tool_class' and resource_id like :cls)
                   or (resource_kind = 'tool'       and resource_id in (
                          select cast(id as text) from kryex.connection_tools
                           where connection_id = cast(:cid as uuid))))
           union all
           """ + _EVERYONE_SQL + """ and c.id = cast(:cid as uuid)""",
        uid=user_id, cid=str(connection_id), cls=f"{connection_id}:%", dorg=DEFAULT_ORG)


_SPECIFICITY = {"tool": 3, "tool_class": 2, "connection": 1}


def resolve(con, user_id: str, connection_id: str, required: str,
            tool_row_id=None) -> dict:
    """The decision. required is the op class the call needs ('read'/'write'/
    'admin'). Returns {decision, capability, grant_id, approve_first, reason}
    with decision in 'allow' | 'deny' | 'approve'."""
    rows = _grants_for(con, user_id, connection_id)
    return _resolve_from_rows(rows, required, tool_row_id)


def _resolve_from_rows(rows, required: str, tool_row_id=None) -> dict:
    """Pure decision logic, factored out of resolve() so build_manifest()
    can call it against ALREADY-FETCHED rows (see _all_grants_and_tools)
    instead of re-querying the grants table once per connection. Row shape
    and semantics are identical to what _grants_for returns — this is a
    behavior-preserving extraction, not a logic change."""
    if not rows:
        return {"decision": "deny", "capability": "none", "grant_id": None,
                "reason": "no grant — you have no access to this connection"}

    # keep only rows addressing this tool when tool-specific rows exist
    best_spec = 0
    for r in rows:
        spec = _SPECIFICITY[r[2]]
        if r[2] == "tool" and tool_row_id is not None \
                and r[3] != str(tool_row_id):
            continue
        best_spec = max(best_spec, spec)
    winners = [r for r in rows
               if _SPECIFICITY[r[2]] == best_spec
               and not (r[2] == "tool" and tool_row_id is not None
                        and r[3] != str(tool_row_id))]
    if not winners:
        return {"decision": "deny", "capability": "none", "grant_id": None,
                "reason": "no grant — you have no access to this connection"}

    # explicit deny beats everything at the winning specificity
    for r in winners:
        if r[4] == "none":
            return {"decision": "deny", "capability": "none",
                    "grant_id": r[0],
                    "reason": "access explicitly denied by policy"}

    eff = max(winners, key=lambda r: CAP[r[4]])
    cap, grant_id, approve_first = eff[4], eff[0], eff[5]
    if CAP[cap] < CAP[required]:
        return {"decision": "deny", "capability": cap, "grant_id": grant_id,
                "reason": f"capability {cap.upper()} < required "
                          f"{required.upper()}"}
    if approve_first:
        return {"decision": "approve", "capability": cap,
                "grant_id": grant_id, "approve_first": True,
                "reason": f"{cap.upper()} allowed with approval — "
                          "waiting for an approver"}
    return {"decision": "allow", "capability": cap, "grant_id": grant_id,
            "approve_first": False,
            "reason": f"grant #{grant_id} ({cap.upper()}) covers "
                      f"{required.upper()}"}


# â”€â”€ Manifest â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
def _all_grants_and_tools(con, user_id: str, connection_ids: list):
    """Everything build_manifest() needs from the grants/tools tables, in a
    CONSTANT number of round-trips regardless of how many connections the
    org has — the org-wide manifest used to call resolve() (2 queries:
    _principal_ids + the grants query) AND a tools query PER CONNECTION,
    i.e. O(2N + granted) round-trips to Postgres. Confirmed live this was
    already the dominant cost of /v1/manifest at ~10s with a handful of
    connections (see kryex-desktop's kryex_mcp.py comment on the same
    endpoint) — adding a 5th connection (a Web Access / browser_mcp entry
    with 11 tool rows instead of 1) pushed it past the client's 10s
    timeout, turning "slow" into "always times out". Batches to exactly 3
    queries total: principal ids once, ALL of the principal's grants once
    (unfiltered by connection — a user's total grant count is tiny, this
    is cheap even summed across every connection), and every ACTIVE tool
    row for every org connection once. build_manifest() then slices these
    in Python per connection instead of re-querying."""
    pids = _principal_ids(con, user_id)
    grants = con.run(
        """select id, principal_kind, resource_kind, resource_id,
                  capability, approve_first
             from kryex.grants
            where revoked_at is null
              and principal_id = any(cast(:pids as uuid[]))
           union all
           """ + _EVERYONE_SQL,
        pids=pids, uid=str(user_id), dorg=DEFAULT_ORG)
    tools = con.run(
        """select id, connection_id, tool_name, description, schema_json, op_class, org_policy
             from kryex.connection_tools
            where connection_id = any(cast(:cids as uuid[])) and status = 'active'
              and org_policy <> 'blocked'
            order by tool_name""",
        cids=[str(c) for c in connection_ids]) if connection_ids else []
    tool_to_conn = {str(t[0]): str(t[1]) for t in tools}
    tools_by_conn: dict = {}
    for t in tools:
        tools_by_conn.setdefault(str(t[1]), []).append(t)
    return grants, tool_to_conn, tools_by_conn


def _grants_for_connection(all_grants, tool_to_conn: dict, connection_id: str):
    """Slice the pre-fetched, org-wide grants list down to rows touching ONE
    connection — the same filter _grants_for's SQL WHERE clause applied in
    Postgres, just done in Python against rows already in memory. Row order
    doesn't matter to _resolve_from_rows (it takes a max() over winners), so
    slicing in Python is behavior-identical to the original per-connection
    query."""
    cid = str(connection_id)
    prefix = f"{cid}:"
    return [r for r in all_grants
            if (r[2] == "connection" and r[3] == cid)
            or (r[2] == "tool_class" and str(r[3]).startswith(prefix))
            or (r[2] == "tool" and tool_to_conn.get(str(r[3])) == cid)]


def build_manifest(con, user_id: str) -> dict:
    """Per-user tool manifest: granted connections carry their tools + the
    user's effective capability; everything else appears as a denied stub
    (name + description only) so the agent can say 'that exists, request
    access' instead of 'what database?'."""
    org = con.run("select org_id from kryex.profiles where user_id = :uid",
                  uid=user_id)
    org_id = str(org[0][0]) if org and org[0][0] else DEFAULT_ORG
    conns = con.run(
        """select id, name, description, type, rules from kryex.connections
            where org_id = cast(:org as uuid) and status = 'active'
            order by name""", org=org_id)
    # Web research runs its searches on the desktop, so the desktop needs the
    # admin's search settings (backend, engines, SearXNG / endpoint URL).
    # Only those plain, non-secret fields ride along -- never a sealed value,
    # and an endpoint's auth header only as a yes/no.
    search_cfg = {}
    for wcid, wcreds in con.run(
            """select id, credentials from kryex.connections
                where org_id = cast(:org as uuid) and status = 'active'
                  and type = 'web_research'""", org=org_id):
        c = wcreds if isinstance(wcreds, dict) else {}
        cfg = {k: c[k] for k in ("search_backend", "searxng_url", "endpoint_url")
               if isinstance(c.get(k), str) and c.get(k) and not c[k].startswith("enc:")}
        if isinstance(c.get("engines"), list):
            cfg["engines"] = [e for e in c["engines"] if isinstance(e, str)]
        cfg["endpoint_needs_key"] = bool(c.get("auth_header"))
        search_cfg[str(wcid)] = cfg
    # Pending access-requests this user already has open, keyed by connection.
    # Surfaced on every entry so the client can (a) shade the "request access"
    # button instead of letting the user spam it, and (b) tell the agent it
    # already asked — both without a second round-trip. Server-side idempotency
    # (one pending per user+connection) still holds regardless; this is just
    # making that state visible.
    pend_rows = con.run(
        """select subject->>'connection_id', subject->>'capability', id
             from kryex.approvals
            where kind = 'access_request' and status = 'pending'
              and requested_by = cast(:uid as uuid)""", uid=user_id)
    pending = {r[0]: {"capability": r[1], "approval_id": r[2]}
               for r in pend_rows if r[0]}
    all_grants, tool_to_conn, tools_by_conn = _all_grants_and_tools(
        con, user_id, [cid for cid, *_ in conns])
    # This person's own rules per connection (migration 044).
    my_rules = {str(r[0]): r[1] or {} for r in con.run(
        """select connection_id, rules from kryex.user_connection_rules
            where user_id = cast(:u as uuid)""", u=user_id)}
    granted, stubs = [], []
    for cid, name, desc, ctype, conn_rules in conns:
        rows = _grants_for_connection(all_grants, tool_to_conn, str(cid))
        probe = _resolve_from_rows(rows, "read")
        pr = pending.get(str(cid))
        if probe["decision"] == "deny" and probe["capability"] == "none":
            stub = {"connection": name, "description": desc, "type": ctype,
                    "access": "none",
                    "hint": "request access from your admin"}
            if pr:
                stub["pending_request"] = pr
            stubs.append(stub)
            continue
        tools = tools_by_conn.get(str(cid), [])
        # Real bug, confirmed live: `probe` above resolves with
        # tool_row_id=None, so _resolve_from_rows' own specificity filter
        # (which normally excludes a tool-kind grant for a DIFFERENT tool)
        # never applies — ANY tool-kind grant on this connection, for ANY
        # tool, was enough to report the WHOLE connection as that
        # capability. For a connection with per-tool grants (every generic
        # MCP connection, by design — see org_api.py's grant model), that
        # showed a user "[READ]" on the connection as a whole and listed
        # every one of its tools as if all were equally usable, when only
        # the SPECIFIC tools they were actually granted were. The agent
        # correctly tried the first tool it reasonably picked, which
        # happened to be one of the ungranted ones, and got a real (but
        # surprising, given what it had just been told) denial. Each
        # tool's OWN effective capability — resolved against tool_row_id,
        # the exact same call gateway.py's live enforcement makes — closes
        # the gap: what the manifest SHOWS now matches what a call will
        # actually be ALLOWED to do, tool by tool, not just at the
        # connection's best-case headline.
        tool_entries = []
        for t in tools:
            t_probe = _resolve_from_rows(rows, "read", tool_row_id=t[0])
            tool_entries.append({"id": t[0], "name": t[2], "description": t[3],
                                 "schema": t[4], "op_class": t[5],
                                 "capability": t_probe["capability"],
                                 # every call waits for an admin (org policy)
                                 "requires_approval": t[6] == "approval"})
        # The connection's own admin rules ride along in the description the
        # agent already reads, so it doesn't attempt what a rule refuses.
        mine = my_rules.get(str(cid)) or {}
        from . import arg_rules as _arg_rules
        rules_note = " ".join(x for x in (describe_connection_rules(conn_rules),
                                          describe_connection_rules(mine, personal=True),
                                          _arg_rules.describe((conn_rules or {}).get("args")),
                                          _arg_rules.describe(mine.get("args"), personal=True)) if x)
        my_tools = mine.get("tools") or {}
        tool_entries = [dict(t, requires_approval=t["requires_approval"] or my_tools.get(t["name"]) == "ask")
                        for t in tool_entries if my_tools.get(t["name"]) != "block"]
        entry = {
            "connection": name, "connection_id": str(cid), "type": ctype,
            "description": f"{desc} {rules_note}".strip() if rules_note else desc,
            "capability": probe["capability"],
            "approve_first": bool(probe.get("approve_first")),
            "tools": tool_entries}
        if pr:
            # A pending upgrade request (e.g. has read, asked for write).
            entry["pending_request"] = pr
        if ctype == "web_research" and str(cid) in search_cfg:
            entry["search"] = search_cfg[str(cid)]
        granted.append(entry)
    ver = con.run(
        """insert into kryex.manifest_versions (user_id) values (:uid)
           on conflict (user_id) do update set user_id = excluded.user_id
           returning version""", uid=user_id)
    eff_policy = effective_code_policy(con, org_id, user_id)
    manifest = {"version": ver[0][0], "granted": granted, "no_access": stubs,
            # The manifest is already per-user, so this is the natural place to
            # resolve org + individual policy into the ONE answer that applies
            # to this person. The client never has to combine tiers itself.
            "org_policy": eff_policy,
            # Own-key usage reporting + the org's web search key (migration 057).
            **own_key_and_search_flags(con, org_id),
            # Org instructions + the org skills that apply to this person (migration 050).
            **_org_agent_context(con, org_id, user_id),
            # Staff-requested reset of what the app has learned about models (app/client_repair.py).
            "client_reset": _client_reset_stamp(con, user_id),
            # Individual (self-serve) or enterprise (governed): app/editions.py, docs/EDITIONS.md.
            "edition": _edition_block(con, org_id)}
    # The policy part, signed (app/main.py sign_policy): Kryex Code 0.2.45+ trusts nothing else. Older apps ignore it.
    manifest.update(_signed_policy_fields(con, user_id, org_id, manifest))
    return manifest


# ── Signed policy + check-in (docs/POLICY-ENFORCEMENT.md) ──────────────────────────────────────────────────────
POLICY_CHECKIN_GRACE_S = 600            # a policy replaced less than this ago is still accepted on a call
POLICY_CHECKIN_FROM = (0, 2, 45)        # apps from this version send the check-in (older: the brain check covers them)
_POLICY_HASH_CACHE: dict = {}           # user -> (time, hash)
_POLICY_HASH_TTL_S = 30


def policy_core(org_policy_: dict, edition: dict, plugins: list) -> dict:
    """What the signature covers: everything an app enforces on its own."""
    return {"org_policy": org_policy_ or {},
            "features": (edition or {}).get("features") or {},
            "edition": (edition or {}).get("name") or "",
            "plugins": sorted([{"id": str(p.get("id") or ""), "content_hash": str(p.get("content_hash") or ""),
                                "allow_hooks": bool(p.get("allow_hooks")), "allow_local_mcp": bool(p.get("allow_local_mcp"))}
                               for p in plugins or []], key=lambda x: x["id"])}


def policy_hash(core: dict) -> str:
    import hashlib as _hl
    return _hl.sha256(json.dumps(core, sort_keys=True, separators=(",", ":"), default=str).encode()).hexdigest()


def _signed_policy_fields(con, user_id: str, org_id: str, manifest: dict) -> dict:
    """{"org_policy_sig", "org_policy_hash"} -- or {} when signing isn't possible. Never raises, and never runs a
    statement that can fail inside the manifest's transaction (before migration 090 there's no table)."""
    try:
        core = policy_core(manifest.get("org_policy"), manifest.get("edition"), manifest.get("org_plugins"))
        h = policy_hash(core)
        from .main import sign_policy
        token = sign_policy({"sub": user_id, "org": org_id, "v": manifest.get("version"), "h": h, "policy": core})
    except Exception as e:
        log.warning("signed policy skipped: %s", e)
        return {}
    try:
        if con.run("select to_regclass('kryex.policy_issued') is not null")[0][0]:
            con.run("""insert into kryex.policy_issued (user_id, hash) values (cast(:u as uuid), :h)
                       on conflict (user_id, hash) do update set issued_at = now()""", u=user_id, h=h)
    except Exception as e:
        log.warning("policy_issued not recorded: %s", e)
    _POLICY_HASH_CACHE[user_id] = (time.time(), h)
    return {"org_policy_sig": token, "org_policy_hash": h}


def current_policy_hash(con, user_id: str) -> str:
    hit = _POLICY_HASH_CACHE.get(user_id)
    if hit and time.time() - hit[0] < _POLICY_HASH_TTL_S:
        return hit[1]
    org = con.run("select org_id from kryex.profiles where user_id = cast(:uid as uuid)", uid=user_id)
    org_id = str(org[0][0]) if org and org[0][0] else DEFAULT_ORG
    # Plugins: the manifest carries none on this branch (org plugins, migration 078, aren't merged), so none are signed.
    h = policy_hash(policy_core(effective_code_policy(con, org_id, user_id), _edition_block(con, org_id), []))
    _POLICY_HASH_CACHE[user_id] = (time.time(), h)
    return h


def _version_tuple(v: str) -> tuple:
    import re as _re
    m = _re.match(r"\s*(\d+)\.(\d+)\.(\d+)", str(v or ""))
    return tuple(int(x) for x in m.groups()) if m else ()


def parse_checkin(header: str) -> dict:
    out = {}
    for part in str(header or "").split(";"):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip().lower()] = v.strip()[:200]
    return out


def _org_code_settings(con, user_id: str) -> dict:
    try:
        r = con.run("""select coalesce(o.settings->'kryex_code', '{}'::jsonb) from kryex.profiles p
                        join kryex.orgs o on o.id = p.org_id where p.user_id = cast(:u as uuid)""", u=user_id)
        v = r[0][0] if r else {}
        return v if isinstance(v, dict) else (json.loads(v) if isinstance(v, str) else {})
    except Exception:
        return {}


def check_in(con, user: dict, header: str) -> dict | None:
    """None when this app's policy check-in passes (or doesn't apply); else {"reason", "detail"}.

    Applies to Kryex Code 0.2.45+ (by the check-in's own app= or the device's recorded version). It is a tripwire: a
    rebuilt app can send whatever it likes -- what makes that pointless is the brain check (app/brain.py) on every
    call. An org can refuse older apps outright (kryex_code.require_current_app)."""
    user_id = user["sub"]
    ci = parse_checkin(header)
    dev_app = ""
    try:
        if user.get("device_id"):
            r = con.run("""select app_version from kryex.devices
                            where user_id = cast(:u as uuid) and device_id = :d""", u=user_id, d=user["device_id"])
            dev_app = str(r[0][0] or "") if r else ""
    except Exception:
        dev_app = ""
    app = ci.get("app") or dev_app
    new_app = bool(_version_tuple(app)) and _version_tuple(app) >= POLICY_CHECKIN_FROM
    settings = _org_code_settings(con, user_id)
    if not new_app:
        if settings.get("require_current_app") and app:
            return {"reason": "old_app", "detail": f"this organization requires Kryex Code 0.2.45 or later (this is {app})"}
        return None
    if not header:
        return {"reason": "missing", "detail": "the app sent no policy check-in"}
    if ci.get("t"):
        return {"reason": "tamper", "detail": f"the app reported: {ci['t']}"}
    h = ci.get("h") or ""
    cur = current_policy_hash(con, user_id)
    if h and h == cur:
        return None
    try:
        rows = con.run("""select hash, extract(epoch from now() - first_at) from kryex.policy_issued
                           where user_id = cast(:u as uuid) and hash in (:h, :c)""", u=user_id, h=h or "-", c=cur)
    except Exception:
        return None                                     # no table yet: don't refuse anyone over our own gap
    issued = {r[0]: r for r in rows}
    if h in issued and cur in issued and float(issued[cur][1] or 0) < POLICY_CHECKIN_GRACE_S:
        return None                                     # the policy changed moments ago: the app catches up
    if h in issued:
        return {"reason": "stale", "detail": "the app is enforcing an older policy"}
    return {"reason": "unknown", "detail": "the app's policy wasn't issued by Kryex"}


def check_in_failed(con, user: dict, failure: dict) -> dict:
    """Audit, tell the org's admins (once a day per person), revoke the device when the org says so; returns the
    error body for the app (code policy_check_failed)."""
    user_id = user["sub"]
    org = con.run("select org_id from kryex.profiles where user_id = cast(:uid as uuid)", uid=user_id)
    org_id = str(org[0][0]) if org and org[0][0] else DEFAULT_ORG
    settings = _org_code_settings(con, user_id)
    revoked = False
    try:
        audit_event(con, "system", "policy_checkin", "policy.check_failed",
                    {"user_id": user_id, "device_id": user.get("device_id"), "reason": failure["reason"],
                     "detail": failure.get("detail", "")[:200]}, org_id=org_id)
        if settings.get("revoke_on_tamper") and failure["reason"] in ("tamper", "unknown", "missing") and user.get("device_id"):
            con.run("""update kryex.devices set revoked_at = now(), revoked_by = 'policy'
                        where user_id = cast(:u as uuid) and device_id = :d and revoked_at is null""",
                    u=user_id, d=user["device_id"])
            revoked = True
    except Exception as e:
        log.warning("policy check-in failure not fully recorded: %s", e)
    try:
        from . import notify as _notify
        for addr in _notify.admins_of(con, org_id):
            _notify.send_async("policy_tamper", addr, {"person": user.get("email") or user_id, "reason": failure["reason"],
                                                       "detail": failure.get("detail", ""), "device_revoked": revoked},
                               ref=f"{user_id}:{int(time.time() // 86400)}")
    except Exception as e:
        log.warning("policy tamper alert skipped: %s", e)
    return {"code": "policy_check_failed", "reason": failure["reason"],
            "message": ("This copy of Kryex Code was changed or its company rules were removed. Your admin has been "
                        "notified. Kryex models and company connections are paused on this computer until you "
                        "reinstall or sign in again."),
            "device_revoked": revoked}



def _edition_block(con, org_id: str) -> dict:
    from . import editions as _editions
    return _editions.manifest_block(con, org_id)


def _client_reset_stamp(con, user_id: str) -> str:
    from . import client_repair as _client_repair
    return _client_repair.stamp(con, user_id)


def own_key_and_search_flags(con, org_id: str) -> dict:
    """What the desktop needs to know about two org settings, in ONE round trip:
      own_key_usage_reporting -- send metadata of calls made with people's own model keys to
                                 POST /v1/usage/own-key (absent setting = on; never for FREE_ORG)
      org_search              -- {"available", "provider"}: search through POST /v1/search with the
                                 org's key (the key itself never leaves the server)
    Never raises: a read failure reports both as off."""
    off = {"own_key_usage_reporting": False, "org_search": {"available": False, "provider": None}}
    if str(org_id) == FREE_ORG:
        # The free plan always reports own-key usage (nobody administers it); it has no organization search key.
        return {"own_key_usage_reporting": True, "org_search": {"available": False, "provider": None}}
    try:
        r = con.run("""select (select settings->'kryex_code'->>'own_key_usage_reporting'
                                 from kryex.orgs where id = cast(:o as uuid)),
                              (select provider from kryex.org_search_settings
                                where org_id = cast(:o as uuid) and enabled and api_key <> '')""", o=org_id)
    except Exception:
        return off
    setting, provider = (r[0] if r else (None, None))
    reporting = setting is None or str(setting).strip().lower() not in ("false", "0", "off", "no")
    return {"own_key_usage_reporting": reporting,
            "org_search": {"available": bool(provider), "provider": provider or None}}


def _org_agent_context(con, org_id: str, user_id: str) -> dict:
    from . import org_agent
    return org_agent.org_agent_context(con, org_id, user_id)


# Keys an admin may set org-wide for Kryex Code. Kept to an explicit allowlist:
# orgs.settings is a free-form jsonb used for other things too, and a client
# should never receive keys it did not ask for and cannot validate.
#
# Two different merge shapes live here, not one, because they answer different
# questions. min_permission_mode is a SCALAR ceiling ("how autonomous can the
# agent be at all") — org and user combine by taking the stricter rank.
# Everything in _ORG_POLICY_LIST_KEYS is a SET of specific tools restricted
# outright regardless of mode ("bypass" does not un-restrict anything here)
# — org and user combine by UNION for every key in this tuple, generically
# (see effective_code_policy), because either tier restricting something must
# win; there is no "looser" merge that would make sense for an explicit deny.
#
#   denied_tools           — the tool is unusable at all, in any call shape.
#   deny_destructive_tools — the tool still works; calls matching the
#                            destructive-command pattern (code_agent.py's
#                            _DESTRUCTIVE_CMD_RX) are hard-blocked, everything
#                            else runs normally. A lighter default than a full
#                            block for orgs that want `npm install` and
#                            `python --version` to keep working while `rm -rf`
#                            and its many equivalents stay blocked outright.
#
# effort_levels is the third shape: the SET of reasoning-effort levels members
# may pick (canonical names from effort_caps.LEVELS: off, low, medium, high,
# xhigh, max). Stored and delivered de-duplicated and ordered low -> high; an
# empty or absent list means no restriction. Org and user combine by
# INTERSECTION when both are set (a person may only use what both tiers allow),
# else whichever tier set one. ONE EXCEPTION: when the intersection would be
# empty, the person's own list wins. An explicit per-person setting is the
# more specific decision, and the alternative -- an empty set -- would either
# mean "no restriction" (silently undoing both tiers) or "nothing allowed"
# (which effort levels can't express: a model always runs at SOME level). The
# gateway enforces this for Kryex models; the desktop applies it to people's
# own keys too.
_ORG_POLICY_KEYS = ("min_permission_mode",)
_ORG_POLICY_LIST_KEYS = ("denied_tools", "deny_destructive_tools")


def valid_effort_levels(v) -> list:
    """Anything stored or sent as effort_levels -> canonical levels, de-duplicated,
    ordered low -> high. Invalid entries are dropped (a typo must not lock anyone
    to a level they were never meant to be held to); not a list -> []."""
    from . import effort_caps as _ec
    if isinstance(v, str):
        try:
            import json as _json
            v = _json.loads(v)
        except ValueError:
            return []
    if not isinstance(v, (list, tuple)):
        return []
    got = {_ec.normalize_level(x) for x in v if isinstance(x, str)}
    return [lvl for lvl in _ec.LEVELS if lvl in got]


def merge_effort_levels(org_levels, user_levels) -> list:
    """Org + user effort levels -> the one list that applies ([] = unrestricted).
    Intersection when both are set; an empty intersection keeps the user's list
    (see the note on _ORG_POLICY_KEYS)."""
    o, u = valid_effort_levels(org_levels), valid_effort_levels(user_levels)
    if o and u:
        return [lvl for lvl in o if lvl in u] or u
    return o or u


def _clean_scalar_keys(out: dict, kc: dict) -> dict:
    levels = valid_effort_levels(kc.get("effort_levels"))
    if levels:
        out["effort_levels"] = levels
    return out


def free_model_effort_levels(con) -> list:
    """The effort levels Kryex's free models offer everyone, as Kryex staff set them on the free-users org's Code
    policy ([] = never set: the free models then offer effort_caps.FREE_LEVELS). Read fresh; never raises.
    Only the free-users org decides this -- another org's policy can narrow what ITS people get, never widen what
    Kryex's free models offer at Kryex's cost."""
    try:
        r = con.run("select settings->'kryex_code'->'effort_levels' from kryex.orgs where id = cast(:o as uuid)", o=FREE_ORG)
        return valid_effort_levels(r[0][0]) if r else []
    except Exception:
        return []


def effort_levels_for(con, user_id: str) -> list:
    """The effort levels this person may use, org + user merged ([] = unrestricted),
    in ONE query: the gateway asks on calls that carry a level. Same merge as
    effective_code_policy; never raises."""
    try:
        rows = con.run(
            """select o.settings->'kryex_code'->'effort_levels',
                      p.settings->'kryex_code'->'effort_levels'
                 from kryex.profiles p
                 left join kryex.orgs o on o.id = coalesce(p.org_id, cast(:dorg as uuid))
                where p.user_id = cast(:u as uuid)""", u=user_id, dorg=DEFAULT_ORG)
    except Exception:
        return []
    if not rows:
        return []
    return merge_effort_levels(rows[0][0], rows[0][1])


# Per-model effort settings (migration 052: gateway_models.effort_levels text[],
# effort_default text). Read through these helpers, never in _MODEL_SELECT-style
# positional selects, so a database without 052 keeps working: the column check
# is a plain information_schema read, which never fails and never aborts the
# caller's transaction the way selecting a missing column would.
_MODEL_EFFORT_COLS = {"ok": False, "at": 0.0}
_MODEL_EFFORT_RECHECK = 60.0          # seconds before "not there yet" is asked again


def has_model_effort_columns(con) -> bool:
    import time as _t
    if _MODEL_EFFORT_COLS["ok"]:
        return True
    if _t.time() - _MODEL_EFFORT_COLS["at"] < _MODEL_EFFORT_RECHECK:
        return False
    try:
        rows = con.run(
            """select count(*) from information_schema.columns
                where table_schema = 'kryex' and table_name = 'gateway_models'
                  and column_name in ('effort_levels', 'effort_default')""")
        ok = bool(rows) and int(rows[0][0]) == 2
    except Exception:
        ok = False
    _MODEL_EFFORT_COLS.update(ok=ok, at=_t.time())
    return ok


def valid_model_effort_levels(v) -> list:
    """A model's stored effort_levels -> canonical levels (effort_caps.LEVELS plus
    "on" for on/off-only models), de-duplicated, ordered low -> high."""
    from . import effort_caps as _ec
    if not isinstance(v, (list, tuple)):
        return []
    got = {_ec.normalize_level(x) for x in v if isinstance(x, str)}
    order = ("off", "on") + tuple(l for l in _ec.LEVELS if l != "off")
    return [lvl for lvl in order if lvl in got]


def model_effort_settings(con, keys) -> dict:
    """{model_key: {"allowed": [levels] | None, "default": "<level>" | ""}} for the
    given models; {} when migration 052 isn't applied or nothing is set. Never raises."""
    from . import effort_caps as _ec
    keys = [k for k in (keys or []) if k]
    if not keys or not has_model_effort_columns(con):
        return {}
    try:
        rows = con.run("select key, effort_levels, effort_default from kryex.gateway_models where key = any(:ks)",
                       ks=list(keys))
    except Exception:
        return {}
    out = {}
    for key, levels, default in rows:
        allowed = valid_model_effort_levels(levels) or None
        out[key] = {"allowed": allowed, "default": _ec.normalize_level(default)}
    return out


# Least to most permissive. A "floor" is a CEILING on permissiveness, so the
# stricter of two settings is the one with the lower rank.
_MODE_RANK = {"plan": 0, "manual": 1, "accept_edits": 2, "auto": 3, "bypass": 4}


def _read_kryex_code_settings(con, table: str, id_col: str, id_val: str) -> dict:
    try:
        rows = con.run(f"select settings from kryex.{table} where {id_col} = cast(:v as uuid)",
                       v=id_val)
        settings = (rows[0][0] if rows and rows[0][0] else {}) or {}
        if isinstance(settings, str):
            import json as _json
            settings = _json.loads(settings)
        return (settings.get("kryex_code") or {}) if isinstance(settings, dict) else {}
    except Exception:
        return {}


def user_code_policy(con, user_id: str) -> dict:
    """One person's own Kryex Code settings, from profiles.settings."""
    kc = _read_kryex_code_settings(con, "profiles", "user_id", user_id)
    out = _clean_scalar_keys({k: kc[k] for k in _ORG_POLICY_KEYS if k in kc}, kc)
    for k in _ORG_POLICY_LIST_KEYS:
        if isinstance(kc.get(k), list):
            out[k] = [str(x) for x in kc[k] if isinstance(x, str)]
    if isinstance(kc.get("command_rules"), dict):
        from . import command_rules as _cr
        out["command_rules"] = _cr.normalize(kc["command_rules"])
    return out


def _tier_command_rules(pol: dict) -> dict:
    """One tier's command rules: its own, or what its older single
    'destructive commands' switch means as rules."""
    from . import command_rules as _cr
    if isinstance(pol.get("command_rules"), dict):
        return _cr.normalize(pol["command_rules"])
    return _cr.from_legacy("run_command" in (pol.get("deny_destructive_tools") or []))


def effective_code_policy(con, org_id: str, user_id: str) -> dict:
    """Org policy combined with this user's own, resolved to one answer.

    A per-user floor may TIGHTEN what the organization requires and may never
    loosen it. If an org says "Manual", one person cannot be handed Bypass by
    editing their profile — that would turn a per-user convenience into a way
    around an org-wide control, which is exactly the shape of bug this whole
    system exists to prevent. The stricter side always wins.

    Invalid values at either tier are ignored rather than treated as maximally
    strict: a typo must not lock someone out of modes they are entitled to.
    """
    org_pol = org_policy(con, org_id) or {}
    usr_pol = user_code_policy(con, user_id) or {}

    result = {}
    ranks = [_MODE_RANK[m] for m in (org_pol.get("min_permission_mode", ""),
                                      usr_pol.get("min_permission_mode", ""))
             if m in _MODE_RANK]
    if ranks:
        strictest = min(ranks)
        for name, rank in _MODE_RANK.items():
            if rank == strictest:
                result["min_permission_mode"] = name
                break

    # Sent only when some tier restricts effort (see merge_effort_levels).
    levels = merge_effort_levels(org_pol.get("effort_levels"), usr_pol.get("effort_levels"))
    if levels:
        result["effort_levels"] = levels

    for k in _ORG_POLICY_LIST_KEYS:
        merged = set(org_pol.get(k) or []) | set(usr_pol.get(k) or [])
        if merged:
            result[k] = sorted(merged)

    # Command rules (app/command_rules.py). Sent only once some tier has
    # actually saved them, so an org still on the older single switch keeps
    # exactly its old behaviour on every client. Once present, each tier
    # without its own rules contributes what its older switch meant, and the
    # stricter side wins per category. Older desktops don't read command
    # rules: they still get the older switch whenever a category it covered
    # is set to block.
    if "command_rules" in org_pol or "command_rules" in usr_pol:
        from . import command_rules as _cr
        rules = _cr.merge(_tier_command_rules(org_pol), _tier_command_rules(usr_pol))
        result["command_rules"] = rules
        if _cr.legacy_destructive(rules):
            result["deny_destructive_tools"] = sorted(set(result.get("deny_destructive_tools") or []) | {"run_command"})

    return result


def org_policy(con, org_id: str) -> dict:
    """Org-wide Kryex Code policy, delivered to clients inside the manifest.

    WHY IN THE MANIFEST: the desktop already fetches it every turn, so this
    reaches every engineer within seconds of an admin changing it, with no MDM
    deployment and no client release.

    WHAT IT IS AND IS NOT: this is a CONVENIENCE tier of enforcement. A user who
    blocks the manifest fetch stops receiving the policy -- but also loses every
    governed tool, which is the trade that makes it self-limiting rather than a
    hole. For a hard, locally-enforced lock an admin deploys the MDM policy file
    instead, which the client ranks ABOVE this. The two are complementary: this
    one is easy and instant, that one is absolute.

    Never raises: a policy read failure must not take the manifest down with it,
    because the manifest is what governs access.
    """
    try:
        kc = _read_kryex_code_settings(con, "orgs", "id", org_id)
        out = _clean_scalar_keys({k: kc[k] for k in _ORG_POLICY_KEYS if k in kc}, kc)
        for k in _ORG_POLICY_LIST_KEYS:
            if isinstance(kc.get(k), list):
                out[k] = [str(x) for x in kc[k] if isinstance(x, str)]
        if isinstance(kc.get("command_rules"), dict):
            from . import command_rules as _cr
            out["command_rules"] = _cr.normalize(kc["command_rules"])
        return out
    except Exception:
        return {}


def bump_manifests(con, user_ids) -> int:
    """bump_manifest for many people in ONE statement. A loop of single bumps
    is one database round trip per person; with the database a region away
    that made an org-wide policy save take seconds (2026-10-15). Only real
    profiles are bumped. Returns how many."""
    ids = sorted({str(u) for u in (user_ids or []) if u})
    if not ids:
        return 0
    rows = con.run("""insert into kryex.manifest_versions (user_id, version)
                      select p.user_id, 2 from kryex.profiles p
                       where p.user_id::text = any(:ids)
                      on conflict (user_id) do update
                        set version = kryex.manifest_versions.version + 1,
                            computed_at = now()
                      returning user_id::text""", ids=ids)
    for (uid,) in rows:
        notify_manifest_changed(uid)
    return len(rows)


def bump_manifest(con, user_id: str):
    con.run("""insert into kryex.manifest_versions (user_id, version)
               values (:uid, 2)
               on conflict (user_id) do update
                 set version = kryex.manifest_versions.version + 1,
                     computed_at = now()""", uid=user_id)
    notify_manifest_changed(user_id)


# ── Real-time manifest push (M7) ──────────────────────────────────────────────
# In-process pub/sub, deliberately not Redis/a queue — correct and
# sufficient at today's single-Railway-process scale (gateway.py's
# per-connection semaphore for generic-MCP calls makes the identical
# tradeoff, for the identical reason). A grant/approval/revoke mutation
# always already calls bump_manifest (every call site in org_api.py), so
# folding the push notification INTO bump_manifest itself means every
# existing call site gets real-time push for free — zero new call sites
# to remember to wire up, and none to drift out of sync later.
#
# Events carry NO payload beyond {"type": "changed"} — deliberately. The
# subscriber (kryex_mcp.py's stream loop) always re-fetches the real
# manifest via the authoritative GET /v1/manifest on receipt rather than
# trusting a pushed diff, so this channel can never itself leak or desync
# from the source of truth; it is purely a "go check now" signal.
#
# KNOWN, EXPLICITLY-ACCEPTED FUTURE CONSTRAINT: this breaks the instant
# gateway.py ever runs as more than one worker process (a mutation handled
# by worker A has no way to push to a subscriber whose connection landed
# on worker B). Not solved now — this deployment is a single Railway
# process today, and building a shared broker for a scaling problem that
# doesn't exist yet would be solving the wrong problem early. When a
# second worker is actually provisioned, the fix is well-understood and
# bounded: swap this dict for Redis pub/sub keyed by user_id, same
# GET /v1/manifest/stream endpoint contract on the client side.
import queue as _queue
import threading as _threading

_MANIFEST_SUBSCRIBERS: dict = {}
_MANIFEST_SUBSCRIBERS_LOCK = _threading.Lock()


def subscribe_manifest_changes(user_id: str):
    q = _queue.Queue()
    with _MANIFEST_SUBSCRIBERS_LOCK:
        _MANIFEST_SUBSCRIBERS.setdefault(user_id, []).append(q)
    return q


def unsubscribe_manifest_changes(user_id: str, q) -> None:
    with _MANIFEST_SUBSCRIBERS_LOCK:
        subs = _MANIFEST_SUBSCRIBERS.get(user_id)
        if subs and q in subs:
            subs.remove(q)
            if not subs:
                _MANIFEST_SUBSCRIBERS.pop(user_id, None)


def notify_user_event(user_id: str, event: dict) -> None:
    """Push an event down the person's live stream (/v1/manifest/stream): today
    {"type": "approval", "id", "status"} when an admin decides one of their
    held calls. Desktops that don't know a type ignore it."""
    with _MANIFEST_SUBSCRIBERS_LOCK:
        subs = list(_MANIFEST_SUBSCRIBERS.get(str(user_id)) or [])
    for q in subs:
        try:
            q.put_nowait(dict(event))
        except Exception:
            pass


def notify_manifest_changed(user_id: str) -> None:
    with _MANIFEST_SUBSCRIBERS_LOCK:
        subs = list(_MANIFEST_SUBSCRIBERS.get(user_id) or [])
    for q in subs:
        try:
            q.put_nowait({"type": "changed"})
        except Exception:
            pass


# â”€â”€ Audit â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€â”€
# The org an audit event belongs to when the caller doesn't pass one.
# Set by admin_api._caller_org and the gateway's tool-call path INSIDE the
# endpoint body, then read by audit_event later in the SAME body -- the
# same copied context, so it works under FastAPI's threadpool dispatch
# (unlike a ContextVar set inside a Depends() and read in the body, the
# LIVE INCIDENT documented in admin_api.py). Each request runs in its own
# copied context, so nothing leaks between requests. Before this, every
# Model A admin event and agent tool decision was written under
# DEFAULT_ORG, so another tenant's Audit log page couldn't see them.
_AUDIT_ORG = contextvars.ContextVar("kryex_audit_org", default=None)


def set_audit_org(org_id) -> None:
    _AUDIT_ORG.set(str(org_id) if org_id else None)


def audit_event(con, actor_kind: str, actor_id: str, kind: str,
                payload: dict, org_id: str = None,
                session_id: str = None, scope_id: str = None):
    """Append one audit event: a single INSERT, nothing read first, so recording costs
    what one insert costs. The tamper-evident seal (org-wide hash chain over every field,
    signed checkpoints) is added moments later by app/audit_seal.py, in batches.
    org_id defaults to the org the current request resolved (set_audit_org), else
    DEFAULT_ORG. (Rows written before migration 053 also carry the older per-session
    prev_hash/hash; new rows leave those empty -- the seal covers everything.)"""
    if not org_id:
        org_id = _AUDIT_ORG.get() or DEFAULT_ORG
    body = json.dumps(payload, sort_keys=True, default=str)
    con.run(
        """insert into kryex.audit_events
               (org_id, actor_kind, actor_id, kind, scope_id, session_id, payload)
           values (cast(:org as uuid), :ak, :aid, :kind,
                   cast(:scope as uuid), :sid, cast(:payload as jsonb))""",
        org=org_id, ak=actor_kind, aid=actor_id, kind=kind,
        scope=scope_id, sid=session_id, payload=body)
