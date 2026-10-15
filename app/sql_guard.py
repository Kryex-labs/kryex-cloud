"""What a SQL call really does, read two independent ways, stricter one wins.

Layers (each one alone is not trusted to be complete):
  1. A real SQL parser (sqlglot, per dialect): statement types, data-changing
     statements nested anywhere (a DELETE inside a WITH clause), every table
     and every function called.
  2. The keyword tokenizer (policy._tokenizer_statements): verbs and names.
     Its result is unioned in, so something only one of them sees still counts;
     if the parser can't read a statement, the tokenizer alone grades it.
  3. Dangerous functions (end other sessions, read server files, run SQL held
     in a string, call Java) are graded ADMIN whatever the statement looks like.
  4. A call graded READ runs inside a READ ONLY transaction (policy.db_execute):
     the database itself refuses any write, including one made by a function
     we can't see into. Transaction control mixed into a read call is graded
     ADMIN, so "COMMIT; ..." can't step out of that transaction.
  5. Views are resolved to the tables they read from (the database's own
     catalog), so a table rule can't be dodged through a view.
  6. A user-defined function Kryex can't see into, on a connection with table
     rules, is held for an admin rather than assumed safe.

The database's own permissions remain the outer limit: connect Kryex with a
least-privilege login (or "each person signs in").
"""
import logging
import re
import threading
import time

try:
    import sqlglot
    from sqlglot import exp
    logging.getLogger("sqlglot").setLevel(logging.ERROR)
except Exception:          # the tokenizer + read-only transactions still apply
    sqlglot = None
    exp = None

DIALECT = {"postgres": "postgres", "supabase": "postgres", "cockroachdb": "postgres",
           "mysql": "mysql", "tidb": "mysql", "mariadb": "mysql", "databricks": "databricks"}

# Called from SQL, these act outside the statement's apparent effect.
DANGEROUS_FUNCTIONS = {
    # Postgres: other sessions / server files / SQL in a string / other connections / config
    "pg_terminate_backend", "pg_cancel_backend", "pg_reload_conf", "pg_rotate_logfile", "pg_promote",
    "pg_read_file", "pg_read_binary_file", "pg_ls_dir", "pg_stat_file", "pg_ls_logdir", "pg_ls_waldir",
    "lo_import", "lo_export", "lo_unlink", "lo_from_bytea", "lo_put",
    "dblink", "dblink_exec", "dblink_connect", "dblink_connect_u", "dblink_send_query", "dblink_open",
    "set_config", "pg_sleep", "pg_sleep_for", "pg_sleep_until",
    "query_to_xml", "query_to_xml_and_xmlschema", "query_to_xmlschema", "cursor_to_xml",
    "table_to_xml", "table_to_xml_and_xmlschema", "schema_to_xml", "database_to_xml",
    "pg_advisory_lock", "pg_advisory_xact_lock", "pg_try_advisory_lock",
    "pg_create_restore_point", "pg_switch_wal", "pg_start_backup", "pg_stop_backup",
    "pg_drop_replication_slot", "pg_create_logical_replication_slot", "pg_logical_emit_message",
    "pg_file_write", "pg_file_unlink", "pg_file_rename",
    # MySQL / MariaDB
    "load_file", "sleep", "benchmark", "sys_exec", "sys_eval", "get_lock", "release_lock", "master_pos_wait",
    # Databricks / Spark
    "reflect", "java_method", "try_reflect",
}

# Built-ins the parser may not type but that only compute a value.
_SAFE_PREFIXES = ("to_", "json", "jsonb", "date_", "array_", "string_", "regexp_", "pg_get_", "st_",
                  "current_", "make_", "age", "extract", "format", "split_part", "initcap", "md5", "sha",
                  "row_to_json", "unnest", "generate_series", "percentile", "date", "time", "now", "nullif",
                  "greatest", "least", "concat", "substr", "position", "replace", "trim", "lpad", "rpad",
                  "round", "trunc", "floor", "ceil", "abs", "random", "uuid", "gen_random_uuid", "encode", "decode",
                  "convert", "cast", "ifnull", "if", "isnull", "group_concat", "count", "sum", "avg", "min", "max")

_TXN = {"begin", "commit", "rollback", "savepoint", "release", "start", "end", "abort"}
_WRITE_OPS = {"insert", "update", "delete", "schema", "truncate", "permissions", "other"}


def _op_of_command(text: str) -> str:
    """A statement the parser kept as raw text: grade it by its verb."""
    from . import policy
    words = (text or "").strip().split()
    if not words:
        return "other"
    return policy._kw_operation(words[0].lower().strip("("))


def _parse(sql: str, dialect: str):
    if sqlglot is None:
        return None
    try:
        return [e for e in sqlglot.parse(sql, read=dialect) if e is not None]
    except Exception:
        return None


def _parsed_statement(e) -> dict:
    ops, idents, funcs, opaque = set(), set(), set(), False
    name = type(e).__name__
    text = e.sql().lower() if name != "Command" else ""
    if name == "Command":
        rest = e.expression
        rest = rest.name if hasattr(rest, "name") and isinstance(rest, exp.Literal) else str(rest or "")
        raw = f"{e.this or ''} {rest}"
        raw = raw.strip()
        first = raw.split()[0].lower() if raw.split() else ""
        if first == "explain" and re.search(r"\banalyze\b", raw, re.I):
            # EXPLAIN ANALYZE really runs the statement: grade what it runs.
            inner = re.sub(r"^\s*explain\s*(\([^)]*\))?\s*(analyze\s+)?(verbose\s+)?", "", raw, flags=re.I)
            ops.add(_op_of_command(inner))
        elif first in ("explain", "show", "describe", "desc"):
            ops.add("read")
        else:
            ops.add(_op_of_command(raw))
    elif name in ("Select", "Union", "Intersect", "Except", "SetOperation", "Values", "Describe", "Show"):
        ops.add("read")
        if name == "Select" and e.args.get("into"):
            ops.add("schema")
    elif name == "Insert":
        ops.add("insert")
    elif name == "Update":
        ops.add("update")
    elif name == "Delete":
        ops.add("delete")
    elif name == "Merge":
        ops.add("update")
        t = e.sql().upper()
        if "THEN DELETE" in t:
            ops.add("delete")
        if "THEN INSERT" in t:
            ops.add("insert")
    elif name in ("Create", "Drop", "Alter", "AlterTable", "Comment", "RenameTable", "AlterColumn"):
        ops.add("schema")
    elif name == "TruncateTable":
        ops.add("truncate")
    elif name in ("Grant", "Revoke"):
        ops.add("permissions")
    elif name in ("Transaction", "Commit", "Rollback"):
        ops.add("read")
        if "write" in text:
            ops.add("other")
    elif name == "Copy":
        # COPY ... FROM loads rows; COPY ... TO writes a server file / program.
        ops.add("insert" if e.args.get("kind") else "other")
    elif name == "Use":
        ops.add("read")
    else:
        ops.add("other")          # anything else: fail closed
    # data-changing statements nested anywhere (CTE bodies, sub-statements)
    for n in e.walk():
        nn = type(n).__name__
        if n is e:
            continue
        if nn == "Insert":
            ops.add("insert")
        elif nn == "Update":
            ops.add("update")
        elif nn == "Delete":
            ops.add("delete")
        elif nn == "Merge":
            ops.add("update")
        elif nn in ("Create", "Drop", "Alter", "TruncateTable"):
            ops.add("schema" if nn != "TruncateTable" else "truncate")
    for t in e.find_all(exp.Table):
        parts = [p for p in (t.catalog, t.db, t.name) if p]
        if not parts:
            continue
        full = ".".join(parts).lower()
        idents.add(full)
        idents.add(parts[-1].lower())
        if len(parts) > 1:
            idents.add(".".join(parts[-2:]).lower())
    for f in e.find_all(exp.Func):
        if isinstance(f, exp.Anonymous):
            fname = str(f.name or "").lower()
            funcs.add(fname)
            if fname not in DANGEROUS_FUNCTIONS and not fname.startswith(_SAFE_PREFIXES):
                opaque = True
        else:
            try:
                funcs.add(f.sql_name().lower())
            except Exception:
                pass
    if funcs & DANGEROUS_FUNCTIONS:
        ops.add("other")
    return {"ops": ops, "idents": idents, "functions": funcs, "opaque": opaque, "parsed": True}


def analyze(sql: str, ctype: str | None = None) -> list:
    """[{ops, idents, functions, opaque, parsed}] per statement."""
    from . import policy
    tok = policy._tokenizer_statements(sql)
    parsed = _parse(sql or "", DIALECT.get(ctype or "postgres", "postgres"))
    if parsed is None or not parsed:
        out = []
        # Function calls from the SQL text itself (comments and strings removed).
        fn = set(m.lower() for m in re.findall(r"([A-Za-z_][A-Za-z0-9_]*)\s*\(", policy._strip_sql(sql or "")))
        for st in tok:
            ops = set(st["ops"])
            if fn & DANGEROUS_FUNCTIONS:
                ops.add("other")
            # Unread by the parser: any non-builtin-looking call is treated as opaque.
            opaque = any(f not in DANGEROUS_FUNCTIONS and not f.startswith(_SAFE_PREFIXES)
                         and f not in ("in", "exists", "values", "any", "all", "over", "filter", "on", "using")
                         for f in fn)
            out.append({"ops": ops, "idents": set(st["idents"]), "functions": fn, "opaque": opaque, "parsed": False})
        statements = out
    else:
        statements = [_parsed_statement(e) for e in parsed]
        if len(statements) == len(tok):
            for p, t in zip(statements, tok):
                p["ops"] |= set(t["ops"])
                p["idents"] |= set(t["idents"])
        else:
            # The two readings split the call differently: count everything everywhere.
            all_ops = set().union(*(set(t["ops"]) for t in tok)) if tok else set()
            all_ids = set().union(*(set(t["idents"]) for t in tok)) if tok else set()
            for p in statements:
                p["ops"] |= all_ops
                p["idents"] |= all_ids
    # Transaction control mixed into a READ call could step out of the read-only
    # transaction it runs in ("COMMIT; select f()"): grade the call ADMIN.
    if len(statements) > 1:
        all_ops = set().union(*(s["ops"] for s in statements))
        if not (all_ops & (_WRITE_OPS - {"other"})) and _has_txn(sql):
            for s in statements:
                s["ops"].add("other")
    return statements


def _has_txn(sql: str) -> bool:
    from . import policy
    for stmt in policy._strip_sql(sql or "").split(";"):
        w = stmt.split()
        if w and w[0].lower() in _TXN:
            return True
    return False


# ── views ────────────────────────────────────────────────────────────────────
_VIEW_CACHE: dict = {}
_VIEW_LOCK = threading.Lock()
_VIEW_TTL = 300


def view_bases(ctype: str, creds: dict, names: set, cache_key: str) -> dict:
    """{view name: {base table names}} for the names that are views, following
    views of views (3 levels), from the database's own catalog. Cached 5 min per
    connection; any failure returns what it has (never blocks a call by itself)."""
    from . import policy
    fam = policy.DB_FAMILIES.get(ctype)
    names = {n for n in names if n and re.match(r"^[a-z0-9_$.]+$", n)}
    if fam not in ("pg", "mysql") or not names or not (creds or {}).get("password"):
        return {}
    now = time.time()
    with _VIEW_LOCK:
        cached = _VIEW_CACHE.get(cache_key)
        if cached and cached[0] > now - _VIEW_TTL:
            known = cached[1]
        else:
            known = {}
    todo = {n.split(".")[-1] for n in names} - set(known)
    try:
        depth = 0
        while todo and depth < 3:
            found = _lookup_views(fam, ctype, creds, todo)
            for n in todo:
                known[n] = found.get(n, set())
            todo = {b.split(".")[-1] for v in found.values() for b in v} - set(known)
            depth += 1
    except Exception:
        pass
    with _VIEW_LOCK:
        _VIEW_CACHE[cache_key] = (now, known)

    def expand(n, seen):
        out = set()
        for b in known.get(n.split(".")[-1], set()):
            if b not in seen:
                out.add(b)
                out.add(b.split(".")[-1])
                out |= expand(b, seen | {b})
        return out
    return {n: expand(n, {n}) for n in names if known.get(n.split(".")[-1])}


def _lookup_views(fam: str, ctype: str, creds: dict, names: set) -> dict:
    from . import policy
    out: dict = {}
    if fam == "pg":
        con = policy.pg_connect(creds, timeout=8)
        try:
            rows = con.run(
                """select distinct v.relname, tn.nspname || '.' || t.relname
                     from pg_depend d
                     join pg_rewrite r on r.oid = d.objid
                     join pg_class v on v.oid = r.ev_class
                     join pg_class t on t.oid = d.refobjid
                     join pg_namespace tn on tn.oid = t.relnamespace
                    where d.classid = 'pg_rewrite'::regclass and d.refclassid = 'pg_class'::regclass
                      and v.relkind in ('v', 'm') and t.oid <> v.oid and v.relname = any(:n)""",
                n=list(names))
        finally:
            con.close()
        for v, base in rows:
            out.setdefault(v.lower(), set()).add(base.lower())
        return out
    con = policy._mysql_connect(creds, timeout=8)
    try:
        cur = con.cursor()
        marks = ",".join(["%s"] * len(names))
        try:
            cur.execute(f"""select VIEW_NAME, concat(TABLE_SCHEMA, '.', TABLE_NAME)
                              from information_schema.VIEW_TABLE_USAGE where VIEW_NAME in ({marks})""", list(names))
            for v, base in cur.fetchall():
                out.setdefault(str(v).lower(), set()).add(str(base).lower())
        except Exception:
            # MariaDB / older MySQL: read the view's own definition.
            cur.execute(f"""select TABLE_NAME, VIEW_DEFINITION from information_schema.VIEWS
                             where TABLE_NAME in ({marks})""", list(names))
            for v, definition in cur.fetchall():
                for st in analyze(str(definition or ""), ctype):
                    out.setdefault(str(v).lower(), set()).update(st["idents"])
        cur.close()
    finally:
        con.close()
    return out
