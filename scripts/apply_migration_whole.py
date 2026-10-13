# -*- coding: utf-8 -*-
"""Apply a migration that contains function bodies (dollar-quoted $fn$ ...
$fn$ blocks with semicolons inside), which scripts/apply_migration.py's
naive split-on-';' would cut apart.

Splits on ';' only OUTSIDE dollar-quoted blocks, strips `--` comment lines,
runs every statement in ONE transaction (all or nothing).

Usage:  python scripts/apply_migration_whole.py migrations/036_audit_append_only.sql
"""
import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
from apply_migration import env_db_url, parse  # noqa: E402  (same .env and URL parsing)
import pg8000.native  # noqa: E402


def statements(sql: str) -> list:
    sql = "\n".join(l for l in sql.splitlines() if not l.lstrip().startswith("--"))
    out, buf, tag = [], [], None
    for tok in re.split(r"(\$[A-Za-z_]*\$|;)", sql):
        if tok is None or tok == "":
            continue
        if re.fullmatch(r"\$[A-Za-z_]*\$", tok):
            tag = None if tag == tok else (tag or tok)
            buf.append(tok)
        elif tok == ";" and tag is None:
            st = "".join(buf).strip()
            if st:
                out.append(st)
            buf = []
        else:
            buf.append(tok)
    tail = "".join(buf).strip()
    if tail:
        out.append(tail)
    return out


def main(path: str):
    sql = open(path, encoding="utf-8").read()
    sts = statements(sql)
    u = parse(env_db_url())
    con = pg8000.native.Connection(u["user"], host=u["host"], port=u["port"], database=u["database"],
                                   password=u["password"], ssl_context=True, timeout=60)
    con.run("begin")
    try:
        for i, st in enumerate(sts, 1):
            con.run(st)
            print(f"[{i}/{len(sts)}] ok: {st.splitlines()[0][:80]}")
        con.run("commit")
    except Exception:
        con.run("rollback")
        raise
    print(f"DONE: {path}")


if __name__ == "__main__":
    main(sys.argv[1])
