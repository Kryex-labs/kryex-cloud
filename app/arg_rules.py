"""Argument rules: Allow / Ask / Block a tool call by what's IN its arguments.

Every MCP server and connector implements its tools its own way, and Kryex
can't see inside them -- but every call passes through Kryex with its tool
name and its arguments. So these rules look only at that, the same for any
server:

  {"id": "r1", "tool": "create_or_update_file",          # or "*" = every tool
   "when": [{"arg": "repo", "op": "not_starts_with", "value": "acme/sandbox-"}],
   "action": "ask", "note": "only sandbox repos run freely"}

All conditions of a rule must match; among the rules that match a call the
strictest action wins (block > ask > allow); org-wide and per-person rules
combine the same way. A rule never loosens anything: Allow only documents.

Condition ops
  equals / not_equals / starts_with / not_starts_with / ends_with /
  contains / not_contains / matches / not_matches (glob: *, ?) /
  one_of / not_one_of (value: list) -- strings, case-insensitive;
  gt / lt (numbers); exists / missing;
  sql_has (value: list of SQL operations, read by app/sql_guard.py);
  domain_in / domain_not_in (value: list of domains, *.example.com ok).
An argument path may be dotted ("pull_request.base"); an argument holding a
list matches when ANY item matches (for not_* ops: when ANY item violates --
i.e. the negative ops are strict). Missing arguments match nothing except
"missing" (and the not_* ops, which then treat it as not matching the value
-- a rule "block when repo not_starts_with acme/" also blocks a call that
leaves repo out).
"""
import fnmatch
import json
import re

OPS = ("equals", "not_equals", "starts_with", "not_starts_with", "ends_with", "contains", "not_contains",
       "matches", "not_matches", "one_of", "not_one_of", "gt", "lt", "exists", "missing",
       "sql_has", "domain_in", "domain_not_in")
NEGATIVE = {"not_equals", "not_starts_with", "not_contains", "not_matches", "not_one_of", "domain_not_in"}
LIST_VALUE = {"one_of", "not_one_of", "sql_has", "domain_in", "domain_not_in"}
ACTIONS = ("allow", "ask", "block")
_RANK = {"allow": 0, "ask": 1, "block": 2}
MAX_RULES = 200


def normalize(raw) -> list:
    """Validated, canonical rules (raises ValueError with the problem)."""
    if raw in (None, ""):
        return []
    if not isinstance(raw, list):
        raise ValueError("argument rules must be a list")
    if len(raw) > MAX_RULES:
        raise ValueError(f"at most {MAX_RULES} argument rules")
    out, ids = [], set()
    for i, r in enumerate(raw):
        if not isinstance(r, dict):
            raise ValueError("each argument rule must be an object")
        tool = str(r.get("tool") or "").strip()
        if not tool or not re.match(r"^(\*|[A-Za-z0-9_.:\-]{1,128})$", tool):
            raise ValueError(f"rule {i + 1}: tool must be a tool name or *")
        action = r.get("action")
        if action not in ACTIONS:
            raise ValueError(f"rule {i + 1}: action must be allow, ask or block")
        when = r.get("when") or []
        if not isinstance(when, list) or not when:
            raise ValueError(f"rule {i + 1}: needs at least one condition")
        conds = []
        for c in when:
            if not isinstance(c, dict):
                raise ValueError(f"rule {i + 1}: each condition must be an object")
            arg = str(c.get("arg") or "").strip()
            op = c.get("op")
            if not arg or not re.match(r"^[A-Za-z0-9_\-]+(\.[A-Za-z0-9_\-]+){0,5}$", arg):
                raise ValueError(f"rule {i + 1}: '{arg}' is not an argument name")
            if op not in OPS:
                raise ValueError(f"rule {i + 1}: unknown condition '{op}'")
            val = c.get("value")
            if op in ("exists", "missing"):
                val = None
            elif op in LIST_VALUE:
                if isinstance(val, str):
                    val = [v.strip() for v in val.split(",") if v.strip()]
                if not isinstance(val, list) or not val or not all(isinstance(v, (str, int, float)) for v in val):
                    raise ValueError(f"rule {i + 1}: '{op}' needs a list of values")
                val = [str(v)[:300] for v in val][:100]
                if op == "sql_has":
                    from . import policy
                    bad = [v for v in val if v not in policy.SQL_OPERATIONS]
                    if bad:
                        raise ValueError(f"rule {i + 1}: unknown SQL operation(s) {', '.join(bad)}")
            elif op in ("gt", "lt"):
                try:
                    val = float(val)
                except (TypeError, ValueError):
                    raise ValueError(f"rule {i + 1}: '{op}' needs a number")
            else:
                if val is None or isinstance(val, (dict, list)):
                    raise ValueError(f"rule {i + 1}: '{op}' needs a value")
                val = str(val)[:300]
            conds.append({"arg": arg, "op": op, "value": val})
        rid = str(r.get("id") or f"r{i + 1}")[:40]
        while rid in ids:
            rid += "_"
        ids.add(rid)
        out.append({"id": rid, "tool": tool, "when": conds, "action": action, "note": str(r.get("note") or "")[:200]})
    return out


def _get(args, path: str):
    cur = args
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        else:
            return _MISSING
    return cur


_MISSING = object()


def _host(v: str) -> str:
    from urllib.parse import urlparse
    raw = str(v or "").strip()
    if raw and "://" not in raw:
        raw = "https://" + raw
    try:
        return (urlparse(raw).hostname or "").lower()
    except Exception:
        return ""


def _one(op: str, value, x) -> bool:
    """One scalar against one condition (positive form)."""
    s = "" if x is None else (json.dumps(x, sort_keys=True) if isinstance(x, (dict, list)) else str(x))
    sl = s.lower()
    base = op[4:] if op in NEGATIVE and op.startswith("not_") else op
    if op in ("domain_in", "domain_not_in"):
        from . import policy
        h = _host(s)
        return bool(h) and any(policy._host_matches(h, d) for d in value)
    if base == "equals":
        return sl == str(value).lower()
    if base == "starts_with":
        return sl.startswith(str(value).lower())
    if base == "ends_with":
        return sl.endswith(str(value).lower())
    if base == "contains":
        return str(value).lower() in sl
    if base == "matches":
        return fnmatch.fnmatchcase(sl, str(value).lower())
    if base == "one_of":
        return sl in {str(v).lower() for v in value}
    if op in ("gt", "lt"):
        try:
            n = float(x)
        except (TypeError, ValueError):
            return False
        return n > value if op == "gt" else n < value
    if op == "sql_has":
        from . import policy
        try:
            found = {o for st in policy.sql_statements(s) for o in st["ops"]}
        except Exception:
            found = {"other"}
        return bool(found & set(value))
    return False


def _cond(c: dict, args: dict) -> bool:
    x = _get(args or {}, c["arg"])
    op = c["op"]
    if op == "exists":
        return x is not _MISSING and x is not None
    if op == "missing":
        return x is _MISSING or x is None
    neg = op in NEGATIVE
    if x is _MISSING or x is None:
        return neg              # "not_starts_with acme/" also catches a call that leaves it out
    items = x if isinstance(x, list) else [x]
    if not items:
        return neg
    if neg:
        return any(not _one(op, c["value"], it) for it in items)
    return any(_one(op, c["value"], it) for it in items)


def evaluate(rules: list, tool: str, args: dict, personal: bool = False) -> dict:
    """{"action": "allow"|"ask"|"block", "reason": str, "rule": id} -- strictest matching rule."""
    best = {"action": "allow", "reason": "", "rule": ""}
    for r in rules or []:
        if r.get("tool") not in (tool, "*"):
            continue
        try:
            hit = all(_cond(c, args) for c in r.get("when") or [])
        except Exception:
            hit = True        # a rule that can't be evaluated is applied (fail closed)
        if hit and _RANK[r["action"]] > _RANK[best["action"]]:
            who = " for you" if personal else ""
            what = r.get("note") or describe_rule(r)
            best = {"action": r["action"], "rule": r.get("id", ""),
                    "reason": (f"{tool} is blocked{who} when {what}" if r["action"] == "block"
                               else f"{tool} needs an admin's approval{who} when {what}")}
    return best


def describe_rule(r: dict) -> str:
    words = {"equals": "is", "not_equals": "isn't", "starts_with": "starts with", "not_starts_with": "doesn't start with",
             "ends_with": "ends with", "contains": "contains", "not_contains": "doesn't contain", "matches": "matches",
             "not_matches": "doesn't match", "one_of": "is one of", "not_one_of": "isn't one of", "gt": "is over",
             "lt": "is under", "exists": "is given", "missing": "is left out", "sql_has": "runs",
             "domain_in": "points to", "domain_not_in": "points outside"}
    parts = []
    for c in r.get("when") or []:
        v = c.get("value")
        v = "" if v is None else (", ".join(v) if isinstance(v, list) else str(v))
        parts.append(f"{c['arg']} {words.get(c['op'], c['op'])}{(' ' + v) if v else ''}")
    return " and ".join(parts)


def describe(rules: list, personal: bool = False) -> str:
    """One line for the agent's manifest."""
    rs = [r for r in rules or [] if r.get("action") in ("ask", "block")]
    if not rs:
        return ""
    label = "Your own argument rules: " if personal else "Argument rules: "
    return label + "; ".join(f"{r['tool']} — {'blocked' if r['action'] == 'block' else 'needs approval'} when "
                             f"{r.get('note') or describe_rule(r)}" for r in rs[:12]) + "."
