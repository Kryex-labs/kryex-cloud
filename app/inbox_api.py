"""Admin Inbox: everything that needs an admin, in one list.

GET /admin/inbox gathers, for the caller's org:
  decide     - pending approvals (held agent calls on connections, MCP servers,
               connectors, the browser; connection access requests) and pending
               model access requests. Decided on the Inbox itself, or on the
               page each item links to.
  attention  - open security findings, MCP tools waiting for review, MCP servers
               whose sign-in or tool discovery failed, people whose sign-in to a
               connection or connector expired, connectors whose provider-side
               setup isn't done while people use them or fail to sign in.
  fyi        - what happened in the last `days`: approvals decided or expired,
               model requests resolved, findings reviewed, people who joined.

Every item carries the person it's about (when there is one) and a link to the
exact place it came from. `people`, `teams`, `groups` and `roles` describe the
people the items mention, so the console filters by person, team, group and
role without another call. Nothing here changes data except expiring held calls
older than a day, exactly as GET /admin/approvals does.
"""
import json
from urllib.parse import quote
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends

from .admin_api import admin_auth, _caller_org, _ORG_SCOPE, _org_args, usage_view
from .main import db
from . import quota as _quota

router = APIRouter(prefix="/admin")

BROWSER_TYPES = ("browser_mcp", "web_research")
CAP_LABEL = {"read": "READ", "write": "WRITE", "admin": "ADMIN"}


def _iso(v):
    if v is None:
        return None
    if isinstance(v, datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v.isoformat()
    return str(v)


def _subj(v) -> dict:
    if isinstance(v, dict):
        return v
    try:
        return json.loads(v or "{}") or {}
    except (TypeError, ValueError):
        return {}


def _short(s, n=140):
    s = " ".join(str(s or "").split())
    return s if len(s) <= n else s[: n - 1] + "…"


def _approval_where(s: dict, ctype: str | None):
    """(source, place label, link) for an approval, by where the call was held."""
    cid = s.get("connection_id") or ""
    name = s.get("connection") or "a connection"
    if s.get("kind") == "connector" or str(cid).startswith("connector:"):
        return "connectors", f"{name} · Connector", f"/connectors?connector={str(cid).split(':', 1)[-1]}"
    if ctype == "generic_mcp":
        return "mcp", f"{name} · MCP server", f"/mcp-servers?server={cid}&tab=access"
    if ctype in BROWSER_TYPES:
        return "browser", f"{name} · Browser", f"/connections?conn={cid}&tab=access"
    label = {"postgres": "Postgres", "mysql": "MySQL", "databricks": "Databricks", "datadog": "Datadog",
             "snowflake": "Snowflake", "mssql": "SQL Server", "mariadb": "MariaDB"}.get(ctype or "", "Connection")
    return "connections", f"{name} · {label}", f"/connections?conn={cid}&tab=access"


def _approval_item(r, ctype, section):
    aid, kind, subj, uid, email, status, created, decided_at, decided_by = r
    s = _subj(subj)
    source, place, href = _approval_where(s, ctype)
    if section == "decide" and source in ("connections", "browser"):
        href = f"/connections?approval={aid}"       # the Connections page opens and scrolls to it
    tool = s.get("tool") or ""
    item = {"id": f"approval:{aid}", "section": section, "source": source,
            "user_id": str(uid) if uid else None, "email": email, "created_at": _iso(created),
            "approval": {"id": aid, "kind": kind, "status": status,
                         "capability": s.get("capability") or "read"},
            "connection": s.get("connection") or "", "place": place,
            "link": {"href": href, "label": f"Open {s.get('connection') or 'it'}"}}
    facts = [["Requested by", email or "—"], ["Where", place]]
    if kind == "access_request":
        cap = CAP_LABEL.get(s.get("capability") or "read", str(s.get("capability")).upper())
        item.update(kind="access_request", kind_label="Access request",
                    title=f"{cap} access to {s.get('connection') or 'a connection'}")
        facts.append(["Asks for", cap])
        if s.get("reason"):
            item["ask"] = _short(s["reason"], 600)
    else:
        what = {"connectors": "Held connector call", "mcp": "Held MCP call", "browser": "Held browser action"}.get(
            source, "Held agent call")
        op = str(s.get("op_class") or "").upper()
        if s.get("sql"):
            first = (s["sql"].strip().split() or ["SQL"])[0].upper()
            title = f"{first} on {s.get('connection') or 'a database'}"
            code = {"label": "Exact request", "text": s["sql"]}
        elif s.get("url"):
            title = f"{tool or 'Open'} {s['url']}" if tool != "navigate" else f"Open {s['url']}"
            code = {"label": "Exact request", "text": json.dumps({"tool": tool, "url": s["url"], **(
                {"query": s["query"]} if s.get("query") else {})}, indent=2)}
        elif s.get("query"):
            title = f"{tool or 'Search'}: {_short(s['query'], 60)}"
            code = {"label": "Exact request", "text": s["query"]}
        else:
            title = f"{tool or 'A call'} on {s.get('connection') or 'a server'}"
            args = s.get("args") or {}
            code = {"label": "Arguments", "text": json.dumps(args, indent=2, default=str)} if args else None
        item.update(kind="held_call", kind_label=what, title=_short(title, 110), tool=tool)
        if tool:
            facts.append(["Tool", tool])
        if op:
            facts.append(["Graded as", op])
        if s.get("rule"):
            facts.append(["Rule", _short(s["rule"], 120)])
        if code:
            item["code"] = code
        if s.get("request"):
            item["ask"] = _short(s["request"], 600)
        elif s.get("reason"):
            item["ask"] = _short(s["reason"], 600)
    if section == "fyi":
        verb = {"approved": "approved", "denied": "denied", "expired": "expired"}.get(status, status)
        who = decided_by if decided_by and status != "expired" else ""
        item["title"] = f"{item['title']} — {verb}" + (f" by {who}" if who else "")
        item["status"] = status
        item["created_at"] = _iso(decided_at or created)
        facts.append(["Requested", _iso(created) or "—"])
    item["facts"] = facts
    return item


def _finding_time(f: dict):
    ev = f.get("evidence") or {}
    for k in ("last_ts", "ts", "ts_b", "ts_a", "first_seen"):
        if ev.get(k):
            return str(ev[k])
    return None


def collect(con, oid: str, days: int) -> dict:
    items: list[dict] = []
    days = max(1, min(int(days), 90))

    # ── approvals ──────────────────────────────────────────────────────────
    con.run("""update kryex.approvals set status = 'expired'
                where org_id = cast(:org as uuid) and kind = 'action_approval' and status = 'pending'
                  and created_at < now() - interval '24 hours'""", org=oid)
    ctypes = {str(r[0]): r[1] for r in con.run(
        "select id, type from kryex.connections where org_id = cast(:org as uuid)", org=oid)}
    rows = con.run(
        """select a.id, a.kind, a.subject, a.requested_by, p.email, a.status, a.created_at,
                  a.decided_at, a.decided_by
             from kryex.approvals a
             left join kryex.profiles p on p.user_id = a.requested_by
            where a.org_id = cast(:org as uuid)
              and (a.status = 'pending'
                   or coalesce(a.decided_at, a.created_at) > now() - make_interval(days => :d))
            order by a.created_at desc limit 400""", org=oid, d=days)
    for r in rows:
        s = _subj(r[2])
        section = "decide" if r[5] == "pending" else "fyi"
        items.append(_approval_item(r, ctypes.get(str(s.get("connection_id") or "")), section))

    # ── model requests: access to a model, or more usage of one ────────────
    items.extend(model_request_items(con, oid, days))

    # ── security findings ──────────────────────────────────────────────────
    try:
        from . import anomaly as _anomaly
        findings = _anomaly.run_all(con, oid, hours=24 * min(days, 7))
        acks = {r[0]: (r[1], r[2], r[3]) for r in con.run(
            """select fingerprint, status, acted_by, acted_at from kryex.anomaly_acks
                where org_id = cast(:o as uuid)""", o=oid)}
    except Exception:            # a detector failing must not take the Inbox down
        findings, acks = [], {}
    for f in findings:
        if f.get("kind") == "detector_error":
            continue
        ack = acks.get(f["fingerprint"])
        when = _finding_time(f)
        base = {"source": "security", "kind": "finding", "kind_label": "Security finding",
                "severity": f.get("severity"), "user_id": f.get("user_id"), "email": f.get("email"),
                "place": "Security", "summary": _short(f.get("detail"), 300),
                "facts": [["Severity", str(f.get("severity") or "").upper()], ["Detector", f.get("kind")],
                          ["Person", f.get("email") or "—"]],
                "link": {"href": f"/security?finding={f['fingerprint']}", "label": "Open in Security"}}
        if not ack:
            items.append({**base, "id": f"finding:{f['fingerprint']}", "section": "attention",
                          "title": _short(f.get("summary"), 110), "created_at": when})
        elif ack[2] and _ts(ack[2]) > (datetime.now(timezone.utc) - timedelta(days=days)).timestamp():
            items.append({**base, "id": f"finding:{f['fingerprint']}", "section": "fyi", "status": ack[0],
                          "title": f"{_short(f.get('summary'), 90)} — {ack[0]} by {ack[1]}",
                          "created_at": _iso(ack[2])})

    # ── MCP tools waiting for review; MCP servers that can't be reached ────
    rows = con.run(
        """select c.id, c.name, count(t.id), max(t.updated_at),
                  string_agg(t.tool_name, ', ' order by t.tool_name)
             from kryex.connections c
             join kryex.connection_tools t on t.connection_id = c.id and t.status = 'quarantined'
            where c.org_id = cast(:o as uuid) and c.type = 'generic_mcp' and c.status = 'active'
            group by c.id, c.name""", o=oid)
    for cid, name, n, newest, names in rows:
        items.append({
            "id": f"tools_review:{cid}", "section": "attention", "source": "mcp", "kind": "tools_review",
            "kind_label": "MCP tools to review", "title": f"{n} tool{'s' if n != 1 else ''} on {name} waiting for review",
            "summary": "New or changed tools stay off until an admin reviews them.",
            "created_at": _iso(newest), "place": f"{name} · MCP server", "connection": name,
            "facts": [["Server", name], ["Waiting", str(n)], ["Tools", _short(names, 200)]],
            "link": {"href": f"/mcp-servers?server={cid}&tab=tools&filter=review", "label": "Review tools"}})
    rows = con.run(
        """select c.id, c.name, c.type, co.status, co.last_error, co.updated_at,
                  c.discovery_status, c.discovery_error, c.last_introspected_at
             from kryex.connections c
             left join kryex.connection_oauth co on co.connection_id = c.id
            where c.org_id = cast(:o as uuid) and c.status <> 'disabled'
              and (co.status in ('error', 'reauth_required') or c.discovery_status = 'error')""", o=oid)
    for cid, name, ctype, ost, oerr, oat, dst, derr, dat in rows:
        oauth_bad = ost in ("error", "reauth_required")
        mcp = ctype == "generic_mcp"
        items.append({
            "id": f"server_down:{cid}", "section": "attention", "source": "mcp" if mcp else "connections",
            "kind": "unreachable", "kind_label": "Sign-in needed" if oauth_bad else "Unreachable",
            "title": f"{name}: {'sign in again' if ost == 'reauth_required' else 'sign-in failed' if oauth_bad else 'tool discovery failed'}",
            "summary": _short(oerr if oauth_bad else derr, 300), "created_at": _iso(oat if oauth_bad else dat),
            "place": f"{name} · {'MCP server' if mcp else 'Connection'}", "connection": name,
            "facts": [["Server", name], ["Problem", _short(oerr if oauth_bad else derr, 160) or "—"]],
            "link": {"href": f"/mcp-servers?server={cid}&tab=tools" if mcp else f"/connections?conn={cid}&tab=settings",
                     "label": f"Open {name}"}})

    # ── expired sign-ins (each person's own account) ───────────────────────
    rows = con.run(
        """select c.id, c.name, t.user_id, p.email, t.updated_at, t.last_error
             from kryex.user_connection_tokens t
             join kryex.connections c on c.id = t.connection_id
             join kryex.profiles p on p.user_id = t.user_id
            where c.org_id = cast(:o as uuid) and t.status = 'reauth'""", o=oid)
    for cid, name, uid, email, at, err in rows:
        items.append({
            "id": f"signin:{cid}:{uid}", "section": "attention", "source": "connections", "kind": "signin_expired",
            "kind_label": "Sign-in expired", "title": f"{email}'s sign-in to {name} expired",
            "summary": "Their calls are refused until they sign in again. Kryex asks them on their next call.",
            "user_id": str(uid), "email": email, "created_at": _iso(at), "place": f"{name} · Connection",
            "connection": name, "facts": [["Person", email], ["Connection", name], ["Error", _short(err, 160) or "—"]],
            "link": {"href": f"/connections?conn={cid}&tab=access&person={uid}", "label": f"Open sign-ins for {name}"}})
    rows = con.run(
        """select k.id, k.name, t.user_id, p.email, t.updated_at, t.last_error
             from kryex.user_connector_tokens t
             join kryex.connector_catalog k on k.id = t.connector_id
             join kryex.profiles p on p.user_id = t.user_id
            where t.org_id = cast(:o as uuid) and t.status = 'reauth_required'""", o=oid)
    for kid, name, uid, email, at, err in rows:
        items.append({
            "id": f"connector_signin:{kid}:{uid}", "section": "attention", "source": "connectors",
            "kind": "signin_expired", "kind_label": "Sign-in expired",
            "title": f"{email}'s {name} sign-in needs renewing",
            "summary": "They reconnect from Settings → Connectors in Kryex Code.",
            "user_id": str(uid), "email": email, "created_at": _iso(at), "place": f"{name} · Connector",
            "connection": name, "facts": [["Person", email], ["Connector", name], ["Error", _short(err, 160) or "—"]],
            "link": {"href": f"/connectors?connector={kid}&person={uid}", "label": f"Open {name}"}})

    # ── connectors whose provider-side setup isn't done ────────────────────
    rows = con.run(
        """select k.id, k.name, k.admin_setup,
                  (select count(*) from kryex.user_connector_tokens t
                    where t.connector_id = k.id and t.org_id = cast(:o as uuid)),
                  (select count(*) from kryex.connector_signin_failures f
                     join kryex.profiles p on p.user_id = f.user_id
                    where f.connector_id = k.id and p.org_id = cast(:o as uuid)
                      and f.at > now() - interval '7 days'),
                  (select max(f.at) from kryex.connector_signin_failures f
                     join kryex.profiles p on p.user_id = f.user_id
                    where f.connector_id = k.id and p.org_id = cast(:o as uuid))
             from kryex.connector_catalog k
             left join kryex.org_connector_policy pol
                    on pol.connector_id = k.id and pol.org_id = cast(:o as uuid)
            where k.status = 'published' and coalesce(k.admin_setup, '') <> ''
              and pol.setup_done_at is null and coalesce(pol.enabled, true)""", o=oid)
    for kid, name, steps, users, fails, last_fail in rows:
        if not users and not fails:
            continue
        who = f"{fails} sign-in failure{'s' if fails != 1 else ''} this week" if fails else f"{users} connected"
        items.append({
            "id": f"connector_setup:{kid}", "section": "attention", "source": "connectors", "kind": "connector_setup",
            "kind_label": "Connector setup", "title": f"{name} needs setup on the provider's side",
            "summary": _short(steps, 300), "created_at": _iso(last_fail), "place": f"{name} · Connector",
            "connection": name, "facts": [["Connector", name], ["Status", who]],
            "link": {"href": f"/connectors?connector={kid}", "label": f"Set up {name}"}})

    # ── people who joined ──────────────────────────────────────────────────
    rows = con.run(
        f"""select p.user_id, p.email, p.created_at from kryex.profiles p
             where {_ORG_SCOPE} and p.created_at > now() - make_interval(days => :d)
             order by p.created_at desc limit 50""", d=days, **_org_args(oid))
    for uid, email, at in rows:
        items.append({
            "id": f"joined:{uid}", "section": "fyi", "source": "people", "kind": "joined", "kind_label": "New person",
            "title": f"{email} joined", "user_id": str(uid), "email": email, "created_at": _iso(at),
            "place": "Users", "facts": [["Person", email]],
            "link": {"href": f"/users?open={uid}", "label": "Open in Users"}})

    # ── who these people are: team, groups, role ──────────────────────────
    # ── skill suggestions (migration 051) ─────────────────────────────────
    try:
        items.extend(_skill_suggestion_items(con, oid, days))
    except Exception:
        pass                    # a problem here must never take the whole inbox down

    uids = sorted({i["user_id"] for i in items if i.get("user_id")})
    people, teams, groups = {}, {}, {}
    if uids:
        for uid, email, sid, sname, rname, is_admin in con.run(
                """select p.user_id::text, p.email, s.id::text, s.name, r.name,
                          exists(select 1 from kryex.admins a where a.user_id = p.user_id
                                    and a.org_id = cast(:o as uuid) and a.status <> 'revoked')
                     from kryex.profiles p
                     left join kryex.role_bindings rb on rb.principal_kind = 'user' and rb.principal_id = p.user_id
                     left join kryex.roles r on r.id = rb.role_id
                     left join kryex.scopes s on s.id = rb.scope_id and s.kind <> 'org'
                    where p.user_id::text = any(:u)""", o=oid, u=uids):
            p = people.setdefault(uid, {"email": email, "team_id": None, "team": None, "groups": [],
                                        "role": "admin" if is_admin else (rname or "developer")})
            if sid and not p["team_id"]:
                p["team_id"], p["team"] = sid, sname
                teams[sid] = sname
        for gid, gname, uid in con.run(
                """select g.id::text, g.name, m.user_id::text from kryex.group_members m
                     join kryex.groups g on g.id = m.group_id
                    where g.org_id = cast(:o as uuid) and m.user_id::text = any(:u)""", o=oid, u=uids):
            if uid in people:
                people[uid]["groups"].append({"id": gid, "name": gname})
                groups[gid] = gname

    order = {"decide": 0, "attention": 1, "fyi": 2}
    items.sort(key=lambda i: (order[i["section"]], -(_ts(i.get("created_at")))))
    return {
        "generated_at": datetime.now(timezone.utc).isoformat(), "days": days, "items": items,
        "people": people,
        "teams": [{"id": k, "name": v} for k, v in sorted(teams.items(), key=lambda x: x[1].lower())],
        "groups": [{"id": k, "name": v} for k, v in sorted(groups.items(), key=lambda x: x[1].lower())],
        "roles": sorted({p["role"] for p in people.values()}),
        "counts": {s: sum(1 for i in items if i["section"] == s) for s in order},
    }


def _fmt(n) -> str:
    return _quota.fmt_tokens(int(n or 0))


def _usage_facts(u: dict) -> list:
    """Plain facts about where a person stands, for the admin deciding a request for more."""
    if not u:
        return []
    if not u["limit"]:
        used = f"{_fmt(u['used'])} tokens (no limit)"
    else:
        pct = min(100, round(u["used"] * 100 / u["limit"])) if u["limit"] else 0
        used = f"{_fmt(u['used'])} of {_fmt(u['limit'])} tokens ({pct}%)"
    facts = [["Used this period", used], ["Limit set by", u["scope_label"]]]
    if u.get("bonus"):
        facts.append(["Extra this period", f"+{_fmt(u['bonus'])} tokens (included above)"])
    facts.append(["Resets", u["reset_at"]])
    return facts


def _decision_text(mode, amount, until, reason) -> str:
    if mode == "extra":
        return f"gave +{_fmt(amount)} tokens for this period"
    if mode == "raise":
        return "removed the limit" if not amount else f"raised the limit to {_fmt(amount)} tokens"
    if mode == "decline":
        return "declined"
    if mode == "access":
        return "granted access"
    return ""


def model_request_items(con, oid: str, days: int) -> list:
    """Inbox items for kryex.access_requests. kind 'access' = "let me use this model" (granted from
    Access & quotas / the Inbox's Grant); kind 'more_usage' = "I need more of a model I already use"
    (decided with POST /admin/access-requests/decide: extra for this period, a raised limit, or a
    decline with a reason). A pending request for more usage carries where the person stands now."""
    new_schema = _quota.has_more_usage_schema(con)
    extra = ("r.kind, r.note, r.decided_mode, r.decided_amount, r.decided_until, r.decline_reason" if new_schema
             else "'access', '', null, null, null::timestamptz, null")
    rows = con.run(
        f"""select r.id, r.user_id, p.email, r.model_key, coalesce(m.display_name, r.model_key),
                   r.status, r.created_at, r.resolved_at, {extra}
              from kryex.access_requests r
              join kryex.profiles p on p.user_id = r.user_id
              left join kryex.gateway_models m on m.key = r.model_key
             where {_ORG_SCOPE}
               and (r.status = 'pending' or coalesce(r.resolved_at, r.created_at) > now() - make_interval(days => :d))
             order by r.created_at desc limit 200""", d=days, **_org_args(oid))
    # Where each person waiting on more usage stands now -- one states() call per person.
    usage = {}
    by_user = {}
    for r in rows:
        if r[5] == "pending" and r[8] == "more_usage":
            by_user.setdefault(str(r[1]), set()).add(r[3])
    for uid, keys in by_user.items():
        try:
            for k, st in _quota.states(con, uid, sorted(keys)).items():
                usage[(uid, k)] = usage_view(st)
        except Exception:
            pass
    out = []
    for rid, uid, email, mkey, mname, status, created, resolved, kind, note, dmode, damount, duntil, dreason in rows:
        pending = status == "pending"
        more = kind == "more_usage"
        link = {"href": f"/manage-models?request={rid}&user={uid}&model={quote(str(mkey), safe='')}",
                "label": "Open in Access & quotas"}
        item = {
            "id": f"model_request:{rid}", "section": "decide" if pending else "fyi", "source": "models",
            "user_id": str(uid), "email": email, "created_at": _iso(created if pending else (resolved or created)),
            "place": "Access & quotas", "status": None if pending else status, "link": link,
        }
        if more:
            u = usage.get((str(uid), mkey)) if pending else None
            item.update(kind="usage_request", kind_label="More usage",
                        title=f"More usage on {mname}",
                        facts=[["Requested by", email], ["Model", mname], *_usage_facts(u)])
            item["usage_request"] = {"id": rid, "model_key": mkey, "model_name": mname, "usage": u}
            if not pending:
                what = _decision_text(dmode, damount, duntil, dreason) or (
                    "granted" if status == "granted" else "declined")
                item["title"] = f"More usage on {mname} — {what}"
                if dreason:
                    item["facts"].append(["Reason given", _short(dreason, 300)])
                if dmode == "extra" and duntil:
                    item["facts"].append(["Extra until", _iso(duntil)])
        else:
            item["model_request"] = {"id": rid, "model_key": mkey}
            item.update(kind="model_request", kind_label="Model request",
                        title=f"Use {mname}" if pending else f"{mname} request — {'granted' if status == 'granted' else 'dismissed'}",
                        facts=[["Requested by", email], ["Model", mname], ["Model key", mkey]])
            if not pending and dreason:
                item["facts"].append(["Reason given", _short(dreason, 300)])
        if note:
            item["ask"] = _short(note, 600)
        out.append(item)
    return out


def _skill_suggestion_items(con, oid: str, days: int) -> list:
    """A member offered one of their personal skills to the org: pending ones need a decision, decided
    ones show for a while like the other requests. Approve / decline: app/org_agent.py."""
    out = []
    rows = con.run("""select id, user_id, email, name, description, content, note, status, decided_by,
                              decided_at, decline_reason, created_at
                         from kryex.org_skill_suggestions
                        where org_id = cast(:o as uuid) and status <> 'withdrawn'
                          and (status = 'pending' or coalesce(decided_at, created_at) > now() - make_interval(days => :d))
                        order by created_at desc limit 200""", o=oid, d=days)
    for i, uid, email, name, desc, content, note, status, by, at, why, created in rows:
        pending = status == "pending"
        item = {"id": f"skill_suggestion:{i}", "section": "decide" if pending else "fyi", "source": "skills",
                "user_id": str(uid), "email": email, "created_at": _iso(created if pending else (at or created)),
                "kind": "skill_suggestion", "kind_label": "Skill suggestion",
                "title": f"Add \u201c{name}\u201d as an organization skill", "place": "Skills",
                "skill_suggestion": {"id": str(i), "name": name, "description": desc or "", "content": content},
                "code": {"label": "The skill", "text": content},
                "facts": [["Suggested by", email or "\u2014"], ["When to use", _short(desc, 200) or "\u2014"]],
                "link": {"href": f"/skills?suggestion={i}", "label": "Review in Skills"}}
        if note:
            item["ask"] = _short(note, 600)
        if not pending:
            item["title"] += f" \u2014 {status}" + (f" by {by}" if by else "")
            item["status"] = status
            if why:
                item["facts"].append(["Reason", _short(why, 200)])
        out.append(item)
    return out


def _ts(v) -> float:
    if not v:
        return 0.0
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).timestamp()
    try:
        s = str(v).replace(" ", "T")
        d = datetime.fromisoformat(s.replace("Z", "+00:00"))
        if d.tzinfo is None:
            d = d.replace(tzinfo=timezone.utc)
        return d.timestamp()
    except ValueError:
        return 0.0


@router.get("/inbox")
def inbox(days: int = 30, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        return collect(con, oid, days)


@router.get("/inbox/count")
def inbox_count(admin: dict = Depends(admin_auth)):
    """The nav badge: what's waiting on an admin (decide + attention)."""
    with db() as con:
        oid = _caller_org(con, admin)
        d = collect(con, oid, 1)
    return {"decide": d["counts"]["decide"], "attention": d["counts"]["attention"],
            "total": d["counts"]["decide"] + d["counts"]["attention"],
            "high": sum(1 for i in d["items"] if i["section"] == "attention" and i.get("severity") == "high")}
