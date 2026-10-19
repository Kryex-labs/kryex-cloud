"""Kryex Code > Settings > My requests: everything the signed-in person has
asked their admin for, and what happened to it. License-authenticated, always
the caller's own requests only.

  GET  /v1/my/requests?days=90           held agent calls, access requests, model requests (access to a
                                         model, or more usage of one -- with the note and the decision)
  POST /v1/my/requests/model/{id}/withdraw   withdraw a pending model request
  (a pending approval is withdrawn with POST /v1/approvals/{id}/withdraw)

Each item says what was asked (the exact SQL / arguments / URL), where (the
connection, MCP server, connector, browser, or model), why (the original
request to Kryex, or the reason given), and the outcome (waiting, approved,
denied, expired, withdrawn) with who decided and when. The chat a held call
came from is matched on the desktop (held_calls.json), which this server
never sees.
"""
from fastapi import APIRouter, Depends, HTTPException

from .main import db
from .gateway import license_user
from . import inbox_api as _ib
from . import quota as _quota

router = APIRouter()


def _who(decided_by):
    d = str(decided_by or "")
    if not d or d.startswith("requester"):
        return ""
    if d.startswith("admin (via grant)"):
        return "your admin (by granting access)"
    if d == "admin":
        return "your admin"
    return d


@router.get("/v1/my/requests")
def my_requests(days: int = 90, user: dict = Depends(license_user)):
    uid = user["sub"]
    days = max(1, min(int(days), 365))
    items = []
    with db() as con:
        # Same 24 h expiry for held calls as everywhere else.
        con.run("""update kryex.approvals set status = 'expired'
                    where requested_by = cast(:u as uuid) and kind = 'action_approval' and status = 'pending'
                      and created_at < now() - interval '24 hours'""", u=uid)
        rows = con.run("""select a.id, a.kind, a.subject, a.requested_by, p.email, a.status, a.created_at,
                                 a.decided_at, a.decided_by, c.type
                            from kryex.approvals a
                            left join kryex.profiles p on p.user_id = a.requested_by
                            left join kryex.connections c on cast(c.id as text) = a.subject->>'connection_id'
                           where a.requested_by = cast(:u as uuid)
                             and (a.status = 'pending' or a.created_at > now() - make_interval(days => :d))
                           order by a.created_at desc limit 500""", u=uid, d=days)
        for r in rows:
            aid, kind, subj, _uid, _email, status, created, decided_at, decided_by, ctype = r
            it = _ib._approval_item(r[:9], ctype, "decide")
            s = _ib._subj(subj)
            withdrawn = status == "expired" and str(decided_by or "").startswith("requester")
            items.append({
                "id": f"approval:{aid}", "ref": {"type": "approval", "id": aid},
                "kind": it.get("kind"), "kind_label": it.get("kind_label"), "title": it.get("title"),
                "place": it.get("place"), "source": it.get("source"), "connection": it.get("connection") or "",
                "tool": s.get("tool") or "", "op_class": str(s.get("op_class") or "").upper(),
                "capability": str(s.get("capability") or "").upper() if kind == "access_request" else "",
                "code": it.get("code"), "ask": it.get("ask") or "",
                "status": "withdrawn" if withdrawn else status,
                "created_at": _ib._iso(created), "decided_at": _ib._iso(decided_at),
                "decided_by": _who(decided_by),
                "session_id": s.get("session_id") or "",
                "can_withdraw": status == "pending",
            })
        new_schema = _quota.has_more_usage_schema(con)
        extra = ("r.kind, r.note, r.decided_mode, r.decided_amount, r.decided_until, r.decline_reason" if new_schema
                 else "'access', '', null, null, null::timestamptz, null")
        rows = con.run(f"""select r.id, r.model_key, coalesce(m.display_name, r.model_key), r.status, r.created_at,
                                  r.resolved_at, r.resolved_by, {extra}
                             from kryex.access_requests r
                             left join kryex.gateway_models m on m.key = r.model_key
                            where r.user_id = cast(:u as uuid)
                              and (r.status = 'pending' or r.created_at > now() - make_interval(days => :d))
                            order by r.created_at desc limit 200""", u=uid, d=days)
        for rid, mkey, mname, status, created, resolved, resolved_by, kind, note, dmode, damount, duntil, dreason in rows:
            withdrawn = status == "dismissed" and str(resolved_by or "").startswith("requester")
            st = {"pending": "pending", "granted": "approved", "dismissed": "denied"}.get(status, status)
            more = kind == "more_usage"
            decision = None
            if dmode and not withdrawn:
                decision = {"mode": dmode, "amount": damount, "until": _ib._iso(duntil), "reason": dreason or ""}
            items.append({
                "id": f"model_request:{rid}", "ref": {"type": "model_request", "id": rid},
                "kind": "usage_request" if more else "model_request",
                "kind_label": "More usage" if more else "Model request",
                "title": f"More usage on {mname}" if more else f"Use {mname}",
                "place": "Models", "source": "models", "connection": "", "tool": "", "op_class": "", "capability": "",
                "code": None, "ask": note or "", "model": mname, "model_key": mkey,
                "request_kind": kind or "access", "decision": decision, "reason": (dreason or "") if not withdrawn else "",
                "status": "withdrawn" if withdrawn else st,
                "created_at": _ib._iso(created), "decided_at": _ib._iso(resolved),
                "decided_by": "" if withdrawn else _who(resolved_by),
                "session_id": "", "can_withdraw": status == "pending",
            })
        # Skills offered to the organization (migration 051).
        try:
            rows = con.run("""select id, name, note, status, created_at, decided_at, decided_by, decline_reason
                                from kryex.org_skill_suggestions
                               where user_id = cast(:u as uuid)
                                 and (status = 'pending' or created_at > now() - make_interval(days => :d))
                               order by created_at desc limit 100""", u=uid, d=days)
        except Exception:
            rows = []
        for sid, name, note, status, created, decided_at, decided_by, why in rows:
            st = {"declined": "denied"}.get(status, status)
            items.append({
                "id": f"skill_suggestion:{sid}", "ref": {"type": "skill_suggestion", "id": str(sid)},
                "kind": "skill_suggestion", "kind_label": "Skill suggestion",
                "title": f"Share \u201c{name}\u201d with your organization",
                "place": "Skills", "source": "skills", "connection": "", "tool": "", "op_class": "", "capability": "",
                "code": None, "ask": note or "", "reason": why or "",
                "status": st, "created_at": _ib._iso(created), "decided_at": _ib._iso(decided_at),
                "decided_by": "" if status == "withdrawn" else _who(decided_by),
                "session_id": "", "can_withdraw": status == "pending",
            })
    items.sort(key=lambda i: -_ib._ts(i["created_at"]))
    counts = {}
    for i in items:
        counts[i["status"]] = counts.get(i["status"], 0) + 1
    return {"ok": True, "days": days, "items": items, "counts": counts}


@router.post("/v1/my/requests/model/{request_id}/withdraw")
def withdraw_model_request(request_id: int, user: dict = Depends(license_user)):
    with db() as con:
        r = con.run("""update kryex.access_requests
                          set status = 'dismissed', resolved_at = now(), resolved_by = 'requester (withdrawn)'
                        where id = :i and user_id = cast(:u as uuid) and status = 'pending'
                    returning id""", i=request_id, u=user["sub"])
    if not r:
        raise HTTPException(404, "That request isn't waiting any more.")
    return {"ok": True, "withdrawn": True}
