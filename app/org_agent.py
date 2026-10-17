"""Organization instructions and organization skills for Kryex Code (migration 050).

Admins write them in the console; every member's agent receives them through the per-user manifest
(policy.build_manifest -> org_agent_context), so they apply on the member's next turn without a restart:

  * Instructions — one text per org, placed above the person's own instructions on every turn.
  * Skills — named procedures ("when to use" + instructions). Each one is for everyone or for chosen
    groups only, and can be switched off without deleting it.

Every save writes an audit event carrying the full saved text, so earlier versions can be listed and
restored (GET .../history). Saves are guarded by the version the admin started from: a second admin's
save in between is reported as a conflict instead of being silently overwritten.
"""
import json
import re

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .admin_api import _caller_org, admin_auth, get_current_admin_email
from .main import db

router = APIRouter(prefix="/admin")

INSTRUCTIONS_MAX = 8000
SKILL_CONTENT_MAX = 20000
SKILL_DESCRIPTION_MAX = 300
SKILLS_PER_ORG_MAX = 100
_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9 ._\-]{0,63}$")
_HISTORY_LIMIT = 25


# ── helpers ──────────────────────────────────────────────────────────────────
def _clean_text(s: str | None, limit: int, what: str) -> str:
    s = (s or "").replace("\x00", "").replace("\r\n", "\n").strip()
    if len(s) > limit:
        raise HTTPException(422, f"{what} is {len(s):,} characters — the limit is {limit:,}.")
    return s


def _ts(v) -> str:
    try:
        return v.isoformat()
    except Exception:
        return str(v or "")


def _members(con, oid: str) -> list:
    return [r[0] for r in con.run("select user_id::text from kryex.profiles where org_id = cast(:o as uuid)", o=oid)]


def _bump_org(con, oid: str) -> None:
    """Every member's manifest re-renders, so live sessions pick the change up on their next turn."""
    try:
        from . import policy as _policy
        _policy.bump_manifests(con, _members(con, oid))
    except Exception:
        pass


def _audit(con, admin: dict, oid: str, kind: str, payload: dict) -> None:
    from . import policy as _policy
    _policy.audit_event(con, "admin", get_current_admin_email(admin), kind, payload, org_id=oid)


def _org_groups(con, oid: str) -> list:
    return [{"id": str(i), "name": n} for i, n in
            con.run("select id, name from kryex.groups where org_id = cast(:o as uuid) order by lower(name)", o=oid)]


def _pg_uuid_array(ids: list) -> str:
    """A Postgres array literal: the driver can't type an empty Python list, and ids are validated uuids."""
    return "{" + ",".join(ids) + "}"


def _require_org(con, admin: dict) -> str:
    oid = _caller_org(con, admin)
    if not oid:
        raise HTTPException(404, "no organization found")
    return oid


# ── what a member's agent receives (used by policy.build_manifest) ───────────
def org_agent_context(con, org_id: str, user_id: str) -> dict:
    """Org instructions + the enabled skills that apply to this person (everyone, or a group they're in).
    Never raises: a problem here must not take the whole manifest down."""
    out = {"org_instructions": {"content": "", "version": 0, "updated_at": ""}, "org_skills": []}
    try:
        r = con.run("select content, version, updated_at from kryex.org_instructions where org_id = cast(:o as uuid)",
                    o=org_id)
        if r and (r[0][0] or "").strip():
            out["org_instructions"] = {"content": r[0][0], "version": r[0][1], "updated_at": _ts(r[0][2])}
        rows = con.run(
            """select s.id, s.name, s.description, s.content, s.version, s.updated_at
                 from kryex.org_skills s
                where s.org_id = cast(:o as uuid) and s.enabled
                  and (s.audience = 'everyone'
                       or exists (select 1 from kryex.group_members gm
                                   where gm.user_id = cast(:u as uuid) and gm.group_id = any(s.group_ids)))
                order by lower(s.name)""", o=org_id, u=user_id)
        out["org_skills"] = [{"id": str(i), "name": n, "description": d or "", "content": c,
                              "version": v, "updated_at": _ts(t)} for i, n, d, c, v, t in rows]
    except Exception:
        pass
    return out


# ── instructions ─────────────────────────────────────────────────────────────
class InstructionsBody(BaseModel):
    content: str = ""
    expected_version: int | None = None   # the version the editor loaded; None = don't check


def _instructions_row(con, oid: str) -> dict:
    r = con.run("select content, version, updated_by, updated_at from kryex.org_instructions where org_id = cast(:o as uuid)",
                o=oid)
    if not r:
        return {"content": "", "version": 0, "updated_by": "", "updated_at": ""}
    return {"content": r[0][0], "version": r[0][1], "updated_by": r[0][2], "updated_at": _ts(r[0][3])}


@router.get("/instructions")
def get_instructions(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _require_org(con, admin)
        return {**_instructions_row(con, oid), "limit": INSTRUCTIONS_MAX, "members": len(_members(con, oid))}


@router.put("/instructions")
def put_instructions(body: InstructionsBody, admin: dict = Depends(admin_auth)):
    content = _clean_text(body.content, INSTRUCTIONS_MAX, "The instructions")
    with db() as con:
        oid = _require_org(con, admin)
        cur = _instructions_row(con, oid)
        if body.expected_version is not None and body.expected_version != cur["version"]:
            raise HTTPException(409, f"{cur['updated_by'] or 'Another admin'} saved a newer version "
                                     f"(v{cur['version']}) while you were editing. Reload to see it, then reapply your change.")
        if content == cur["content"]:
            return {**cur, "limit": INSTRUCTIONS_MAX, "unchanged": True}
        who = get_current_admin_email(admin)
        r = con.run("""insert into kryex.org_instructions (org_id, content, version, updated_by, updated_at)
                       values (cast(:o as uuid), :c, 1, :w, now())
                       on conflict (org_id) do update
                         set content = excluded.content, version = kryex.org_instructions.version + 1,
                             updated_by = excluded.updated_by, updated_at = now()
                       returning version, updated_at""", o=oid, c=content, w=who)
        _audit(con, admin, oid, "org_instructions.updated",
               {"version": r[0][0], "chars": len(content), "content": content})
        _bump_org(con, oid)
        return {"content": content, "version": r[0][0], "updated_by": who, "updated_at": _ts(r[0][1]),
                "limit": INSTRUCTIONS_MAX}


@router.get("/instructions/history")
def instructions_history(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _require_org(con, admin)
        rows = con.run("""select ts, actor_id, payload from kryex.audit_events
                           where org_id = cast(:o as uuid) and kind = 'org_instructions.updated'
                           order by id desc limit :n""", o=oid, n=_HISTORY_LIMIT)
    out = []
    for ts, actor, payload in rows:
        p = payload if isinstance(payload, dict) else json.loads(payload or "{}")
        out.append({"version": p.get("version"), "saved_by": actor, "saved_at": _ts(ts),
                    "content": p.get("content", ""), "chars": p.get("chars", 0)})
    return {"versions": out}


# ── skills ───────────────────────────────────────────────────────────────────
class SkillBody(BaseModel):
    name: str
    description: str = ""
    content: str
    enabled: bool = True
    audience: str = "everyone"            # 'everyone' | 'groups'
    group_ids: list[str] = []
    expected_version: int | None = None   # PUT only


def _skill_dict(row, groups_by_id: dict) -> dict:
    (i, n, d, c, en, aud, gids, v, cb, ca, ub, ua) = row
    gids = [str(g) for g in (gids or [])]
    return {"id": str(i), "name": n, "description": d or "", "content": c, "enabled": bool(en),
            "audience": aud, "group_ids": gids,
            "groups": [{"id": g, "name": groups_by_id.get(g, "(deleted group)")} for g in gids],
            "version": v, "created_by": cb, "created_at": _ts(ca), "updated_by": ub, "updated_at": _ts(ua)}


_SKILL_COLS = ("id, name, description, content, enabled, audience, group_ids, version, "
               "created_by, created_at, updated_by, updated_at")


def _validate_skill(con, oid: str, body: SkillBody) -> dict:
    name = " ".join((body.name or "").split())
    if not _NAME_RE.match(name):
        raise HTTPException(422, "Name: 1–64 characters — letters, numbers, spaces, dots, dashes or underscores, "
                                 "starting with a letter or number.")
    description = _clean_text(body.description, SKILL_DESCRIPTION_MAX, "'When to use'")
    content = _clean_text(body.content, SKILL_CONTENT_MAX, "The skill")
    if not content:
        raise HTTPException(422, "Write what the agent should do — the skill can't be empty.")
    audience = (body.audience or "everyone").strip().lower()
    if audience not in ("everyone", "groups"):
        raise HTTPException(422, "Audience must be 'everyone' or 'groups'.")
    gids = []
    if audience == "groups":
        valid = {g["id"] for g in _org_groups(con, oid)}
        gids = sorted({str(g).strip() for g in (body.group_ids or []) if str(g).strip()})
        bad = [g for g in gids if g not in valid]
        if bad:
            raise HTTPException(422, "One or more of the chosen groups doesn't exist in this organization.")
        if not gids:
            raise HTTPException(422, "Choose at least one group, or make the skill available to everyone.")
    return {"name": name, "description": description, "content": content, "enabled": bool(body.enabled),
            "audience": audience, "group_ids": gids}


def _get_skill(con, oid: str, skill_id: str):
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", skill_id or ""):
        raise HTTPException(404, "skill not found")
    r = con.run(f"select {_SKILL_COLS} from kryex.org_skills where id = cast(:i as uuid) and org_id = cast(:o as uuid)",
                i=skill_id, o=oid)
    if not r:
        raise HTTPException(404, "skill not found")
    return r[0]


def _name_taken(con, oid: str, name: str, except_id: str | None = None) -> bool:
    r = con.run("""select 1 from kryex.org_skills where org_id = cast(:o as uuid) and lower(name) = lower(:n)
                     and (cast(:x as uuid) is null or id <> cast(:x as uuid))""", o=oid, n=name, x=except_id)
    return bool(r)


@router.get("/skills")
def list_skills(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _require_org(con, admin)
        groups = _org_groups(con, oid)
        gmap = {g["id"]: g["name"] for g in groups}
        rows = con.run(f"select {_SKILL_COLS} from kryex.org_skills where org_id = cast(:o as uuid) order by lower(name)",
                       o=oid)
        return {"skills": [_skill_dict(r, gmap) for r in rows], "groups": groups, "members": len(_members(con, oid)),
                "limits": {"skills": SKILLS_PER_ORG_MAX, "content": SKILL_CONTENT_MAX,
                           "description": SKILL_DESCRIPTION_MAX}}


@router.post("/skills")
def create_skill(body: SkillBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _require_org(con, admin)
        s = _validate_skill(con, oid, body)
        n = con.run("select count(*) from kryex.org_skills where org_id = cast(:o as uuid)", o=oid)[0][0]
        if n >= SKILLS_PER_ORG_MAX:
            raise HTTPException(422, f"This organization already has {SKILLS_PER_ORG_MAX} skills — delete one first.")
        if _name_taken(con, oid, s["name"]):
            raise HTTPException(409, f"A skill named '{s['name']}' already exists.")
        who = get_current_admin_email(admin)
        r = con.run(f"""insert into kryex.org_skills
                          (org_id, name, description, content, enabled, audience, group_ids, created_by, updated_by)
                        values (cast(:o as uuid), :n, :d, :c, :e, :a, cast(:g as uuid[]), :w, :w)
                        returning {_SKILL_COLS}""",
                    o=oid, n=s["name"], d=s["description"], c=s["content"], e=s["enabled"], a=s["audience"],
                    g=_pg_uuid_array(s["group_ids"]), w=who)
        _audit(con, admin, oid, "org_skill.created", {"skill_id": str(r[0][0]), "version": 1, **s})
        _bump_org(con, oid)
        return _skill_dict(r[0], {g["id"]: g["name"] for g in _org_groups(con, oid)})


@router.put("/skills/{skill_id}")
def update_skill(skill_id: str, body: SkillBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _require_org(con, admin)
        cur = _get_skill(con, oid, skill_id)
        cur_version, cur_by = cur[7], cur[10]
        if body.expected_version is not None and body.expected_version != cur_version:
            raise HTTPException(409, f"{cur_by or 'Another admin'} saved a newer version (v{cur_version}) of this skill "
                                     f"while you were editing. Reload to see it, then reapply your change.")
        s = _validate_skill(con, oid, body)
        if _name_taken(con, oid, s["name"], except_id=skill_id):
            raise HTTPException(409, f"A skill named '{s['name']}' already exists.")
        unchanged = (s["name"] == cur[1] and s["description"] == (cur[2] or "") and s["content"] == cur[3]
                     and s["enabled"] == bool(cur[4]) and s["audience"] == cur[5]
                     and s["group_ids"] == sorted(str(g) for g in (cur[6] or [])))
        gmap = {g["id"]: g["name"] for g in _org_groups(con, oid)}
        if unchanged:
            return {**_skill_dict(cur, gmap), "unchanged": True}
        who = get_current_admin_email(admin)
        r = con.run(f"""update kryex.org_skills
                           set name = :n, description = :d, content = :c, enabled = :e, audience = :a,
                               group_ids = cast(:g as uuid[]), version = version + 1, updated_by = :w, updated_at = now()
                         where id = cast(:i as uuid) and org_id = cast(:o as uuid)
                        returning {_SKILL_COLS}""",
                    n=s["name"], d=s["description"], c=s["content"], e=s["enabled"], a=s["audience"],
                    g=_pg_uuid_array(s["group_ids"]), w=who, i=skill_id, o=oid)
        _audit(con, admin, oid, "org_skill.updated", {"skill_id": skill_id, "version": r[0][7], **s})
        _bump_org(con, oid)
        return _skill_dict(r[0], gmap)


@router.delete("/skills/{skill_id}")
def delete_skill(skill_id: str, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _require_org(con, admin)
        cur = _get_skill(con, oid, skill_id)
        con.run("delete from kryex.org_skills where id = cast(:i as uuid) and org_id = cast(:o as uuid)", i=skill_id, o=oid)
        _audit(con, admin, oid, "org_skill.deleted",
               {"skill_id": skill_id, "version": cur[7], "name": cur[1], "description": cur[2] or "",
                "content": cur[3], "audience": cur[5], "group_ids": [str(g) for g in (cur[6] or [])]})
        _bump_org(con, oid)
        return {"ok": True, "deleted": skill_id}


@router.get("/skills/{skill_id}/history")
def skill_history(skill_id: str, admin: dict = Depends(admin_auth)):
    """Saved versions of one skill (also works after it was deleted, to bring it back)."""
    if not re.fullmatch(r"[0-9a-fA-F-]{36}", skill_id or ""):
        raise HTTPException(404, "skill not found")
    with db() as con:
        oid = _require_org(con, admin)
        rows = con.run("""select ts, actor_id, kind, payload from kryex.audit_events
                           where org_id = cast(:o as uuid) and kind like 'org_skill.%'
                             and payload->>'skill_id' = :i
                           order by id desc limit :n""", o=oid, i=skill_id, n=_HISTORY_LIMIT)
    out = []
    for ts, actor, kind, payload in rows:
        p = payload if isinstance(payload, dict) else json.loads(payload or "{}")
        out.append({"action": kind.split(".", 1)[1], "version": p.get("version"), "saved_by": actor,
                    "saved_at": _ts(ts), "name": p.get("name", ""), "description": p.get("description", ""),
                    "content": p.get("content", ""), "enabled": p.get("enabled", True),
                    "audience": p.get("audience", "everyone"), "group_ids": p.get("group_ids", [])})
    return {"versions": out}


@router.get("/skills-deleted")
def recently_deleted_skills(admin: dict = Depends(admin_auth)):
    """Skills deleted recently and not re-created since — each can be restored from its history."""
    with db() as con:
        oid = _require_org(con, admin)
        rows = con.run("""select distinct on (payload->>'skill_id') payload->>'skill_id', ts, actor_id, payload->>'name'
                            from kryex.audit_events
                           where org_id = cast(:o as uuid) and kind = 'org_skill.deleted'
                             and ts > now() - interval '90 days'
                           order by payload->>'skill_id', id desc""", o=oid)
        live = {r[0].lower() for r in con.run("select name from kryex.org_skills where org_id = cast(:o as uuid)", o=oid)}
    out = [{"skill_id": sid, "deleted_at": _ts(ts), "deleted_by": who, "name": name}
           for sid, ts, who, name in rows if (name or "").lower() not in live]
    out.sort(key=lambda x: x["deleted_at"], reverse=True)
    return {"deleted": out[:50]}


# ── preview: exactly what one member's agent receives ────────────────────────
@router.get("/agent-context")
def agent_context_preview(user_id: str = "", email: str = "", admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _require_org(con, admin)
        if user_id:
            r = con.run("""select user_id::text, email from kryex.profiles
                            where user_id::text = :u and org_id = cast(:o as uuid)""", u=user_id, o=oid)
        else:
            r = con.run("""select user_id::text, email from kryex.profiles
                            where lower(email) = lower(:e) and org_id = cast(:o as uuid)""", e=email.strip(), o=oid)
        if not r:
            raise HTTPException(404, "No member of this organization with that id or email.")
        uid, em = r[0]
        ctx = org_agent_context(con, oid, uid)
        groups = [n for (n,) in con.run("""select g.name from kryex.group_members gm join kryex.groups g on g.id = gm.group_id
                                            where gm.user_id = cast(:u as uuid) and g.org_id = cast(:o as uuid)
                                            order by lower(g.name)""", u=uid, o=oid)]
    return {"user_id": uid, "email": em, "groups": groups, **ctx}
