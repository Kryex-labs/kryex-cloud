"""Kryex Code > Settings > Account: the person's own profile and the devices
they're signed in on. License-authenticated (the desktop's license), always
about the caller only.

  GET    /v1/account                  profile, organization, role, team, plan, sessions
  PATCH  /v1/account/profile          full name, what Kryex calls you, work, instructions
  GET    /v1/account/avatar           the photo (base64), if any
  PUT    /v1/account/avatar           set the photo (PNG / JPEG / WebP, resized by the app)
  DELETE /v1/account/avatar           remove it
  POST   /v1/account/sessions/sign-out   {device_id} | {scope: "others"} | {scope: "all"}

Profile: the name and photo are filled in once from the Google / GitHub /
Microsoft account the person signed in with, then they're the person's to
change. What Kryex calls you, your work and your instructions go into the
agent's system prompt on the desktop.

Signing a device out ends its sign-in session (auth.sessions, so it can't
renew) and marks the device signed out (so a license it still holds stops
working on its next request; see gateway.license_user and /license/exchange).
Signing in again on it works as usual. An admin's block (revoked_at) is
separate and isn't touched here.
"""
import base64
import re
from datetime import datetime, timezone
from urllib.parse import urlparse

import requests
from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel

from .main import db
from .gateway import license_user

router = APIRouter()

WORK_ROLES = ["Software engineering", "Web & mobile development", "Data & analytics", "Data science & machine learning",
              "DevOps & infrastructure", "Security", "QA & testing", "Product management", "Design", "Research",
              "Science & academia", "Teaching", "Writing & content", "Marketing & sales", "Finance", "Operations",
              "Founder", "Leadership", "Student", "Other"]
# "Other" with the person's own words is stored as "Other: <words>" (the app shows a box for them; the agent is told
# the words, not "Other").
OTHER_PREFIX = "Other: "
OTHER_MAX = 50
# How Kryex should reply, in every chat on every device (profiles.settings -> 'profile' -> 'reply_style').
REPLY_STYLES = ("default", "concise", "detailed")
MAX_AVATAR_BYTES = 1_000_000          # after the app's resize to 256 px this is ~30-80 KB
_AVATAR_HOSTS = ("googleusercontent.com", "githubusercontent.com", "gravatar.com")
_CTRL = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")


def _iso(v):
    if v is None:
        return None
    if isinstance(v, datetime):
        return (v if v.tzinfo else v.replace(tzinfo=timezone.utc)).isoformat()
    return str(v)


def _clean(s, n):
    return _CTRL.sub("", str(s or "")).strip()[:n]


def _sniff(data: bytes):
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "image/png"
    if data[:3] == b"\xff\xd8\xff":
        return "image/jpeg"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP":
        return "image/webp"
    return None


def _meta(con, uid):
    """The Google / GitHub / Microsoft details the sign-in provider gave us."""
    try:
        r = con.run("""select raw_user_meta_data, raw_app_meta_data from auth.users
                        where id = cast(:u as uuid)""", u=uid)
    except Exception:
        return {}, {}
    if not r:
        return {}, {}
    um, am = r[0][0] or {}, r[0][1] or {}
    return (um if isinstance(um, dict) else {}), (am if isinstance(am, dict) else {})


def _seed_avatar(con, uid, url):
    """Copy the provider's photo in once (Google / GitHub only, small, an image)."""
    try:
        u = urlparse(str(url or ""))
        host = (u.hostname or "").lower()
        if u.scheme != "https" or not any(host == h or host.endswith("." + h) for h in _AVATAR_HOSTS):
            return
        r = requests.get(url, timeout=5, stream=True, allow_redirects=False)
        if r.status_code != 200:
            return
        data = r.raw.read(MAX_AVATAR_BYTES + 1, decode_content=True)
        if len(data) > MAX_AVATAR_BYTES:
            return
        mime = _sniff(data)
        if not mime:
            return
        con.run("""insert into kryex.profile_avatars (user_id, mime, data) values (cast(:u as uuid), :m, :d)
                   on conflict (user_id) do nothing""", u=uid, m=mime, d=data)
    except Exception:
        pass


def _sessions(con, uid, current):
    rows = con.run("""select device_id, label, platform, app_version, first_seen_at, last_seen_at, last_ip, revoked_at
                        from kryex.devices
                       where user_id = cast(:u as uuid) and signed_out_at is null
                       order by (device_id = :cur) desc, last_seen_at desc""", u=uid, cur=current or "")
    out = []
    for did, label, plat, ver, first, last, ip, revoked in rows:
        out.append({"device_id": did, "label": label or "Kryex Code", "platform": plat or "", "app_version": ver or "",
                    "created_at": _iso(first), "updated_at": _iso(last), "ip": ip or "",
                    "current": bool(current) and did == current, "blocked": revoked is not None})
    return out


@router.get("/v1/account")
def account(user: dict = Depends(license_user)):
    uid = user["sub"]
    with db() as con:
        r = con.run("""select p.email, p.full_name, p.display_name, p.work_role, p.instructions, p.created_at,
                              p.org_id, o.name, p.avatar_seeded, p.status, coalesce(p.settings->'profile'->>'reply_style', '')
                         from kryex.profiles p left join kryex.orgs o on o.id = p.org_id
                        where p.user_id = cast(:u as uuid)""", u=uid)
        if not r:
            raise HTTPException(404, "profile not found")
        email, full_name, display, work, instr, created, org_id, org_name, seeded, status, reply_style = r[0]
        um, am = _meta(con, uid)
        if full_name is None:
            full_name = _clean(um.get("full_name") or um.get("name") or um.get("user_name") or "", 80)
            con.run("update kryex.profiles set full_name = :n where user_id = cast(:u as uuid)", n=full_name, u=uid)
        if not seeded:
            if not con.run("select 1 from kryex.profile_avatars where user_id = cast(:u as uuid)", u=uid):
                _seed_avatar(con, uid, um.get("avatar_url") or um.get("picture"))
            con.run("update kryex.profiles set avatar_seeded = true where user_id = cast(:u as uuid)", u=uid)
        av = con.run("select updated_at from kryex.profile_avatars where user_id = cast(:u as uuid)", u=uid)
        is_admin = bool(org_id and con.run("""select 1 from kryex.admins where user_id = cast(:u as uuid)
                                                 and org_id = :o and status <> 'revoked'""", u=uid, o=org_id))
        team = con.run("""select s.name, r.name from kryex.role_bindings rb
                            join kryex.scopes s on s.id = rb.scope_id
                            left join kryex.roles r on r.id = rb.role_id
                           where rb.principal_kind = 'user' and rb.principal_id = cast(:u as uuid)
                             and s.kind <> 'org' limit 1""", u=uid)
        groups = [g[0] for g in con.run("""select g.name from kryex.group_members m join kryex.groups g on g.id = m.group_id
                                            where m.user_id = cast(:u as uuid) order by g.name""", u=uid)]
        sessions = _sessions(con, uid, user.get("device_id"))
    provider = str(am.get("provider") or "email")
    role_name = (team[0][1] if team and team[0][1] else "") or "developer"
    return {
        "ok": True,
        "profile": {"email": email, "full_name": full_name or "", "display_name": display or "",
                    "work_role": work or "", "instructions": instr or "",
                    "reply_style": reply_style if reply_style in REPLY_STYLES else "default",
                    "avatar_version": _iso(av[0][0]) if av else None,
                    "sign_in_provider": provider, "member_since": _iso(created)},
        "work_roles": WORK_ROLES,
        "reply_styles": list(REPLY_STYLES),
        "organization": {"id": str(org_id) if org_id else None, "name": org_name or ""},
        "role": "admin" if is_admin else role_name,
        "team": team[0][0] if team else None,
        "groups": groups,
        "plan": user.get("tier") or "free",
        "status": status,
        "current_device_id": user.get("device_id") or None,
        "sessions": sessions,
    }


class ProfileBody(BaseModel):
    full_name: str | None = None
    display_name: str | None = None
    work_role: str | None = None
    instructions: str | None = None
    reply_style: str | None = None


@router.patch("/v1/account/profile")
def update_profile(body: ProfileBody, user: dict = Depends(license_user)):
    sets, args = [], {"u": user["sub"]}
    if body.full_name is not None:
        sets.append("full_name = :fn"); args["fn"] = _clean(body.full_name, 80)
    if body.display_name is not None:
        sets.append("display_name = :dn"); args["dn"] = _clean(body.display_name, 40)
    if body.work_role is not None:
        w = _clean(body.work_role, 60)
        if w.startswith("Other:"):
            detail = re.sub(r"\s+", " ", w[len("Other:"):]).strip()
            if not detail:
                w = "Other"
            elif len(detail) > OTHER_MAX:
                raise HTTPException(422, f"Keep it to {OTHER_MAX} characters.")
            else:
                w = OTHER_PREFIX + detail
        elif w and w not in WORK_ROLES:
            raise HTTPException(422, "Pick one of the listed kinds of work, or Other and say what you do.")
        sets.append("work_role = :wr"); args["wr"] = w
    if body.instructions is not None:
        if len(body.instructions) > 4000:
            raise HTTPException(422, "Instructions can be up to 4,000 characters.")
        sets.append("instructions = :ins")
        args["ins"] = _CTRL.sub("", body.instructions).strip()
    if body.reply_style is not None:
        if body.reply_style not in REPLY_STYLES:
            raise HTTPException(422, "Reply style must be default, concise or detailed.")
        sets.append("""settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{profile}',
                       coalesce(settings->'profile', '{}'::jsonb) || jsonb_build_object('reply_style', cast(:rs as text)), true)""")
        args["rs"] = body.reply_style
    if not sets:
        return {"ok": True}
    with db() as con:
        con.run(f"update kryex.profiles set {', '.join(sets)}, profile_updated_at = now() where user_id = cast(:u as uuid)", **args)
    return {"ok": True}


class AvatarBody(BaseModel):
    data: str          # base64 of the image bytes (no data: prefix needed)


@router.get("/v1/account/avatar")
def get_avatar(user: dict = Depends(license_user)):
    with db() as con:
        r = con.run("select mime, data, updated_at from kryex.profile_avatars where user_id = cast(:u as uuid)", u=user["sub"])
    if not r:
        return {"ok": True, "avatar": None}
    return {"ok": True, "avatar": {"mime": r[0][0], "data": base64.b64encode(bytes(r[0][1])).decode(), "version": _iso(r[0][2])}}


@router.put("/v1/account/avatar")
def put_avatar(body: AvatarBody, user: dict = Depends(license_user)):
    raw = body.data.split(",", 1)[1] if body.data.startswith("data:") else body.data
    try:
        data = base64.b64decode(raw, validate=True)
    except Exception:
        raise HTTPException(422, "That image couldn't be read.")
    if len(data) > MAX_AVATAR_BYTES:
        raise HTTPException(413, "That image is too large.")
    mime = _sniff(data)
    if not mime:
        raise HTTPException(422, "Use a PNG, JPEG or WebP image.")
    with db() as con:
        con.run("""insert into kryex.profile_avatars (user_id, mime, data, updated_at) values (cast(:u as uuid), :m, :d, now())
                   on conflict (user_id) do update set mime = excluded.mime, data = excluded.data, updated_at = now()""",
                u=user["sub"], m=mime, d=data)
        con.run("update kryex.profiles set avatar_seeded = true where user_id = cast(:u as uuid)", u=user["sub"])
    return {"ok": True}


@router.delete("/v1/account/avatar")
def delete_avatar(user: dict = Depends(license_user)):
    with db() as con:
        con.run("delete from kryex.profile_avatars where user_id = cast(:u as uuid)", u=user["sub"])
        con.run("update kryex.profiles set avatar_seeded = true where user_id = cast(:u as uuid)", u=user["sub"])
    return {"ok": True}


class SignOutBody(BaseModel):
    device_id: str = ""
    scope: str = "one"      # one | others | all


def sign_out_devices(con, uid: str, device_ids: list, end_all_sessions: bool = False) -> int:
    """Mark the devices signed out and end their sign-in sessions."""
    n = 0
    for did in device_ids:
        r = con.run("""update kryex.devices
                          set signed_out_at = clock_timestamp(), signed_out_session = coalesce(session_id, signed_out_session)
                        where user_id = cast(:u as uuid) and device_id = :d and signed_out_at is null
                    returning session_id""", u=uid, d=did)
        if not r:
            continue
        n += 1
        sid = r[0][0]
        if sid:
            try:
                con.run("delete from auth.sessions where id = cast(:s as uuid) and user_id = cast(:u as uuid)", s=sid, u=uid)
            except Exception:
                pass
    if end_all_sessions:
        try:
            con.run("delete from auth.sessions where user_id = cast(:u as uuid)", u=uid)
        except Exception:
            pass
    return n


@router.post("/v1/account/sessions/sign-out")
def sign_out(body: SignOutBody, user: dict = Depends(license_user)):
    uid, cur = user["sub"], user.get("device_id") or ""
    with db() as con:
        live = [r[0] for r in con.run("""select device_id from kryex.devices
                                           where user_id = cast(:u as uuid) and signed_out_at is null""", u=uid)]
        if body.scope == "all":
            ids = live
        elif body.scope == "others":
            ids = [d for d in live if d != cur]
        else:
            if body.device_id not in live:
                raise HTTPException(404, "That device isn't signed in.")
            ids = [body.device_id]
        n = sign_out_devices(con, uid, ids, end_all_sessions=body.scope == "all")
        try:
            from . import policy as _policy
            org = con.run("select org_id from kryex.profiles where user_id = cast(:u as uuid)", u=uid)
            _policy.audit_event(con, "user", user.get("email") or uid, "auth.signed_out",
                                {"scope": body.scope, "devices": ids, "from_device": cur},
                                org_id=str(org[0][0]) if org and org[0][0] else _policy.DEFAULT_ORG)
        except Exception:
            pass
    return {"ok": True, "signed_out": n, "this_device": cur in ids}
