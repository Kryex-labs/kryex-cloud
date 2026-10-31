"""Kryex Artifacts — sharing (migration 062).

A Kryex Code artifact (a live HTML report or dashboard the agent built) lives on the person's machine. Sharing
uploads a snapshot of one version; the link (https://www.kryexlabs.com/a/<token>) shows that snapshot until the owner
updates or revokes it.

Who can see a share is the owner's choice, inside the organization's sharing policy:

    private  only the owner           people  listed emails, signed in with that email
    org      anyone in the owner's organization (never in the free-users org, whose members are strangers)
    public   anyone with the link

The policy lives in orgs.settings.artifacts and is enforced here twice: when a share is created or changed, and again
on every view, so an admin switching public links off in Kryex Admin also stops the links that already exist.

The HTML is stored and returned as data. It is only ever rendered by the viewer page inside a sandboxed iframe with no
network access (kryex_labs app/a/[token]); nothing here serves it as a page.

Routers:
    member_router  /v1/artifacts/...     Kryex Code (licence auth)
    public_router  /v1/shared/{token}    the viewer page (no auth, or a Supabase bearer for people/org shares)
    router         /admin/artifacts/...  Kryex Admin (admin auth)
"""
import json
import os
import re
import secrets

from fastapi import APIRouter, Depends, Header, HTTPException
from pydantic import BaseModel

from .admin_api import _caller_org, admin_auth, get_current_admin_email
from .gateway import license_user
from .main import db, verify_supabase_bearer
from . import policy as _policy

router = APIRouter(prefix="/admin")
member_router = APIRouter()
public_router = APIRouter()

SHARE_BASE_URL = os.environ.get("KRYEX_ARTIFACT_SHARE_URL", "https://www.kryexlabs.com/a/").rstrip("/") + "/"
MAX_HTML_CHARS = 400_000          # same limit the desktop stores (artifacts_store.MAX_ARTIFACT_CHARS)
MAX_TITLE_CHARS = 120
MAX_EMAILS = 50
LEVELS = ("private", "people", "org", "public")
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")
_ART_ID_RE = re.compile(r"^art_[0-9a-f]{8}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$")

DEFAULT_POLICY = {"sharing_enabled": True, "allow_public": True, "allow_external_emails": True, "allowed_domains": []}


# ── policy ───────────────────────────────────────────────────────────────────
def _settings(con, oid: str) -> dict:
    rows = con.run("select settings from kryex.orgs where id = cast(:o as uuid)", o=oid)
    s = (rows[0][0] if rows and rows[0][0] else {}) or {}
    if isinstance(s, str):
        s = json.loads(s)
    return s if isinstance(s, dict) else {}


def org_policy(con, oid: str) -> dict:
    raw = _settings(con, oid).get("artifacts") or {}
    p = dict(DEFAULT_POLICY)
    for k in ("sharing_enabled", "allow_public", "allow_external_emails"):
        if isinstance(raw.get(k), bool):
            p[k] = raw[k]
    p["allowed_domains"] = [d for d in (raw.get("allowed_domains") or []) if isinstance(d, str)]
    return p


def allowed_levels(oid: str, pol: dict) -> list:
    if not pol["sharing_enabled"]:
        return ["private"]
    lv = ["private", "people"]
    if oid != _policy.FREE_ORG:
        lv.append("org")
    if pol["allow_public"]:
        lv.append("public")
    return lv


def _domain(email: str) -> str:
    return email.rsplit("@", 1)[-1].lower() if "@" in email else ""


def _check_emails(emails: list, owner_email: str, pol: dict) -> list:
    out = []
    for e in emails or []:
        e = str(e or "").strip().lower()
        if not e:
            continue
        if not _EMAIL_RE.match(e) or len(e) > 254:
            raise HTTPException(422, f"'{e}' isn't an email address.")
        if e not in out:
            out.append(e)
    if len(out) > MAX_EMAILS:
        raise HTTPException(422, f"Share with at most {MAX_EMAILS} people at once.")
    if not pol["allow_external_emails"]:
        ok = {_domain(owner_email)} | {d.lower() for d in pol["allowed_domains"]}
        outside = [e for e in out if _domain(e) not in ok]
        if outside:
            raise HTTPException(403, "Your organization only allows sharing with "
                                     + ", ".join(sorted("@" + d for d in ok if d)) + f" addresses — not {outside[0]}.")
    return out


# ── helpers ──────────────────────────────────────────────────────────────────
def _ts(v):
    try:
        return v.isoformat()
    except Exception:
        return v


def _share_row(r) -> dict:
    (sid, token, access, emails, title, version, views, created, updated, revoked, local_id) = r
    return {"id": str(sid), "token": token, "url": SHARE_BASE_URL + token, "access": access,
            "emails": list(emails or []), "title": title, "version": version, "views": views,
            "created_at": _ts(created), "updated_at": _ts(updated), "revoked": bool(revoked),
            "artifact_id": local_id}


_SHARE_COLS = "id, token, access, emails, title, version, views, created_at, updated_at, revoked_at, local_artifact_id"


def _live_share(con, owner_id: str, artifact_id: str):
    rows = con.run(f"select {_SHARE_COLS} from kryex.artifact_shares where owner_id = cast(:u as uuid) "
                   "and local_artifact_id = :a and revoked_at is null", u=owner_id, a=artifact_id)
    return rows[0] if rows else None


def _art_id(v: str) -> str:
    v = str(v or "").strip()
    if not _ART_ID_RE.match(v):
        raise HTTPException(422, "Not an artifact id.")
    return v


# ── Kryex Code (member) ──────────────────────────────────────────────────────
@member_router.get("/v1/artifacts/policy")
def member_policy(user: dict = Depends(license_user)):
    """What the share dialog may offer this person."""
    with db() as con:
        from .gateway import _user_org
        oid = _user_org(con, user["sub"])
        pol = org_policy(con, oid)
    return {"levels": allowed_levels(oid, pol), "allow_external_emails": pol["allow_external_emails"],
            "allowed_domains": pol["allowed_domains"], "free_plan": oid == _policy.FREE_ORG}


@member_router.get("/v1/artifacts/share/{artifact_id}")
def member_get_share(artifact_id: str, user: dict = Depends(license_user)):
    aid = _art_id(artifact_id)
    with db() as con:
        r = _live_share(con, user["sub"], aid)
    return {"share": _share_row(r) if r else None}


class ShareBody(BaseModel):
    artifact_id: str
    title: str = ""
    html: str
    version: int = 1
    access: str = "private"
    emails: list[str] = []


@member_router.put("/v1/artifacts/share")
def member_share(body: ShareBody, user: dict = Depends(license_user)):
    """Create or update this artifact's share (one live share per artifact). The HTML is the version to show."""
    aid = _art_id(body.artifact_id)
    access = (body.access or "private").strip().lower()
    if access not in LEVELS:
        raise HTTPException(422, "Unknown access level.")
    html = (body.html or "").replace("\x00", "")
    if not html.strip():
        raise HTTPException(422, "The artifact is empty.")
    if len(html) > MAX_HTML_CHARS:
        raise HTTPException(413, f"The artifact is {len(html):,} characters — sharing allows {MAX_HTML_CHARS:,}.")
    title = (body.title or "").strip()[:MAX_TITLE_CHARS] or "Untitled artifact"
    from .gateway import _user_org
    with db() as con:
        uid = user["sub"]
        oid = _user_org(con, uid)
        owner_email = (con.run("select email from kryex.profiles where user_id = cast(:u as uuid)", u=uid) or [[""]])[0][0] \
            or user.get("email") or ""
        pol = org_policy(con, oid)
        if access not in allowed_levels(oid, pol):
            raise HTTPException(403, {"private": "Sharing is off.", "org": "Organization sharing isn't available here.",
                                      "public": "Your organization doesn't allow public links."}.get(access, "Not allowed."))
        emails = _check_emails(body.emails, owner_email, pol) if access == "people" else []
        if access == "people" and not emails:
            raise HTTPException(422, "Add at least one email to share with specific people.")
        prev = _live_share(con, uid, aid)
        if prev:
            old_emails = set(prev[3] or [])
            con.run("""update kryex.artifact_shares set title = :t, html = :h, html_chars = :n, version = :v, access = :a,
                           emails = cast(:e as text[]), updated_at = now() where id = cast(:i as uuid)""",
                    t=title, h=html, n=len(html), v=int(body.version or 1), a=access, e=emails, i=str(prev[0]))
            sid = str(prev[0])
            kind = "artifact.share_updated"
        else:
            old_emails = set()
            token = secrets.token_urlsafe(18)
            rows = con.run("""insert into kryex.artifact_shares (token, org_id, owner_id, owner_email, local_artifact_id, title,
                                  access, emails, html, html_chars, version)
                              values (:k, cast(:o as uuid), cast(:u as uuid), :oe, :aid, :t, :a, cast(:e as text[]), :h, :n, :v)
                              returning id""",
                           k=token, o=oid, u=uid, oe=owner_email, aid=aid, t=title, a=access, e=emails, h=html,
                           n=len(html), v=int(body.version or 1))
            sid = str(rows[0][0])
            kind = "artifact.shared"
        r = con.run(f"select {_SHARE_COLS} from kryex.artifact_shares where id = cast(:i as uuid)", i=sid)[0]
        share = _share_row(r)
        _policy.audit_event(con, "user", owner_email or uid, kind,
                            {"share_id": sid, "artifact_id": aid, "title": title, "access": access,
                             "emails": emails, "version": int(body.version or 1), "chars": len(html)}, org_id=oid)
    new_people = [e for e in emails if e not in old_emails and e != (owner_email or "").lower()]
    if new_people:
        from . import notify
        for e in new_people:
            notify.send_async("artifact_shared", e, {"title": title, "owner": owner_email, "url": share["url"]},
                              ref=f"artifact:{sid}:{e}")
    return {"share": share}


@member_router.delete("/v1/artifacts/share/{artifact_id}")
def member_unshare(artifact_id: str, user: dict = Depends(license_user)):
    aid = _art_id(artifact_id)
    from .gateway import _user_org
    with db() as con:
        r = _live_share(con, user["sub"], aid)
        if not r:
            return {"ok": True, "revoked": False}
        oid = _user_org(con, user["sub"])
        con.run("update kryex.artifact_shares set revoked_at = now(), revoked_by = :b where id = cast(:i as uuid)",
                b=user.get("email") or user["sub"], i=str(r[0]))
        _policy.audit_event(con, "user", user.get("email") or user["sub"], "artifact.unshared",
                            {"share_id": str(r[0]), "artifact_id": aid, "title": r[4]}, org_id=oid)
    return {"ok": True, "revoked": True}


# ── Viewer (public) ──────────────────────────────────────────────────────────
@public_router.get("/v1/shared/{token}")
def view_shared(token: str, authorization: str = Header(default="")):
    """The shared artifact, if this viewer may see it.
    401 {sign_in: true} — restricted share, not signed in (or signed in as someone without access → 403)."""
    if not re.match(r"^[A-Za-z0-9_-]{16,64}$", token or ""):
        raise HTTPException(404, "This link doesn't exist.")
    with db() as con:
        rows = con.run("""select id, org_id::text, owner_email, title, access, emails, html, version, updated_at, revoked_at
                          from kryex.artifact_shares where token = :k""", k=token)
        if not rows or rows[0][9] is not None:
            raise HTTPException(404, "This link was turned off or doesn't exist.")
        sid, oid, owner_email, title, access, emails, html, version, updated, _ = rows[0]
        pol = org_policy(con, oid)
        if access not in allowed_levels(oid, pol) or access == "private":
            raise HTTPException(403, "This artifact isn't shared right now.")
        viewer = None
        if access != "public":
            if not authorization.startswith("Bearer "):
                raise HTTPException(401, {"sign_in": True, "access": access, "title": title})
            try:
                viewer = verify_supabase_bearer(authorization[7:])
            except HTTPException:
                raise HTTPException(401, {"sign_in": True, "access": access, "title": title})
            vemail = (viewer.get("email") or "").lower()
            allowed = vemail == (owner_email or "").lower()
            if not allowed and access == "people":
                allowed = vemail in [e.lower() for e in (emails or [])]
            if not allowed and access == "org":
                vo = con.run("select org_id::text from kryex.profiles where user_id = cast(:u as uuid)", u=viewer["user_id"])
                allowed = bool(vo and vo[0][0] == oid)
            if not allowed:
                raise HTTPException(403, f"You're signed in as {vemail}, which doesn't have access to this artifact.")
        con.run("update kryex.artifact_shares set views = views + 1, last_viewed_at = now() where id = cast(:i as uuid)",
                i=str(sid))
        if viewer:
            _policy.audit_event(con, "user", viewer.get("email") or viewer["user_id"], "artifact.viewed",
                                {"share_id": str(sid), "title": title, "access": access}, org_id=oid)
    return {"title": title, "html": html, "version": version, "updated_at": _ts(updated), "access": access,
            "owner": owner_email if access != "public" else ""}


# ── Kryex Admin ──────────────────────────────────────────────────────────────
@router.get("/artifacts")
def admin_list(status: str = "live", q: str = "", admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        where = ["org_id = cast(:o as uuid)"]
        args = {"o": oid}
        if status == "live":
            where.append("revoked_at is null")
        elif status == "revoked":
            where.append("revoked_at is not null")
        if q.strip():
            where.append("(title ilike :q or owner_email ilike :q)")
            args["q"] = f"%{q.strip()}%"
        rows = con.run(f"""select id, token, access, emails, title, version, views, created_at, updated_at, revoked_at,
                                  local_artifact_id, owner_email, html_chars, last_viewed_at, revoked_by
                           from kryex.artifact_shares where {' and '.join(where)}
                           order by updated_at desc limit 500""", **args)
        pol = org_policy(con, oid)
    out = []
    for r in rows:
        d = _share_row(r[:11])
        d.update(owner=r[11], chars=r[12], last_viewed_at=_ts(r[13]), revoked_by=r[14] or "",
                 blocked_by_policy=(not r[9]) and r[2] not in allowed_levels(oid, pol))
        out.append(d)
    return {"shares": out, "policy": pol, "levels": allowed_levels(oid, pol), "free_org": oid == _policy.FREE_ORG}


@router.post("/artifacts/{share_id}/revoke")
def admin_revoke(share_id: str, admin: dict = Depends(admin_auth)):
    if not re.match(r"^[0-9a-f-]{36}$", share_id or ""):
        raise HTTPException(404, "Not found")
    with db() as con:
        oid = _caller_org(con, admin)
        who = get_current_admin_email(admin)
        rows = con.run("""update kryex.artifact_shares set revoked_at = now(), revoked_by = :b
                          where id = cast(:i as uuid) and org_id = cast(:o as uuid) and revoked_at is null
                          returning title, owner_email""", b=who, i=share_id, o=oid)
        if not rows:
            raise HTTPException(404, "That share isn't live in your organization.")
        _policy.audit_event(con, "admin", who, "artifact.revoked",
                            {"share_id": share_id, "title": rows[0][0], "owner": rows[0][1]}, org_id=oid)
    return {"ok": True}


@router.get("/artifacts/policy")
def admin_get_policy(admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        pol = org_policy(con, oid)
    return {"policy": pol, "levels": allowed_levels(oid, pol), "free_org": oid == _policy.FREE_ORG}


class PolicyBody(BaseModel):
    sharing_enabled: bool | None = None
    allow_public: bool | None = None
    allow_external_emails: bool | None = None
    allowed_domains: list[str] | None = None


@router.put("/artifacts/policy")
def admin_put_policy(body: PolicyBody, admin: dict = Depends(admin_auth)):
    with db() as con:
        oid = _caller_org(con, admin)
        pol = org_policy(con, oid)
        for k in ("sharing_enabled", "allow_public", "allow_external_emails"):
            v = getattr(body, k)
            if v is not None:
                pol[k] = bool(v)
        if body.allowed_domains is not None:
            doms = []
            for d in body.allowed_domains:
                d = str(d or "").strip().lower().lstrip("@")
                if not d:
                    continue
                if not _DOMAIN_RE.match(d) or len(d) > 253:
                    raise HTTPException(422, f"'{d}' isn't a domain like example.com.")
                if d not in doms:
                    doms.append(d)
            if len(doms) > 50:
                raise HTTPException(422, "At most 50 domains.")
            pol["allowed_domains"] = doms
        n = con.run("""update kryex.orgs set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{artifacts}',
                                                             cast(:s as jsonb), true)
                       where id = cast(:o as uuid) returning id""", s=json.dumps(pol), o=oid)
        if not n:
            raise HTTPException(404, "Organization not found")
        _policy.audit_event(con, "admin", get_current_admin_email(admin), "artifact_policy.updated", pol, org_id=oid)
    return {"ok": True, "policy": pol, "levels": allowed_levels(oid, pol)}
