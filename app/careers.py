"""Job applications from kryexlabs.com/careers (migration 084).

  POST   /v1/careers/applications                 the website's server stores one (X-Careers-Key: CAREERS_INGEST_KEY)
  GET    /platform/careers/applications           Kryex Labs staff: the list (no resumes), newest first, filterable
  GET    /platform/careers/applications/{id}      one application in full
  GET    /platform/careers/applications/{id}/resume   the resume PDF (download)
  PATCH  /platform/careers/applications/{id}      status / notes / score
  DELETE /platform/careers/applications/{id}      remove it, resume included (an applicant asked for deletion)

The website validates the form (honeypot, fill time, rate limits) and checks the resume; this checks everything again:
known roles, sizes, https links, a real PDF (magic bytes) of at most 2 MB, and at most one application per email per role
per day. Off (503) until CAREERS_INGEST_KEY is set. Platform admins only (platform_admin_auth), never org admins.
"""
import base64
import hmac
import os
import re

from fastapi import APIRouter, Depends, Header, HTTPException, Query
from fastapi.responses import Response
from pydantic import BaseModel

from .main import db
from .platform_api import platform_admin_auth

router = APIRouter()
platform_router = APIRouter(prefix="/platform/careers")

ROLES = {"content-marketing-intern": "Content & Community Intern"}
YEARS = {"1st year", "2nd year", "3rd year", "4th year", "5th year", "Postgraduate", "Graduated"}
STATUSES = ("new", "shortlisted", "interview", "hired", "rejected")
MAX_RESUME = 2 * 1024 * 1024
EMAIL_RX = re.compile(r"^[^\s@<>\"'(),;:\\]+@[^\s@<>\"'(),;:\\]+\.[^\s@<>\"'(),;:\\]+$")
ID_RX = re.compile(r"^[0-9a-fA-F-]{36}$")
_COLS = ("id, role, name, email, phone, college, year, linkedin, post_url, post_text, samples, why, resume_name, "
         "octet_length(resume), location, status, notes, score, created_at, updated_at, updated_by")


def _key_ok(given: str) -> bool:
    want = os.environ.get("CAREERS_INGEST_KEY", "")
    if not want:
        raise HTTPException(503, "applications aren't being stored right now")
    return bool(given) and hmac.compare_digest(given.encode(), want.encode())


def _txt(v, n: int) -> str:
    return str(v or "").replace("\x00", "").strip()[:n]


def _one_line(v, n: int) -> str:
    return " ".join(_txt(v, n).split())


def _https(v, n: int, host: str | None = None) -> str:
    s = _txt(v, n)
    if not re.fullmatch(r"https://[^\s<>\"']+", s):
        return ""
    if host and not re.match(rf"https://([a-z0-9-]+\.)?{re.escape(host)}(/|$)", s, re.I):
        return ""
    return s


class Application(BaseModel):
    role: str
    name: str
    email: str
    phone: str = ""
    college: str = ""
    year: str = ""
    linkedin: str = ""
    post_url: str = ""
    post_text: str = ""
    samples: str = ""
    why: str = ""
    resume_b64: str = ""
    resume_name: str = ""
    location: str = ""
    # The website's own field names (kryexlabs.com /api/careers-apply) -- accepted as the same fields.
    roleTitle: str = ""
    postUrl: str = ""
    post: str = ""
    where: str = ""
    resumeName: str = ""
    resume_pdf_base64: str = ""


@router.post("/v1/careers/applications")
def store_application(body: Application, x_careers_key: str = Header(None)):
    if not _key_ok(x_careers_key or ""):
        raise HTTPException(401, "not allowed")
    body.post_url = body.post_url or body.postUrl
    body.post_text = body.post_text or body.post
    body.location = body.location or body.where
    body.resume_name = body.resume_name or body.resumeName
    body.resume_b64 = body.resume_b64 or body.resume_pdf_base64
    role = _txt(body.role, 60)
    if role not in ROLES:
        raise HTTPException(422, "unknown role")
    a = {"role": role, "name": _one_line(body.name, 100), "email": _one_line(body.email, 254).lower(),
         "phone": re.sub(r"[^\d+()\s-]", "", _txt(body.phone, 20)), "college": _one_line(body.college, 160),
         "year": _one_line(body.year, 20), "linkedin": _https(body.linkedin, 300, "linkedin.com"),
         "post_url": _https(body.post_url, 500, "linkedin.com"), "post_text": _txt(body.post_text, 3000),
         "samples": _txt(body.samples, 1000), "why": _txt(body.why, 800), "location": _one_line(body.location, 120)}
    if not a["name"] or not EMAIL_RX.match(a["email"]) or not a["college"] or a["year"] not in YEARS:
        raise HTTPException(422, "name, email, college and year are required")
    if not a["post_url"] and len(a["post_text"]) < 200:
        raise HTTPException(422, "a LinkedIn post link or the post text (200+ characters) is required")
    resume = None
    if body.resume_b64:
        try:
            resume = base64.b64decode(body.resume_b64, validate=True)
        except Exception:
            raise HTTPException(422, "the resume isn't readable") from None
        if len(resume) > MAX_RESUME:
            raise HTTPException(413, "the resume is larger than 2 MB")
        if not resume.startswith(b"%PDF-"):
            raise HTTPException(422, "the resume must be a PDF")
    name = re.sub(r"[^A-Za-z0-9._ -]", "", _txt(body.resume_name, 120)) or ("resume.pdf" if resume else "")
    if resume and not name.lower().endswith(".pdf"):
        name += ".pdf"
    with db() as con:
        dup = con.run("""select id from kryex.job_applications where role = :r and lower(email) = :e
                           and created_at > now() - interval '1 day' limit 1""", r=role, e=a["email"])
        if dup:
            return {"ok": True, "id": str(dup[0][0]), "duplicate": True}
        r = con.run("""insert into kryex.job_applications
                         (role, name, email, phone, college, year, linkedin, post_url, post_text, samples, why,
                          resume, resume_name, location)
                       values (:role, :name, :email, :phone, :college, :year, :linkedin, :post_url, :post_text,
                               :samples, :why, :resume, :rname, :location)
                       returning id""", resume=resume, rname=name, **a)
        return {"ok": True, "id": str(r[0][0])}


def _row(r, full: bool) -> dict:
    (i, role, name, email, phone, college, year, linkedin, post_url, post_text, samples, why, rname, rsize,
     location, status, notes, score, ca, ua, ub) = r
    out = {"id": str(i), "role": role, "role_title": ROLES.get(role, role), "name": name, "email": email,
           "college": college, "year": year, "linkedin": linkedin, "post_url": post_url,
           "has_resume": bool(rsize), "resume_name": rname, "resume_size": rsize or 0, "location": location,
           "status": status, "score": score, "created_at": ca.isoformat() if ca else "",
           "updated_at": ua.isoformat() if ua else "", "updated_by": ub,
           "post_preview": (post_text or "")[:220]}
    if full:
        out.update(phone=phone, post_text=post_text, samples=samples, why=why, notes=notes)
    return out


def _get(con, app_id: str):
    if not ID_RX.match(app_id or ""):
        raise HTTPException(404, "application not found")
    r = con.run(f"select {_COLS} from kryex.job_applications where id = cast(:i as uuid)", i=app_id)
    if not r:
        raise HTTPException(404, "application not found")
    return r[0]


@platform_router.get("/applications", dependencies=[Depends(platform_admin_auth)])
def list_applications(role: str = "", status: str = "", q: str = "", limit: int = Query(200, ge=1, le=500)):
    where, args = ["true"], {}
    if role:
        where.append("role = :role"); args["role"] = role
    if status in STATUSES:
        where.append("status = :status"); args["status"] = status
    if q.strip():
        where.append("(lower(name) like :q or lower(email) like :q or lower(college) like :q)")
        args["q"] = f"%{q.strip().lower()[:80]}%"
    with db() as con:
        rows = con.run(f"select {_COLS} from kryex.job_applications where {' and '.join(where)} "
                       f"order by created_at desc limit {int(limit)}", **args)
        counts = {s: n for s, n in con.run("select status, count(*) from kryex.job_applications group by status")}
    return {"applications": [_row(r, False) for r in rows], "counts": counts, "roles": ROLES, "statuses": list(STATUSES)}


@platform_router.get("/applications/{app_id}", dependencies=[Depends(platform_admin_auth)])
def get_application(app_id: str):
    with db() as con:
        return _row(_get(con, app_id), True)


@platform_router.get("/applications/{app_id}/resume", dependencies=[Depends(platform_admin_auth)])
def get_resume(app_id: str):
    with db() as con:
        _get(con, app_id)
        r = con.run("select resume, resume_name from kryex.job_applications where id = cast(:i as uuid)", i=app_id)
    data, name = (r[0][0], r[0][1]) if r else (None, "")
    if not data:
        raise HTTPException(404, "no resume")
    safe = re.sub(r"[^A-Za-z0-9._ -]", "", name or "resume.pdf") or "resume.pdf"
    return Response(bytes(data), media_type="application/pdf",
                    headers={"Content-Disposition": f'attachment; filename="{safe}"', "X-Content-Type-Options": "nosniff",
                             "Cache-Control": "no-store"})


class Review(BaseModel):
    status: str | None = None
    notes: str | None = None
    score: int | None = None


@platform_router.patch("/applications/{app_id}")
def review_application(app_id: str, body: Review, admin: dict = Depends(platform_admin_auth)):
    if body.status is not None and body.status not in STATUSES:
        raise HTTPException(422, "unknown status")
    if body.score is not None and not 0 <= body.score <= 100:
        raise HTTPException(422, "score is 0-100")
    with db() as con:
        cur = _row(_get(con, app_id), True)
        r = con.run(f"""update kryex.job_applications set status = :s, notes = :n, score = :sc, updated_at = now(),
                          updated_by = :w where id = cast(:i as uuid) returning {_COLS}""",
                    s=body.status if body.status is not None else cur["status"],
                    n=_txt(body.notes, 4000) if body.notes is not None else cur["notes"],
                    sc=body.score if body.score is not None else cur["score"],
                    w=str(admin.get("email") or "platform"), i=app_id)
        return _row(r[0], True)


@platform_router.delete("/applications/{app_id}", dependencies=[Depends(platform_admin_auth)])
def delete_application(app_id: str):
    with db() as con:
        _get(con, app_id)
        con.run("delete from kryex.job_applications where id = cast(:i as uuid)", i=app_id)
    return {"ok": True, "deleted": app_id}
