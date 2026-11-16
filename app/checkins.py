""""What are you building with Kryex Code?" -- a short form sent by email to active free-plan users (migration 085).

Kryex keeps its free models running at its own cost, so it asks the people using them what they build with Kryex
Code, for a link to their work, their age and a short review. Each person gets a personal link (only its sha256 is
stored); answering is tracked here. Someone who hasn't answered by the deadline has Kryex's free models paused
(reason "checkin_no_reply"; their own models and keys keep working), and answering later turns them back on at once.

  GET  /checkin/{token}           the form (or "thanks, already answered")
  POST /checkin/{token}           save the answers (form-encoded; parsed by hand -- no python-multipart on the server)
  GET  /platform/checkins         staff: who was asked, who answered, who is paused, and the answers

start() is what staff run to send a campaign; pause_overdue() runs in the 2-minute background job (app/signups.tick).
"""
from __future__ import annotations

import hashlib
import html
import json
import logging
import os
import re
import secrets
from datetime import datetime, timedelta, timezone
from urllib.parse import parse_qs

from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.responses import HTMLResponse

from .main import db

log = logging.getLogger("kryex.checkins")
router = APIRouter()

CLOUD_URL = os.environ.get("KRYEX_CLOUD_URL", "https://auth.kryexlabs.com").rstrip("/")
REASON = "checkin_no_reply"
MAX_TEXT = 2000
MAX_LINKS = 5
_URL = re.compile(r"^https?://[^\s<>\"']{3,300}$", re.I)


def _hash(token: str) -> str:
    return hashlib.sha256((token or "").encode()).hexdigest()


# ── staff: send a campaign ───────────────────────────────────────────────────
def start(con, campaign: str, user_id: str, email: str, days: int = 7) -> str | None:
    """A new ask for one person: returns their personal link, or None if this campaign already asked them."""
    if con.run("select 1 from kryex.user_checkins where campaign = :c and user_id = cast(:u as uuid)", c=campaign, u=user_id):
        return None
    token = secrets.token_urlsafe(24)
    con.run("""insert into kryex.user_checkins (campaign, user_id, email, token_hash, deadline)
               values (:c, cast(:u as uuid), :e, :h, now() + make_interval(days => :d))""",
            c=campaign, u=user_id, e=email.strip().lower(), h=_hash(token), d=int(days))
    return f"{CLOUD_URL}/checkin/{token}"


# ── the 2-minute job: pause who didn't answer ───────────────────────────────
def pause_overdue(con) -> int:
    """Past the deadline without an answer: pause Kryex's free models (once). A design partner's account, or one whose
    free models are already off for another reason, is only marked, never changed. Never raises."""
    n = 0
    try:
        if not con.run("select to_regclass('kryex.user_checkins') is not null")[0][0]:
            return 0
        due = con.run("""select id::text, user_id::text from kryex.user_checkins
                          where answered_at is null and paused_at is null and deadline < now()
                          order by deadline limit 50""")
        from . import free_access as _fa
        for cid, uid in due:
            try:
                exempt = False
                try:
                    from . import partner_groups as _pg
                    exempt = bool(_pg.member_plan(con, uid)) or bool(con.run(
                        "select 1 from kryex.partner_group_members where user_id = cast(:u as uuid) and not excluded", u=uid))
                except Exception:
                    exempt = False
                if not exempt and not _fa.active(_fa.get(con, uid)):
                    _fa.set_off(con, uid, True, "checkin", reason=REASON, manual=False, notify=True)
                    n += 1
                con.run("update kryex.user_checkins set paused_at = now() where id = cast(:i as uuid)", i=cid)
            except Exception as e:
                log.warning("check-in pause skipped for %s: %s", uid, e)
    except Exception as e:
        log.warning("check-in pauses skipped: %s", e)
    return n


# ── the form ─────────────────────────────────────────────────────────────────
_CSS = """
:root{--bg:#f4f6fb;--card:#ffffff;--text:#0d1b3e;--muted:#55627d;--line:#d9dfeb;--field:#ffffff;--accent:#1a6fff;
--ok:#1f8f5a;--err:#c0392b}
@media (prefers-color-scheme:dark){:root{--bg:#0b0f17;--card:#141a24;--text:#e6edf3;--muted:#9da7b3;--line:#2a3343;
--field:#0f141d;--accent:#4d8dff;--ok:#3fb27f;--err:#ff7b72}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--text);font:15px/1.55 -apple-system,Segoe UI,
Roboto,Inter,Arial,sans-serif;padding:32px 16px}.card{max-width:620px;margin:0 auto;background:var(--card);
border:1px solid var(--line);border-radius:14px;padding:28px}h1{font-size:22px;margin:0 0 8px}p{color:var(--muted);
margin:0 0 18px}label{display:block;font-weight:600;margin:18px 0 6px}.hint{font-weight:400;color:var(--muted);
font-size:13px}textarea,input[type=number],input[type=text]{width:100%;background:var(--field);color:var(--text);
border:1px solid var(--line);border-radius:8px;padding:10px 12px;font:inherit}textarea{min-height:96px;resize:vertical}
input[type=number]{max-width:140px}.check{display:flex;gap:8px;align-items:flex-start;margin-top:14px;font-weight:400}
.check input{margin-top:4px}button{margin-top:22px;background:var(--accent);color:#fff;border:0;border-radius:8px;
padding:11px 18px;font:inherit;font-weight:600;cursor:pointer}.err{color:var(--err);margin-top:14px}
.ok{color:var(--ok)}.small{font-size:13px;color:var(--muted);margin-top:18px}
"""


def _page(title: str, body: str, status: int = 200) -> HTMLResponse:
    return HTMLResponse(f"""<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex">
<title>{html.escape(title)} - Kryex</title><style>{_CSS}</style></head><body><div class="card">{body}</div></body></html>""",
                        status_code=status, headers={"Cache-Control": "no-store", "Referrer-Policy": "no-referrer"})


def _row(token: str):
    with db() as con:
        r = con.run("""select id::text, user_id::text, email, deadline, answered_at, answers, paused_at, campaign
                         from kryex.user_checkins where token_hash = :h""", h=_hash(token))
    return r[0] if r else None


def _is_new(campaign: str) -> bool:
    """A "welcome-..." campaign: people who just signed up -- what they plan to use it for; the review is optional."""
    return str(campaign or "").startswith("welcome-")


def _form(token: str, deadline, values: dict | None = None, error: str = "", new: bool = False) -> str:
    v = values or {}
    esc = lambda k: html.escape(str(v.get(k) or ""))
    due = deadline.astimezone(timezone.utc).strftime("%d %B %Y") if deadline else ""
    title = "What will you use Kryex Code for?" if new else "What are you building with Kryex Code?"
    ask = ("What will you build or work on with Kryex Code?" if new
           else "What are you building or working on with Kryex Code?")
    rev = ("Anything you'd like us to know? <span class=\"hint\">Optional: first impressions, what you hoped for.</span>"
           if new else "Your honest review of Kryex Code <span class=\"hint\">What works, what doesn't, what you'd change.</span>")
    return f"""<h1>{title}</h1>
<p>Kryex keeps its free models running at its own cost. A few answers help us keep them free for people building real
things. It takes about two minutes{(" — please answer by " + due) if due else ""}.</p>
<form method="post" action="/checkin/{html.escape(token, quote=True)}">
<label for="building">{ask}</label>
<textarea id="building" name="building" required maxlength="{MAX_TEXT}">{esc('building')}</textarea>
<label for="links">Where can we see your work? <span class="hint">GitHub, portfolio, LinkedIn, a live site: one link
per line. Optional, but it helps a lot.</span></label>
<textarea id="links" name="links" maxlength="1600" placeholder="https://github.com/your-name">{esc('links')}</textarea>
<label for="age">Your age</label>
<input type="number" id="age" name="age" min="10" max="100" required value="{esc('age')}">
<label for="review">{rev}</label>
<textarea id="review" name="review"{"" if new else " required"} maxlength="{MAX_TEXT}">{esc('review')}</textarea>
<label class="check"><input type="checkbox" name="quote_ok" value="1"{" checked" if v.get("quote_ok") else ""}>
<span>Kryex Labs may quote my review publicly.</span></label>
<label for="quote_name">Name to show with the quote <span class="hint">Optional. Leave empty to stay anonymous.</span></label>
<input type="text" id="quote_name" name="quote_name" maxlength="60" value="{esc('quote_name')}">
{('<div class="err">' + html.escape(error) + '</div>') if error else ''}
<button type="submit">Send my answers</button>
<div class="small">Your answers go only to Kryex Labs. We use them to understand who uses Kryex Code and to keep the
free models running; your age and links are never shared, and your review is quoted only if you tick the box above.</div>
</form>"""


def _clean(form: dict, new: bool = False) -> tuple[dict, str]:
    g = lambda k: (form.get(k) or [""])[0].replace("\x00", "").strip()
    building, review = g("building")[:MAX_TEXT], g("review")[:MAX_TEXT]
    links_raw = [x.strip() for x in g("links").splitlines() if x.strip()]
    age_s = g("age")
    out = {"building": building, "review": review, "links": "\n".join(links_raw), "age": age_s,
           "quote_ok": bool(g("quote_ok")), "quote_name": g("quote_name")[:60]}
    if len(building) < 10:
        return out, "Tell us a little more about what you're building (a sentence or two)."
    if len(review) < 10 and not (new and not review):
        return out, ("Please write a short review (a sentence or two is fine)." if not new
                     else "Write a sentence or two, or leave it empty.")
    if not age_s.isdigit() or not 10 <= int(age_s) <= 100:
        return out, "Enter your age as a number."
    links = []
    for x in links_raw[:MAX_LINKS]:
        if not _URL.match(x):
            return out, f"This doesn't look like a web link: {x[:80]}. Start it with https://"
        links.append(x)
    return {"building": building, "review": review, "links": links, "age": int(age_s),
            "quote_ok": out["quote_ok"], "quote_name": out["quote_name"]}, ""


@router.get("/checkin", response_class=HTMLResponse)
@router.get("/checkin/", response_class=HTMLResponse)
def checkin_no_token():
    """The address without a personal code (typed by hand, or cut short by an email app): say what to do."""
    return _page("Use your personal link", "<h1>Use the link from your email</h1><p>Each person gets their own link "
                                          "in our email \"What are you building with Kryex Code?\". It ends with a "
                                          "personal code, so open it straight from that email. Can't find it? Write to "
                                          "support@kryexlabs.com.</p>", 404)


@router.get("/checkin/{token}", response_class=HTMLResponse)
def checkin_form(token: str):
    r = _row(token)
    if not r:
        return _page("Link not found", "<h1>This link isn't valid</h1><p>Use the link from your most recent Kryex email, "
                                       "or email support@kryexlabs.com.</p>", 404)
    if r[4]:
        return _page("Thanks", "<h1 class='ok'>Thanks — we've got your answers</h1><p>Nothing more to do. If you want to "
                               "add something, just reply to our email.</p>")
    return _page("What are you building?", _form(token, r[3], new=_is_new(r[7])))


@router.post("/checkin/{token}", response_class=HTMLResponse)
async def checkin_submit(token: str, request: Request):
    from starlette.concurrency import run_in_threadpool
    raw = (await request.body())[:20000].decode("utf-8", "replace")
    return await run_in_threadpool(_submit, token, parse_qs(raw, keep_blank_values=True))


def _submit(token: str, form: dict) -> HTMLResponse:
    r = _row(token)
    if not r:
        return _page("Link not found", "<h1>This link isn't valid</h1><p>Use the link from your most recent Kryex email, "
                                       "or email support@kryexlabs.com.</p>", 404)
    cid, uid, email, deadline, answered_at = r[0], r[1], r[2], r[3], r[4]
    new = _is_new(r[7])
    if answered_at:
        return _page("Thanks", "<h1 class='ok'>Thanks — we've got your answers</h1><p>Nothing more to do.</p>")
    answers, err = _clean(form, new)
    if err:
        return _page("What are you building?", _form(token, deadline, answers, err, new), 422)
    with db() as con:
        done = con.run("""update kryex.user_checkins set answers = cast(:a as jsonb), answered_at = now()
                           where id = cast(:i as uuid) and answered_at is null returning paused_at""",
                       a=json.dumps(answers), i=cid)
        if not done:
            return _page("Thanks", "<h1 class='ok'>Thanks — we've got your answers</h1><p>Nothing more to do.</p>")
        from . import policy as _policy, free_access as _fa
        _policy.audit_event(con, "user", email, "checkin.answered", {"checkin_id": cid, "user_id": uid},
                            org_id=_policy.FREE_ORG)
        # Paused for not answering: back on right away (only that pause; any other reason stays as it is).
        st = _fa.get(con, uid)
        if _fa.active(st) and st.get("reason") == REASON:
            _fa.set_off(con, uid, False, "checkin", manual=False, notify=True)
    return _page("Thanks", "<h1 class='ok'>Thanks — that's everything</h1><p>We read every answer. Kryex's free models "
                           "stay on for your account. If you want to add something later, just reply to our email.</p>")


# ── staff ───────────────────────────────────────────────────────────────────
def _staff():
    from .platform_api import platform_admin_auth
    return platform_admin_auth


@router.get("/platform/checkins")
def list_checkins(campaign: str = "", admin: dict = Depends(_staff())):
    with db() as con:
        rows = con.run("""select campaign, email, sent_at, deadline, answered_at, paused_at, answers
                            from kryex.user_checkins where (:c = '' or campaign = :c)
                           order by campaign, answered_at nulls last, email""", c=campaign)
    iso = lambda d: d.isoformat() if d else None
    return {"checkins": [{"campaign": r[0], "email": r[1], "sent_at": iso(r[2]), "deadline": iso(r[3]),
                          "answered_at": iso(r[4]), "paused_at": iso(r[5]),
                          "answers": (json.loads(r[6]) if isinstance(r[6], str) else r[6])} for r in rows]}
