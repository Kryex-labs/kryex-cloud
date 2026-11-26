"""Where new people come from (migration 088), for Kryex Labs staff: the Sign-ups page and the new sign-up email.

  The Kryex website (kryexlabs.com) leaves a small first-visit note in a cookie on .kryexlabs.com:
  kx_src = "r=<referring host>&s=<utm_source>&m=<utm_medium>&c=<utm_campaign>&l=<landing path>&t=<unix>"
  -- no IDs, nothing personal. Because auth.kryexlabs.com is on the same parent domain, the person's browser sends it
  when it reaches the sign-in page.
  Kryex on the web (app.kryexlabs.com) sets no cookie: its sign-in page (kryex-web broker/static/signin.js) sends the
  same note, for the page the person is on, with the sign-in's start (/auth/session/init?src=...). Before, someone
  who came straight to the app -- e.g. from a ChatGPT answer -- was "Not recorded".

  app_note(raw)                  /auth/session/init: the web app's note, for the pending sign-in ("" when none).
  capture(con, state, request)   GET /auth/login: the note + the approximate place (the load balancer's geo header,
                                 same as desktop pairing) onto the pending sign-in. The website's cookie wins (it is
                                 the person's first visit, maybe days ago) unless it only says "direct" and the app
                                 knows better; "no" to analytics on the website (kx_consent=0) -> nothing. Never raises.
  note(source, app, token)       when the sign-in completes: in the background, after Supabase Auth vouches for the
                                 token, ONE row for a NEW account (created in the last day). Never raises, never blocks.
  classify(referrer, utm_source) "google" | "chatgpt" | "claude" | ... | "direct" | "other" | "unknown"
  LABELS                         what the console shows for each

Staff views only: nothing is ever allowed or refused because of it. A forged cookie could at most mislabel the forger's
own account.
"""
from __future__ import annotations

import json
import logging
import re
import threading
import time
from urllib.parse import parse_qs, unquote

log = logging.getLogger("kryex.signup_sources")
COOKIE = "kx_src"
CONSENT = "kx_consent"                       # the website's analytics choice: "1" yes, "0" no (.kryexlabs.com)
NEW_ACCOUNT_S = 24 * 3600
_NOTE_KEYS = ("referrer", "utm_source", "utm_medium", "utm_campaign", "landing", "first_visit")
_REAL = ("referrer", "utm_source", "utm_campaign")     # a note that says more than "direct"

LABELS = {
    "google": "Google", "bing": "Bing", "duckduckgo": "DuckDuckGo", "yahoo": "Yahoo", "brave": "Brave Search",
    "chatgpt": "ChatGPT", "claude": "Claude", "perplexity": "Perplexity", "gemini": "Gemini", "copilot": "Copilot",
    "deepseek": "DeepSeek", "grok": "Grok", "mistral": "Mistral Le Chat", "you": "You.com", "phind": "Phind",
    "github": "GitHub", "x": "X / Twitter", "linkedin": "LinkedIn", "reddit": "Reddit", "youtube": "YouTube",
    "hackernews": "Hacker News", "producthunt": "Product Hunt", "facebook": "Facebook", "instagram": "Instagram",
    "discord": "Discord", "medium": "Medium", "devto": "DEV", "email": "Email", "kryex": "Kryex (shared link)",
    "direct": "Direct", "other": "Other", "unknown": "Not recorded",
}
# host suffix -> source (first match wins; checked against the host and every parent domain)
_HOSTS = [
    ("chatgpt.com", "chatgpt"), ("chat.openai.com", "chatgpt"), ("openai.com", "chatgpt"),
    ("claude.ai", "claude"), ("anthropic.com", "claude"),
    ("perplexity.ai", "perplexity"), ("gemini.google.com", "gemini"), ("bard.google.com", "gemini"),
    ("copilot.microsoft.com", "copilot"), ("chat.deepseek.com", "deepseek"), ("deepseek.com", "deepseek"),
    ("grok.com", "grok"), ("x.ai", "grok"), ("chat.mistral.ai", "mistral"), ("you.com", "you"), ("phind.com", "phind"),
    ("google.com", "google"), ("google.co", "google"), ("bing.com", "bing"), ("duckduckgo.com", "duckduckgo"),
    ("search.yahoo.com", "yahoo"), ("yahoo.com", "yahoo"), ("search.brave.com", "brave"),
    ("github.com", "github"), ("x.com", "x"), ("twitter.com", "x"), ("t.co", "x"),
    ("linkedin.com", "linkedin"), ("lnkd.in", "linkedin"), ("reddit.com", "reddit"), ("youtube.com", "youtube"),
    ("youtu.be", "youtube"), ("news.ycombinator.com", "hackernews"), ("producthunt.com", "producthunt"),
    ("facebook.com", "facebook"), ("fb.com", "facebook"), ("instagram.com", "instagram"), ("discord.com", "discord"),
    ("discord.gg", "discord"), ("medium.com", "medium"), ("dev.to", "devto"),
    ("mail.google.com", "email"), ("outlook.live.com", "email"), ("outlook.office.com", "email"),
    ("kryexlabs.com", "kryex"),
]
# utm_source values (ChatGPT adds utm_source=chatgpt.com to the links it shows; campaigns use names)
_UTM = {"chatgpt.com": "chatgpt", "chatgpt": "chatgpt", "openai": "chatgpt", "claude": "claude", "claude.ai": "claude",
        "perplexity": "perplexity", "perplexity.ai": "perplexity", "gemini": "gemini", "copilot": "copilot",
        "google": "google", "bing": "bing", "github": "github", "twitter": "x", "x": "x", "linkedin": "linkedin",
        "reddit": "reddit", "youtube": "youtube", "hackernews": "hackernews", "hn": "hackernews",
        "producthunt": "producthunt", "facebook": "facebook", "instagram": "instagram", "discord": "discord",
        "newsletter": "email", "email": "email", "mail": "email"}
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_HOST_RX = re.compile(r"^[a-z0-9.-]{1,120}$")


def _clean(v, n: int) -> str:
    return _CTRL.sub("", unquote(str(v or "")))[:n].strip()


def _host(v: str) -> str:
    h = _clean(v, 200).lower()
    h = re.sub(r"^[a-z]+://", "", h).split("/", 1)[0].split(":", 1)[0]
    h = h[4:] if h.startswith("www.") else h
    return h if _HOST_RX.match(h or "") else ""


def classify(referrer: str, utm_source: str = "") -> str:
    u = _clean(utm_source, 80).lower()
    if u:
        if u in _UTM:
            return _UTM[u]
        uh = _host(u)
        if uh:
            for suffix, src in _HOSTS:
                if uh == suffix or uh.endswith("." + suffix):
                    return src
    h = _host(referrer)
    if h:
        for suffix, src in _HOSTS:
            if h == suffix or h.endswith("." + suffix) or (suffix == "google.co" and re.match(r"^(.+\.)?google\.[a-z.]{2,8}$", h)):
                return src
        return "other"
    if u:
        return "other"
    return "direct"


def parse_cookie(raw: str) -> dict:
    """The website's kx_src note, sanitized; {} when absent or unreadable."""
    raw = str(raw or "")[:1024]
    if not raw:
        return {}
    try:
        q = parse_qs(unquote(raw), keep_blank_values=True, max_num_fields=12)
    except Exception:
        return {}
    g = lambda k, n: _clean((q.get(k) or [""])[0], n)
    t = g("t", 14)
    out = {"referrer": _host(g("r", 200)), "utm_source": g("s", 80), "utm_medium": g("m", 80),
           "utm_campaign": g("c", 120), "landing": g("l", 200)}
    if out["landing"] and not out["landing"].startswith("/"):
        out["landing"] = ""
    if t.isdigit() and 1_600_000_000 < int(t) < 4_100_000_000:
        out["first_visit"] = int(t)
    return {k: v for k, v in out.items() if v not in ("", None)}


def _place(request) -> str:
    try:
        from .web_desktop import _place as _lb_place       # the load balancer's geo header (secret header name)
        return _lb_place(request)
    except Exception:
        return ""


def _as_dict(v) -> dict:
    if isinstance(v, dict):
        return v
    try:
        d = json.loads(v) if v else {}
        return d if isinstance(d, dict) else {}
    except Exception:
        return {}


def app_note(raw: str) -> str:
    """/auth/session/init?src=...: the web app's note (same shape as the cookie, sanitized the same way) as JSON for
    the pending sign-in, or "" when there is nothing usable. Never raises."""
    try:
        n = parse_cookie(raw)
        if not n:
            return ""
        return json.dumps({**{k: n[k] for k in _NOTE_KEYS if k in n}, "via": "app"})
    except Exception:
        return ""


def capture(con, state: str, request) -> None:
    """GET /auth/login, from the person's own browser: keep where they came from on the pending sign-in."""
    if not state or request is None:
        return
    try:
        cookies = request.cookies if hasattr(request, "cookies") else {}
        r = con.run("select source from kryex.pending_auth_sessions where state = :s", s=state)
        prev = _as_dict(r[0][0]) if r else {}
        if prev.get("login") or (prev and prev.get("via") != "app"):
            return                                   # captured already (this page was reloaded): the first one stays
        app = {k: prev[k] for k in _NOTE_KEYS if k in prev} if prev.get("via") == "app" else {}
        raw = cookies.get(COOKIE, "")
        site = parse_cookie(raw)
        if cookies.get(CONSENT) == "0":
            src, seen = {}, False                    # said no to analytics on the website: nothing about how they came
        elif raw and (any(site.get(k) for k in _REAL) or not any(app.get(k) for k in _REAL)):
            src, seen = site, True                   # the website's first visit ("direct" only when the app has no better)
        elif app:
            src, seen = {**app, "via": "app"}, True  # came straight to app.kryexlabs.com
        else:
            src, seen = {}, False
        place = _place(request)
        if place:
            src["place"] = place
        vid = str(cookies.get("kx_vid", ""))[:64]
        if re.match(r"^[A-Za-z0-9_-]{16,64}$", vid):
            src["visitor"] = vid                     # the website's analytics cookie (migration 089): visits -> sign-up
        src["seen"] = seen
        src["login"] = True
        con.run("""update kryex.pending_auth_sessions set source = cast(:j as jsonb)
                    where state = :s and (source is null or (source->>'via' = 'app' and source->>'login' is null))""",
                j=json.dumps(src), s=state)
    except Exception as e:
        log.info("sign-up source not captured: %s", e.__class__.__name__)


def record(con, user_id: str, source, app: str = "") -> bool:
    """One row for a NEW account (created in the last day); an older account signing in again is never relabelled."""
    if not user_id:
        return False
    s = source if isinstance(source, dict) else (json.loads(source) if source else {})
    s = s or {}
    first = s.get("first_visit")
    if s.get("visitor"):
        try:
            from . import client_filter as _cf
            if not _cf.has_column(con, "signup_sources", "visitor"):
                s = {k: v for k, v in s.items() if k != "visitor"}
        except Exception:
            s = {k: v for k, v in s.items() if k != "visitor"}
    rows = con.run(
        """insert into kryex.signup_sources (user_id, source, referrer, utm_source, utm_medium, utm_campaign, landing,
                                             place, app, first_visit_at)
           select u.id, :src, :ref, :us, :um, :uc, :land, :place, :app,
                  case when :fv > 0 then to_timestamp(:fv) else null end
             from auth.users u
            where u.id = cast(:u as uuid) and u.created_at > now() - make_interval(secs => :new_s)
           on conflict (user_id) do nothing
           returning user_id""",
        u=user_id, src=classify(s.get("referrer", ""), s.get("utm_source", "")) if s.get("seen") else "unknown",
        ref=s.get("referrer", ""), us=s.get("utm_source", ""), um=s.get("utm_medium", ""), uc=s.get("utm_campaign", ""),
        land=s.get("landing", ""), place=s.get("place", ""), app=app or "", fv=int(first or 0), new_s=NEW_ACCOUNT_S)
    if rows and s.get("visitor"):
        con.run("update kryex.signup_sources set visitor = :v where user_id = cast(:u as uuid)", v=s["visitor"], u=user_id)
    return bool(rows)


def _note(source, app: str, access_token: str) -> None:
    try:
        from .main import db, verify_supabase_bearer
        ident = verify_supabase_bearer(access_token)          # a token Supabase Auth itself vouches for
        with db() as con:
            record(con, str(ident.get("user_id") or ""), source, app)
    except Exception as e:
        log.info("sign-up source not recorded: %s", e.__class__.__name__)


def note(source, app: str | None, access_token: str) -> None:
    """Never raises, never blocks the sign-in."""
    if not access_token:
        return
    try:
        threading.Thread(target=_note, args=(source, app or "", access_token), daemon=True,
                         name="kryex-signup-source").start()
    except Exception:
        pass


def summary(rows: list) -> dict:
    """{"sources": [[label, n], ...] most first, "places": [[place, n], ...] top 10} from list_signups rows."""
    by_src, by_place = {}, {}
    for r in rows:
        s = (r.get("source") or {}) if isinstance(r, dict) else {}
        if not s:
            continue
        by_src[s.get("label") or "Not recorded"] = by_src.get(s.get("label") or "Not recorded", 0) + 1
        if s.get("place"):
            by_place[s["place"]] = by_place.get(s["place"], 0) + 1
    return {"sources": sorted(by_src.items(), key=lambda kv: -kv[1]),
            "places": sorted(by_place.items(), key=lambda kv: -kv[1])[:10]}


def view(row) -> dict | None:
    """The console's shape for one signup_sources row (or None)."""
    if not row:
        return None
    src, ref, us, um, uc, land, place, app, fv = row
    tag = (us or "").strip().lower()[:80]
    if src == "other" and ref:
        label = ref                                    # a site we don't know yet: its own domain
    elif src == "other" and tag and tag not in ("direct", "other", "unknown"):
        label = tag                                    # a campaign tag we don't know yet: the tag itself
    else:
        label = LABELS.get(src, src)
    return {"source": src, "label": label, "referrer": ref, "utm_source": us, "utm_medium": um,
            "utm_campaign": uc, "landing": land, "place": place, "app": app,
            "first_visit_at": fv.isoformat() if hasattr(fv, "isoformat") else None}
