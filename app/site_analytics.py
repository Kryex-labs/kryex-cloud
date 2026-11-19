"""Website analytics for Kryex Labs staff (migration 089): kryexlabs.com page views and Download clicks.

  POST /v1/edge/visit    the website's middleware (page views) and its download route (Download clicks), with the
                         shared X-Kryex-Edge-Key (same key as /v1/edge/guard). Never slows the site: the website sends
                         it in the background; here it's one INSERT, skipped when the database is busy.
  report(con, filters)   the console's Analytics page: totals, sources (share, sign-ups, conversion), AI assistants,
                         countries, pages, downloads, recent activity -- for any range, filterable.
  live(con, filters)     who's on the site now (last 5 minutes): each visitor's page, country, source; countries now.

Privacy (kryexlabs.com/privacy says the same):
  * the IP address is never stored: unique visitors are counted with a hash of IP + browser + a secret that changes
    every day, so the same person can't be followed across days from it;
  * the kx_vid cookie (where analytics is allowed: asked first in the EU / UK / Switzerland) ties a browser's visits
    together and, at sign-up, to the account -- that's what makes "converted to sign-up" and per-person activity work;
  * bots, assets and API calls are left out (the website filters; this checks again).
"""
from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import logging
import os
import re
import threading

log = logging.getLogger("kryex.site_analytics")
LIVE_S = 300
_SLOTS = threading.BoundedSemaphore(int(os.environ.get("KRYEX_VISIT_SLOTS", "2")))
_BOT = re.compile(r"bot|crawl|spider|slurp|preview|facebookexternalhit|embedly|quora link|whatsapp|telegram|"
                  r"headless|lighthouse|pagespeed|curl|wget|python|httpx|go-http|java/|okhttp|postman|insomnia|"
                  r"vercel-screenshot|uptime|monitor|pingdom|statuscake|ahrefs|semrush|mj12|dotbot|bytespider|gpt|"
                  r"claudebot|perplexitybot|ccbot|amazonbot|applebot|yandex|baiduspider", re.I)
_CC = re.compile(r"^[A-Z]{2}$")
_VID = re.compile(r"^[A-Za-z0-9_-]{16,64}$")
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
AI_SOURCES = ("chatgpt", "claude", "perplexity", "gemini", "copilot", "deepseek", "grok", "mistral", "you", "phind")
COUNTRY = {"US": "United States", "IN": "India", "CN": "China", "GB": "United Kingdom", "DE": "Germany", "CA": "Canada",
           "KR": "South Korea", "JP": "Japan", "FR": "France", "SG": "Singapore", "AU": "Australia", "BR": "Brazil",
           "NL": "Netherlands", "HK": "Hong Kong", "TW": "Taiwan", "RU": "Russia", "ID": "Indonesia", "VN": "Vietnam",
           "PK": "Pakistan", "BD": "Bangladesh", "LK": "Sri Lanka", "NP": "Nepal", "AE": "United Arab Emirates",
           "IL": "Israel", "TR": "Turkey", "ES": "Spain", "IT": "Italy", "PL": "Poland", "UA": "Ukraine", "SE": "Sweden",
           "CH": "Switzerland", "IE": "Ireland", "MX": "Mexico", "AR": "Argentina", "NG": "Nigeria", "EG": "Egypt",
           "ZA": "South Africa", "PH": "Philippines", "TH": "Thailand", "MY": "Malaysia", "SA": "Saudi Arabia",
           "FI": "Finland", "NO": "Norway", "DK": "Denmark", "BE": "Belgium", "AT": "Austria", "PT": "Portugal",
           "NZ": "New Zealand", "KE": "Kenya", "CO": "Colombia", "CL": "Chile", "CZ": "Czechia", "RO": "Romania",
           "MD": "Moldova", "IQ": "Iraq", "GR": "Greece", "HU": "Hungary", "BG": "Bulgaria", "RS": "Serbia",
           "MA": "Morocco", "DZ": "Algeria", "TN": "Tunisia", "QA": "Qatar", "KW": "Kuwait", "OM": "Oman", "JO": "Jordan",
           "LB": "Lebanon", "IR": "Iran", "KZ": "Kazakhstan", "UZ": "Uzbekistan", "GE": "Georgia", "AM": "Armenia",
           "AZ": "Azerbaijan", "BY": "Belarus", "LT": "Lithuania", "LV": "Latvia", "EE": "Estonia", "SK": "Slovakia",
           "SI": "Slovenia", "HR": "Croatia", "BA": "Bosnia and Herzegovina", "IS": "Iceland", "LU": "Luxembourg",
           "PE": "Peru", "VE": "Venezuela", "EC": "Ecuador", "UY": "Uruguay", "GH": "Ghana", "ET": "Ethiopia",
           "MM": "Myanmar", "KH": "Cambodia", "MN": "Mongolia"}
RANGES = {"1h": 1, "24h": 24, "7d": 7 * 24, "30d": 30 * 24, "90d": 90 * 24, "365d": 365 * 24, "all": 100 * 365 * 24}


def country_name(cc: str) -> str:
    return COUNTRY.get(cc or "", cc or "")


def _clean(v, n: int) -> str:
    return _CTRL.sub("", str(v or ""))[:n].strip()


def _secret() -> bytes:
    return (os.environ.get("KRYEX_EDGE_KEY") or os.environ.get("JWT_PRIVATE_KEY_PEM") or "kryex").encode()


def daily_visitor(ip: str, ua: str, day: "_dt.date | None" = None) -> str:
    """A hash that is the same for one browser on one network for one UTC day, then changes. Never stores the IP."""
    day = day or _dt.datetime.now(_dt.timezone.utc).date()
    salt = hmac.new(_secret(), f"site-visitor:{day.isoformat()}".encode(), hashlib.sha256).digest()
    return hashlib.sha256(salt + f"{ip}|{ua}".encode()).hexdigest()[:20]


def device_of(ua: str) -> str:
    u = ua or ""
    if re.search(r"iPad|Tablet|Nexus 7|Nexus 10|SM-T", u):
        return "tablet"
    if re.search(r"Mobi|Android|iPhone|iPod", u):
        return "mobile"
    return "desktop"


def is_bot(ua: str) -> bool:
    return not ua or bool(_BOT.search(ua))


def clean_event(b: dict) -> dict | None:
    """The row to store, or None (a bot, or nothing usable). b: what the website sent."""
    from . import signup_sources as _ss
    ua = _clean(b.get("ua"), 400)
    if is_bot(ua):
        return None
    kind = b.get("kind") if b.get("kind") in ("view", "download") else None
    path = _clean(b.get("path"), 200)
    if not kind or not path.startswith("/") or path.startswith(("/api/", "/_next/")):
        return None
    ref = _ss._host(_clean(b.get("ref"), 200))
    us, um, uc = _clean(b.get("s"), 80), _clean(b.get("m"), 80), _clean(b.get("c"), 120)
    cc = _clean(b.get("country"), 2).upper()
    vid = _clean(b.get("vid"), 64)
    return {"kind": kind, "path": path, "referrer": ref, "source": _ss.classify(ref, us), "utm_source": us,
            "utm_medium": um, "utm_campaign": uc, "country": cc if _CC.match(cc) else "",
            "region": _clean(b.get("region"), 80), "city": _clean(b.get("city"), 80), "device": device_of(ua),
            "platform": _clean(b.get("platform"), 12).lower() if kind == "download" else "",
            "visitor": daily_visitor(_clean(b.get("ip"), 64), ua), "vid": vid if _VID.match(vid) else ""}


def record(con, ev: dict) -> None:
    con.run("""insert into kryex.site_events (kind, path, referrer, source, utm_source, utm_medium, utm_campaign,
                                              country, region, city, device, platform, visitor, vid)
               values (:kind, :path, :referrer, :source, :utm_source, :utm_medium, :utm_campaign,
                       :country, :region, :city, :device, :platform, :visitor, :vid)""", **ev)


def ingest(db, body: dict) -> dict:
    """POST /v1/edge/visit after the key check. Never raises; drops an event rather than queueing behind Kryex Code."""
    ev = clean_event(body or {})
    if ev is None:
        return {"ok": True, "skipped": "filtered"}
    if not _SLOTS.acquire(timeout=0.2):
        return {"ok": True, "skipped": "busy"}
    try:
        with db() as con:
            record(con, ev)
        return {"ok": True}
    except Exception as e:
        log.info("site visit not recorded: %s", e.__class__.__name__)
        return {"ok": True, "skipped": "error"}
    finally:
        _SLOTS.release()


# ── reading (the console) ────────────────────────────────────────────────────────────────────────────────────────
def _where(f: dict) -> tuple[str, dict]:
    """SQL for the filters: range (or from/to ISO dates), country, source, page (contains), kind."""
    parts, p = [], {}
    if f.get("from"):
        parts.append("e.ts >= cast(:fr as timestamptz)"); p["fr"] = f["from"]
    else:
        parts.append("e.ts > now() - make_interval(hours => :h)"); p["h"] = RANGES.get(f.get("range") or "24h", 24)
    if f.get("to"):
        parts.append("e.ts < cast(:to as timestamptz) + interval '1 day'"); p["to"] = f["to"]
    if f.get("country"):
        parts.append("e.country = :cc"); p["cc"] = f["country"].upper()[:2]
    if f.get("source"):
        parts.append(f"{_SRC} = :src"); p["src"] = f["source"][:120]
    if f.get("page"):
        parts.append("e.path ilike :pg"); p["pg"] = "%" + f["page"].replace("%", "").replace("_", "\\_")[:100] + "%"
    if f.get("kind") in ("view", "download"):
        parts.append("e.kind = :kind"); p["kind"] = f["kind"]
    return " and ".join(parts), p


_VKEY = "coalesce(nullif(e.vid, ''), e.visitor)"
# A source is a known name (google, chatgpt, reddit, ...) -- or, for any site we don't know yet, that site's own domain,
# so a new site sending visitors shows up as its own row instead of disappearing into "Other".
def _src_expr(t: str) -> str:
    # A site we don't know yet shows as its own domain; a campaign tag we don't know (utm_source=..., no referring
    # site) shows as the tag itself, lowercased so "Newsletter" and "newsletter" are one row. Never "Other" when
    # there is anything better to show.
    return (f"(case when {t}.source = 'other' and {t}.referrer <> '' then {t}.referrer"
            f" when {t}.source = 'other' and btrim({t}.utm_source) <> ''"
            f" and lower(btrim({t}.utm_source)) not in ('direct', 'other', 'unknown')"
            f" then left(lower(btrim({t}.utm_source)), 80) else {t}.source end)")


_SRC = _src_expr("e")
_SU_SRC = _src_expr("s")


def label_of(key: str) -> str:
    from . import signup_sources as _ss
    return _ss.LABELS.get(key, key)


def _accounts(con, vids: list) -> dict:
    """{vid: email} for visitors who signed up (signup_sources.visitor)."""
    vids = [v for v in set(vids) if v]
    if not vids:
        return {}
    try:
        rows = con.run("""select s.visitor, u.email from kryex.signup_sources s join auth.users u on u.id = s.user_id
                           where s.visitor = any(:v)""", v=vids)
    except Exception:
        return {}
    return {r[0]: r[1] for r in rows}


def report(con, f: dict) -> dict:
    from . import signup_sources as _ss
    w, p = _where(f)
    tot = con.run(f"""select count(*) filter (where e.kind = 'view'), count(distinct {_VKEY}) filter (where e.kind = 'view'),
                             count(*) filter (where e.kind = 'download'), count(distinct {_VKEY}) filter (where e.kind = 'download'),
                             count(distinct e.vid) filter (where e.vid <> '' and e.vid in (select visitor from kryex.signup_sources where visitor <> ''))
                        from kryex.site_events e where {w}""", **p)[0]
    views, visitors, downloads, downloaders, converted = [int(x or 0) for x in tot]
    # sign-ups in the same range (account creations), and which source they came from (signup_sources)
    sw = "u.created_at > now() - make_interval(hours => :h)" if "h" in p else "u.created_at >= cast(:fr as timestamptz)"
    sp = {"h": p["h"]} if "h" in p else {"fr": p["fr"]}
    if f.get("to"):
        sw += " and u.created_at < cast(:to as timestamptz) + interval '1 day'"; sp["to"] = p["to"]
    signups = int(con.run(f"select count(*) from auth.users u where u.deleted_at is null and {sw}", **sp)[0][0] or 0)
    try:
        su_src = dict(con.run(f"""select {_SU_SRC}, count(*) from kryex.signup_sources s join auth.users u on u.id = s.user_id
                                   where {sw} group by 1""", **sp))
    except Exception:
        su_src = {}
    # "first time here": the visitor's first event ever falls inside the range (a cookie-less visitor's key changes
    # daily, so for them this means first time that day).
    start = "now() - make_interval(hours => :h)" if "h" in p else "cast(:fr as timestamptz)"
    src_rows = con.run(f"""with firsts as (select coalesce(nullif(vid, ''), visitor) as k, min(ts) as first_ts
                                             from kryex.site_events group by 1)
                           select {_SRC}, count(*), count(distinct {_VKEY}),
                                  count(distinct {_VKEY}) filter (where f.first_ts >= {start})
                             from kryex.site_events e join firsts f on f.k = {_VKEY}
                            where {w} and e.kind = 'view' group by 1 order by 2 desc""", **p)
    total_views = sum(int(r[1]) for r in src_rows) or 1
    sources = [{"source": s, "label": label_of(s), "known": s in _ss.LABELS, "visits": int(n), "visitors": int(v), "new_visitors": int(nv),
                "share": round(100 * int(n) / total_views, 1), "signups": int(su_src.get(s, 0)),
                "conversion": round(100 * int(su_src.get(s, 0)) / int(v), 1) if int(v) else 0.0}
               for s, n, v, nv in src_rows]
    ai = [dict(x, landed=[]) for x in sources if x["source"] in AI_SOURCES]
    for a in ai:
        a["landed"] = [[pth, int(n)] for pth, n in con.run(
            f"""select e.path, count(*) from kryex.site_events e where {w} and e.kind = 'view' and e.source = :ais
                group by 1 order by 2 desc limit 5""", ais=a["source"], **p)]
    countries = [{"country": cc, "name": country_name(cc) or "Unknown", "visits": int(n), "visitors": int(v),
                  "downloads": int(d)}
                 for cc, n, v, d in con.run(
                     f"""select e.country, count(*) filter (where e.kind = 'view'), count(distinct {_VKEY}),
                                count(*) filter (where e.kind = 'download')
                           from kryex.site_events e where {w} group by 1 order by 3 desc limit 60""", **p)]
    pages = [{"path": pth, "views": int(n), "visitors": int(v)} for pth, n, v in con.run(
        f"""select e.path, count(*), count(distinct {_VKEY}) from kryex.site_events e
             where {w} and e.kind = 'view' group by 1 order by 2 desc limit 30""", **p)]
    dls = [{"platform": pl or "unknown", "country": cc, "name": country_name(cc) or "Unknown", "downloads": int(n)}
           for pl, cc, n in con.run(f"""select e.platform, e.country, count(*) from kryex.site_events e
                                         where {w} and e.kind = 'download' group by 1, 2 order by 3 desc limit 60""", **p)]
    devices = dict(con.run(f"""select e.device, count(distinct {_VKEY}) from kryex.site_events e
                                where {w} and e.kind = 'view' group by 1""", **p))
    per_day = [[d.isoformat() if hasattr(d, "isoformat") else str(d), int(v), int(n), int(dl)] for d, v, n, dl in con.run(
        f"""select date_trunc('day', e.ts)::date, count(distinct {_VKEY}) filter (where e.kind = 'view'),
                   count(*) filter (where e.kind = 'view'), count(*) filter (where e.kind = 'download')
              from kryex.site_events e where {w} group by 1 order by 1""", **p)]
    recent_rows = con.run(f"""select e.ts, e.kind, e.path, {_SRC}, e.country, e.city, e.device, e.platform, e.vid, e.visitor
                                from kryex.site_events e where {w} order by e.ts desc limit 100""", **p)
    acc = _accounts(con, [r[8] for r in recent_rows])
    recent = [{"ts": ts.isoformat(), "kind": k, "path": pth, "source": s, "label": label_of(s), "country": cc,
               "name": country_name(cc), "city": city, "device": dev, "platform": pl,
               "visitor": (vid or vis)[:8], "account": acc.get(vid, "")}
              for ts, k, pth, s, cc, city, dev, pl, vid, vis in recent_rows]
    filters = {"countries": [[cc, country_name(cc)] for (cc,) in con.run(
                   "select distinct country from kryex.site_events where country <> '' order by 1")],
               "sources": [[s, label_of(s)] for (s,) in con.run(
                   f"select distinct {_SRC} from kryex.site_events e order by 1")]}
    return {"totals": {"views": views, "visitors": visitors, "downloads": downloads, "downloaders": downloaders,
                       "signups": signups, "converted_visitors": converted,
                       "conversion": round(100 * signups / visitors, 1) if visitors else 0.0},
            "sources": sources, "ai": ai, "countries": countries, "pages": pages, "downloads": dls,
            "devices": devices, "per_day": per_day, "recent": recent, "filter_options": filters}


def live(con, f: dict | None = None) -> dict:
    """Who's on kryexlabs.com now: visitors with a page view in the last 5 minutes, their latest page; countries now."""
    from . import signup_sources as _ss
    rows = con.run(f"""select distinct on ({_VKEY}) {_VKEY}, e.ts, e.path, {_SRC}, e.country, e.city, e.device, e.vid
                        from kryex.site_events e
                       where e.ts > now() - make_interval(secs => :s) and e.kind = 'view'
                       order by {_VKEY}, e.ts desc""", s=LIVE_S)
    acc = _accounts(con, [r[7] for r in rows])
    people = sorted([{"visitor": k[:8], "last_seen": ts.isoformat(), "path": pth, "source": s, "label": label_of(s),
                      "country": cc, "name": country_name(cc) or "Unknown", "city": city, "device": dev,
                      "account": acc.get(vid, "")}
                     for k, ts, pth, s, cc, city, dev, vid in rows], key=lambda x: x["last_seen"], reverse=True)
    by_country, by_page = {}, {}
    for x in people:
        by_country[x["name"]] = by_country.get(x["name"], 0) + 1
        by_page[x["path"]] = by_page.get(x["path"], 0) + 1
    return {"now": len(people), "people": people[:100],
            "countries": sorted(by_country.items(), key=lambda kv: -kv[1]),
            "pages": sorted(by_page.items(), key=lambda kv: -kv[1])[:20], "window_s": LIVE_S}
