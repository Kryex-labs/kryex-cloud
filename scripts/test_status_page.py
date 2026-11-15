"""End-to-end test for the status page (app/status_page.py + migrations/080_status_page.sql) against a REAL Postgres.

    docker run -d --name kryex-statustest -e POSTGRES_PASSWORD=test -e POSTGRES_DB=kx -p 55433:5432 postgres:16-alpine
    python scripts/test_status_page.py            # STATUS_TEST_DB=postgres://postgres:test@127.0.0.1:55433/kx

Never touches the production database: it refuses any host other than localhost. Mail is captured, not sent
(notify.send_async is replaced), staff auth is the platform token header, and the parts of app.main this module
uses (db, SUPABASE_URL, ANON_KEY) are stand-ins.
"""
import contextlib
import os
import sys
import types
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse, parse_qs

import pg8000.native

ROOT = Path(__file__).resolve().parent.parent
DSN = urlparse(os.environ.get("STATUS_TEST_DB", "postgres://postgres:test@127.0.0.1:55433/kx"))
assert DSN.hostname in ("127.0.0.1", "localhost"), "test database must be local"


def connect():
    return pg8000.native.Connection(DSN.username, password=DSN.password, host=DSN.hostname, port=DSN.port,
                                    database=DSN.path.lstrip("/"))


# ── a fresh schema with what 080 and the module need ─────────────────────────
con = connect()
con.run("drop schema if exists kryex cascade")
con.run("create schema kryex")
for role in ("anon", "authenticated"):
    if not con.run("select 1 from pg_roles where rolname = :r", r=role):
        con.run(f"create role {role}")
con.run((ROOT / "migrations" / "039_model_incidents.sql").read_text(encoding="utf-8"))
sql = (ROOT / "migrations" / "080_status_page.sql").read_text(encoding="utf-8")
con.run(sql)
con.run(sql)                                         # idempotent: a second run must be a no-op
assert con.run("select count(*) from kryex.status_components")[0][0] == 6
con.close()


# ── stand-ins for the parts of the app this module imports ───────────────────
@contextlib.contextmanager
def db():
    c = connect()
    try:
        yield c
    finally:
        c.close()


sys.path.insert(0, str(ROOT))
pkg = types.ModuleType("app")
pkg.__path__ = [str(ROOT / "app")]
sys.modules["app"] = pkg
main = types.ModuleType("app.main")
main.db, main.SUPABASE_URL, main.ANON_KEY = db, "http://127.0.0.1:9", "anon"
sys.modules["app.main"] = main

from fastapi import FastAPI, Header, HTTPException  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

plat = types.ModuleType("app.platform_api")


def platform_admin_auth(x_platform_token: str = Header(None)):
    if x_platform_token != "staff-token":
        raise HTTPException(401, "Bad platform-admin credentials")
    return {"email": "founder@kryexlabs.com"}


plat.platform_admin_auth = platform_admin_auth
sys.modules["app.platform_api"] = plat
SENT = []
notify = types.ModuleType("app.notify")
notify.send_async = lambda kind, to, data, ref="": SENT.append((kind, to, data, ref))
sys.modules["app.notify"] = notify
cip = types.ModuleType("app.client_ip")
cip.client_ip = lambda request: "203.0.113.7"
sys.modules["app.client_ip"] = cip
rel = types.ModuleType("app.releases")
rel.latest_desktop = lambda: {"version": "0.2.41"}
sys.modules["app.releases"] = rel

from app import status_page as sp  # noqa: E402

app = FastAPI()
app.include_router(sp.router)
app.include_router(sp.platform_router)
c = TestClient(app, follow_redirects=False)
STAFF = {"X-Platform-Token": "staff-token"}
results = []


def check(name, cond, detail=""):
    results.append((name, bool(cond)))
    print(("PASS " if cond else "FAIL ") + name + (f"  [{detail}]" if detail and not cond else ""))


# 1. public status, empty
r = c.get("/v1/status").json()
check("public: 5 visible components (web hidden)", [x["id"] for x in r["components"]] == ["website", "desktop", "accounts", "models", "admin"])
check("public: all operational with no data", r["overall"]["state"] == "operational" and r["overall"]["label"] == "All systems operational")
check("public: 90 days per component, no-data days", len(r["components"][0]["days"]) == 90 and r["components"][0]["days"][0]["level"] == "none")
check("public: no model names anywhere", "claude" not in str(r).lower() and "sonnet" not in str(r).lower())

# 2. probe: website/admin fetched for real, accounts fails (auth stand-in unreachable), desktop ok, models ok
sp._fetch_ok = lambda url: (True, 42, "")
print("tick:", sp.tick())
sp.tick()                                              # second failure for accounts -> major outage
sp._bust()
r = c.get("/v1/status").json()
st = {x["id"]: x for x in r["components"]}
check("probe: accounts fails twice -> major outage", st["accounts"]["state"] == "major_outage", st["accounts"]["state"])
check("probe: website operational, uptime 100", st["website"]["state"] == "operational" and st["website"]["uptime"] == 100.0, st["website"])
check("probe: last check time is public (checked_at)", bool(st["website"]["checked_at"]))
check("probe: today's bar for accounts is red", st["accounts"]["days"][-1]["level"] == "major_outage")
check("overall: major outage headline", r["overall"]["label"] == "Major outage")
with db() as con:
    con.run("insert into kryex.model_incidents (model_key, kind, title) values ('kryex/x', 'unavailable', 'down')")
sp.tick()
sp._bust()
st = {x["id"]: x for x in c.get("/v1/status").json()["components"]}
check("probe: open 'unavailable' model incident -> models degraded", st["models"]["state"] == "degraded", st["models"]["state"])
with db() as con:
    con.run("update kryex.model_incidents set status = 'resolved'")
main.SUPABASE_URL = "https://example.invalid"
sp._check_accounts = lambda con: (True, 10, "")
sp.tick()
sp._bust()
st = {x["id"]: x for x in c.get("/v1/status").json()["components"]}
check("probe: recovery -> accounts operational again", st["accounts"]["state"] == "operational", st["accounts"]["state"])
check("probe: day uptime reflects 3 of 4 failures", st["accounts"]["days"][-1]["uptime"] == 25.0, st["accounts"]["days"][-1])

# 3. subscribe: validation, double opt-in, confirm, no repeat email, rate limit
check("subscribe: bad email -> 400", c.post("/v1/status/subscribe", json={"email": "nope"}).status_code == 400)
check("subscribe: ok", c.post("/v1/status/subscribe", json={"email": "Reader@Example.org"}).json() == {"ok": True})
conf = [s for s in SENT if s[0] == "status_confirm"]
check("subscribe: one confirmation email, lowercased", len(conf) == 1 and conf[0][1] == "reader@example.org")
check("subscribe: repeat within 10 min sends nothing", c.post("/v1/status/subscribe", json={"email": "reader@example.org"}).json() == {"ok": True}
      and len([s for s in SENT if s[0] == "status_confirm"]) == 1)
tok = parse_qs(urlparse(conf[0][2]["confirm_url"]).query)["token"][0]
rr = c.get(f"/v1/status/confirm?token={tok}")
check("confirm: redirects to the page", rr.status_code == 303 and rr.headers["location"].endswith("/status?subscribed=1"))
with db() as con:
    check("confirm: subscriber confirmed", con.run("select confirmed_at is not null from kryex.status_subscribers")[0][0])
check("subscribe: already confirmed -> same answer, no email", c.post("/v1/status/subscribe", json={"email": "reader@example.org"}).json() == {"ok": True}
      and len([s for s in SENT if s[0] == "status_confirm"]) == 1)
c.post("/v1/status/subscribe", json={"email": "pending@example.org"})          # 4th counted call from this IP (bad email isn't counted)
check("subscribe: 5th call still allowed", c.post("/v1/status/subscribe", json={"email": "x@example.org"}).status_code == 200)
check("subscribe: 6th call from one IP in 10 min -> 429", c.post("/v1/status/subscribe", json={"email": "y@example.org"}).status_code == 429)
os.environ["KRYEX_EDGE_KEY"] = "edge-secret"
check("subscribe: website-forwarded visitor IP (right key) has its own allowance",
      c.post("/v1/status/subscribe", json={"email": "z@example.org"},
             headers={"X-Kryex-Edge-Key": "edge-secret", "X-Kryex-Client-IP": "198.51.100.9"}).status_code == 200)
check("subscribe: forwarded IP with a wrong key is ignored (connection IP still limited)",
      c.post("/v1/status/subscribe", json={"email": "w@example.org"},
             headers={"X-Kryex-Edge-Key": "guess", "X-Kryex-Client-IP": "198.51.100.10"}).status_code == 429)

# 4. staff: auth, create incident (+notify), update to resolved (+notify), pin, delete
check("staff: no token -> 401", c.get("/platform/status").status_code == 401)
check("staff: unknown component -> 422", c.post("/platform/status/incidents", headers=STAFF, json={
    "title": "x", "body": "y", "components": ["nope"]}).status_code == 422)
started = (datetime.now(timezone.utc) - timedelta(days=2)).isoformat()
rr = c.post("/platform/status/incidents", headers=STAFF, json={
    "title": "Kryex Code 0.2.40: requests failing", "impact": "critical", "status": "investigating",
    "components": ["desktop"], "body": "Every request fails in 0.2.40. We're rolling it back.", "notify": True,
    "started_at": started}).json()
iid = rr["id"]
upd = [s for s in SENT if s[0] == "status_update"]
check("create: notified only the confirmed subscriber", rr["notified"] == 1 and len(upd) == 1 and upd[0][1] == "reader@example.org", rr)
check("create: email carries title, unsubscribe link, incident link", upd[0][2]["title"].startswith("Kryex Code 0.2.40")
      and "/v1/status/unsubscribe?token=" in upd[0][2]["unsubscribe_url"] and upd[0][2]["incident_url"].endswith(f"/status/incidents/{iid}"))
sp._bust()
r = c.get("/v1/status").json()
st = {x["id"]: x for x in r["components"]}
check("active incident -> desktop major outage + listed", st["desktop"]["state"] == "major_outage" and r["active"][0]["id"] == iid)
check("bars: the incident colours its days (2 days ago)", st["desktop"]["days"][-3]["level"] == "major_outage"
      and st["desktop"]["days"][-3]["incidents"][0]["id"] == iid, st["desktop"]["days"][-3])
check("update: wrong status for incident -> 422", c.post(f"/platform/status/incidents/{iid}/updates", headers=STAFF,
      json={"status": "completed", "body": "x"}).status_code == 422)
rr = c.post(f"/platform/status/incidents/{iid}/updates", headers=STAFF, json={
    "status": "resolved", "body": "Fixed in 0.2.41. Download the current version.", "notify": True}).json()
check("resolve: notified again with a distinct ref", rr["notified"] == 1 and len({s[3] for s in SENT if s[0] == "status_update"}) == 2)
sp._bust()
r = c.get("/v1/status").json()
st = {x["id"]: x for x in r["components"]}
check("resolved: out of active, in history with 2 updates", not r["active"] and r["history"][0]["id"] == iid
      and [u["status"] for u in r["history"][0]["updates"]] == ["resolved", "investigating"])
check("resolved: desktop operational again", st["desktop"]["state"] == "operational", st["desktop"]["state"])
d = c.get(f"/v1/status/incidents/{iid}").json()
check("incident detail: component names", d["component_names"] == ["Kryex Code desktop app"] and d["resolved_at"])
check("incident detail: 404", c.get("/v1/status/incidents/99999").status_code == 404)
check("pin: manual partial outage shows", c.patch("/platform/status/components/website", headers=STAFF,
      json={"manual_state": "partial_outage"}).status_code == 200)
sp._bust()
check("pin: visible publicly", {x["id"]: x["state"] for x in c.get("/v1/status").json()["components"]}["website"] == "partial_outage")
c.patch("/platform/status/components/website", headers=STAFF, json={"clear_manual": True})
sp._bust()
check("pin: cleared", {x["id"]: x["state"] for x in c.get("/v1/status").json()["components"]}["website"] == "operational")
mt = c.post("/platform/status/incidents", headers=STAFF, json={
    "kind": "maintenance", "title": "Database upgrade", "impact": "none", "status": "scheduled",
    "components": ["accounts"], "body": "Planned upgrade.", "scheduled_for": (datetime.now(timezone.utc) + timedelta(days=1)).isoformat()}).json()
sp._bust()
check("maintenance: listed as upcoming", c.get("/v1/status").json()["maintenance"][0]["id"] == mt["id"])
ov = c.get("/platform/status", headers=STAFF).json()
check("staff overview: counts", ov["subscribers"] == {"confirmed": 1, "pending": 3} and len(ov["incidents"]) == 2, ov["subscribers"])
check("delete: removes", c.delete(f"/platform/status/incidents/{mt['id']}", headers=STAFF).status_code == 200
      and c.get(f"/v1/status/incidents/{mt['id']}").status_code == 404)

# 5. unsubscribe
ut = parse_qs(urlparse(upd[0][2]["unsubscribe_url"]).query)["token"][0]
rr = c.get(f"/v1/status/unsubscribe?token={ut}")
with db() as con:
    gone = con.run("select count(*) from kryex.status_subscribers where email = 'reader@example.org'")[0][0] == 0
check("unsubscribe: one click deletes and redirects", rr.status_code == 303 and gone and rr.headers["location"].endswith("unsubscribed=1"))

ok = sum(1 for _, p in results if p)
print(f"\n{ok}/{len(results)} passed")
sys.exit(0 if ok == len(results) else 1)
