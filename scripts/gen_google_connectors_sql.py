"""Generates migrations/069_google_connectors.sql from app/google_mcp.py (tool lists + risk levels), so the catalog
can't drift from the server code. Run: python scripts/gen_google_connectors_sql.py"""
import base64, json, os, sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
os.environ.setdefault("KRYEX_SKIP_DB", "1")
import importlib.util
spec = importlib.util.spec_from_file_location("google_mcp", os.path.join(ROOT, "app", "google_mcp.py"))
gm = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gm)

BASE = "https://auth.kryexlabs.com/mcp/google"
G = "https://www.googleapis.com/auth/"
REVIEW = ("Google is still reviewing Kryex's app. When you connect, Google shows \"Google hasn't verified this app\": "
          "click Advanced, then Go to Kryex (kryexlabs.com), then Allow. Kryex asks only for what this connector needs, "
          "acts as your own Google account, and keeps nothing it reads. Disconnect any time in Settings → Connectors.")


def svg(s: str) -> str:
    return "data:image/svg+xml;base64," + base64.b64encode(s.strip().encode()).decode()


LOGOS = {
    "gmail": svg('''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><path fill="#4285F4" d="M6 40h7V22L4 15v22c0 1.7 1.3 3 2 3z"/><path fill="#34A853" d="M35 40h7c1.1 0 2-1.3 2-3V15l-9 7z"/><path fill="#FBBC04" d="M35 9v13l9-7v-3c0-3.7-4.2-5.8-7.2-3.6z"/><path fill="#EA4335" d="M13 22V9l11 8.3L35 9v13l-11 8.3z"/><path fill="#C5221F" d="M4 12v3l9 7V9l-1.8-1.4C8.2 5.4 4 7.6 4 12z"/></svg>'''),
    "drive": svg('''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><path fill="#0066DA" d="m7.1 38 2 3.5c.4.7 1 1.3 1.7 1.7l7.2-12.4H3.6c0 .8.2 1.6.6 2.3z"/><path fill="#00AC47" d="M24 17.4 16.8 5c-.7.4-1.3 1-1.7 1.7L4.2 25.5c-.4.7-.6 1.5-.6 2.3h14.4z"/><path fill="#EA4335" d="M37.2 43.2c.7-.4 1.3-1 1.7-1.7l.8-1.4 4-6.9c.4-.7.6-1.5.6-2.3H29.9l3.1 6.1z"/><path fill="#00832D" d="M24 17.4 31.2 5c-.7-.4-1.5-.6-2.4-.6H19.2c-.8 0-1.7.2-2.4.6z"/><path fill="#2684FC" d="M29.9 30.8H18l-7.2 12.4c.7.4 1.5.6 2.4.6h21.6c.8 0 1.7-.2 2.4-.6z"/><path fill="#FFBA00" d="M37.1 18.2 30.6 6.7c-.4-.7-1-1.3-1.7-1.7l-7.2 12.4 8.2 13.4h14.4c0-.8-.2-1.6-.6-2.3z"/></svg>'''),
    "calendar": svg('''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><rect x="6" y="6" width="36" height="36" rx="5" fill="#fff" stroke="#4285F4" stroke-width="3"/><path fill="#4285F4" d="M6 11a5 5 0 0 1 5-5h26a5 5 0 0 1 5 5v5H6z"/><text x="24" y="36" font-family="Arial,Helvetica,sans-serif" font-size="17" font-weight="700" fill="#1A73E8" text-anchor="middle">31</text></svg>'''),
    "contacts": svg('''<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 48 48"><circle cx="24" cy="24" r="20" fill="#1A73E8"/><circle cx="24" cy="19" r="7" fill="#fff"/><path fill="#fff" d="M11.5 35c2.3-5 7-7.5 12.5-7.5S34.2 30 36.5 35a18 18 0 0 1-25 0z"/></svg>'''),
}

CONNECTORS = [
    ("gmail", "Gmail", "gmail", "Search, read, draft and send email from your Gmail",
     "Let Kryex work with your Gmail as you: search with Gmail's own syntax, read emails and whole conversations, "
     "draft replies, organize with labels, and send when you ask. Sending and moving mail to Trash always ask you first.",
     f"openid email {G}gmail.modify"),
    ("google-drive", "Google Drive", "drive", "Find, read and create files, Docs, Sheets and Slides",
     "Let Kryex work with your Google Drive as you: find files across My Drive and shared drives, read Docs, Sheets "
     "and Slides, create and edit Docs and Sheets, build Slides decks, and organize folders. Sharing and moving to Trash "
     "always ask you first.",
     f"openid email {G}drive {G}documents {G}spreadsheets {G}presentations"),
    ("google-calendar", "Google Calendar", "calendar", "See your schedule, find free time and plan meetings",
     "Let Kryex work with your Google Calendar as you: see what's coming up, find free time across calendars, and "
     "create or change events (with a Google Meet link if you like). Invitations go out only when you say so; deleting "
     "an event always asks you first.",
     f"openid email {G}calendar"),
    ("google-contacts", "Google Contacts", "contacts", "Look up people in your Google Contacts",
     "Let Kryex look up people in your Google Contacts (names, emails, phone numbers, companies), for example to find "
     "the right address before drafting an email. Read-only.",
     f"openid email {G}contacts.readonly"),
]

def q(s: str) -> str:
    """Dollar-quoted literal: semicolons, quotes and '--' inside (logos, JSON, prose) can't break any migration runner."""
    assert "$kx$" not in s
    return "$kx$" + s + "$kx$"
rows = []
for slug, name, product, tagline, desc, scopes in CONNECTORS:
    tools = json.dumps(gm.catalog_tools(product), ensure_ascii=False)
    rows.append(f"""insert into kryex.connector_catalog
    (slug, name, tagline, description, provider, endpoint, transport, scopes, category, made_by, made_by_url,
     docs_url, support_url, privacy_url, status, tools, tools_updated_at, created_by, logo, auth_kind, user_help)
values ({q(slug)}, {q(name)}, {q(tagline)}, {q(desc + chr(10) + chr(10) + REVIEW)}, 'google', {q(f"{BASE}/{product}")}, 'http',
        {q(scopes)}, 'Google Workspace', 'Kryex Labs', 'https://www.kryexlabs.com',
        'https://www.kryexlabs.com/docs', 'mailto:support@kryexlabs.com', 'https://www.kryexlabs.com/privacy', 'published',
        cast({q(tools)} as jsonb), now(), 'migration 069', {q(LOGOS[product])}, 'provider', {q(REVIEW)})
on conflict (slug) do update set
    name = excluded.name, tagline = excluded.tagline, description = excluded.description, provider = excluded.provider,
    endpoint = excluded.endpoint, scopes = excluded.scopes, category = excluded.category, made_by = excluded.made_by,
    made_by_url = excluded.made_by_url, privacy_url = excluded.privacy_url, tools = excluded.tools,
    tools_updated_at = now(), logo = excluded.logo, auth_kind = excluded.auth_kind, user_help = excluded.user_help,
    updated_at = now();
""")

header = """-- 069: Google connectors -- Gmail, Google Drive (Docs, Sheets, Slides), Google Calendar, Google Contacts.
--
-- Personal connectors (migration 031): each person connects their own Google account in Kryex Code > Settings >
-- Connectors and every call runs as them. The MCP servers are Kryex's own (app/google_mcp.py, /mcp/google/*); the
-- OAuth app is the Kryex sign-in app in the "Kryex" Google Cloud project (oauth_broker.signin_app_creds), so nothing
-- is stored here but the catalog. Separate connectors, separate scopes: connecting Drive never grants Gmail.
-- Tool lists (with each tool's risk level) are generated from app/google_mcp.py by
-- scripts/gen_google_connectors_sql.py; re-run it when tools change. Idempotent (upsert by slug).
"""
out = os.path.join(ROOT, "migrations", "069_google_connectors.sql")
open(out, "w", encoding="utf-8", newline="\n").write(header + "\n" + "\n".join(rows))
print("wrote", out, sum(len(gm.TOOLS[p]) for p in gm.TOOLS), "tools")
