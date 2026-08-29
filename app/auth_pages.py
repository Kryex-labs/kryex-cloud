"""
Branded auth surfaces + OAuth (Google/Microsoft) loopback relay.

Why these exist:
  • Supabase's confirmation email link redirects the browser to whatever
    `emailRedirectTo` we pass at signup. Without this module it fell back to
    Supabase's default (a bare localhost:3000) — this module gives it a real,
    branded, KryexLabs-styled destination: GET /auth/verified.
  • OAuth (Google/Microsoft) with a desktop app can't receive a browser
    redirect directly — VS isn't a web server, and running a local listener
    just to catch one redirect is unnecessary here since the extension
    backend can poll instead. Flow (no listener, no port, reuses the
    extension's existing "open URL in system browser" plumbing verbatim):
        1. extension backend -> POST /auth/oauth/init {provider}
           -> {authorize_url, state}  (state generated + stored here)
        2. extension opens `authorize_url` in the SYSTEM browser (same
           mechanism it already uses for any external link)
        3. -> provider consent -> Supabase redirects back to
           GET /auth/oauth/callback with the session in the URL FRAGMENT
           (implicit flow — fragments never reach a server, so this route
           is a tiny page whose JS reads location.hash and POSTs it here)
        4. POST /auth/oauth/complete stores the session server-side keyed by
           the single-use `state`, then sends the browser to /auth/verified
        5. meanwhile the extension backend polls GET /auth/oauth/poll every
           few seconds; the moment tokens appear it collects them (deleted
           immediately after — single use) and proceeds exactly like the
           password flow (license exchange, model sync)
  • `_oauth_store` is an in-memory dict — correct for a single pilot
    instance; the TODO at the bottom is the multi-instance fix (Redis),
    matching the existing note on quota_counters for the same reason.
"""
import html
import os
import secrets
import time

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel

from .main import SUPABASE_URL, ANON_KEY

router = APIRouter()

KRYEX_CLOUD_URL = os.environ.get("KRYEX_CLOUD_URL", "https://kryex-cloud-production-3f99.up.railway.app").rstrip("/")

# provider -> Supabase OAuth provider name. Actually usable only once the
# provider is configured in the Supabase dashboard (Auth -> Providers) with
# real Google/Microsoft OAuth client credentials — see docs/OAUTH_SETUP.md.
_PROVIDERS = {
    "google":    {"supabase": "google",  "label": "Google"},
    "microsoft": {"supabase": "azure",   "label": "Microsoft"},
}

def _provider_enabled(key: str) -> bool:
    return os.environ.get(f"OAUTH_{key.upper()}_ENABLED", "false").lower() == "true"


# state -> {"created": ts} while waiting for the browser, then
# -> {"tokens": {...}, "created": ts} once /complete lands, until /poll
# consumes it once. TTL keeps this from growing unbounded.
_oauth_store: dict[str, dict] = {}
_OAUTH_TTL = 600  # 10 minutes — plenty for a consent screen, small enough to bound memory


def _gc_oauth_store() -> None:
    now = time.time()
    dead = [k for k, v in _oauth_store.items() if now - v.get("created", 0) > _OAUTH_TTL]
    for k in dead:
        _oauth_store.pop(k, None)


# Publicly hosted already (kryex-admin's own favicon/login-page asset) --
# reused here rather than uploaded again, same as every branded email this
# codebase sends (see admin_api.py's LOGO_URL note).
_LOGO_URL = "https://kryex-admin.vercel.app/KL_fevicon_logo.png"


# ── Brand shell ───────────────────────────────────────────────────────────────
def _page(title: str, body: str, accent: str = "#1A6FFF") -> str:
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{html.escape(title)} — Kryex</title>
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{
    min-height:100vh; display:flex; align-items:center; justify-content:center;
    background:radial-gradient(120% 90% at 50% -10%, #14141a 0%, #0A0A0C 55%);
    font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Arial,sans-serif;
    padding:24px;
  }}
  .card {{
    width:100%; max-width:440px; background:#111114; border:1px solid rgba(255,255,255,0.08);
    border-radius:18px; overflow:hidden; box-shadow:0 24px 70px rgba(0,0,0,0.55);
    animation:cardIn .45s cubic-bezier(.16,1,.3,1);
  }}
  @keyframes cardIn {{ from {{ opacity:0; transform:translateY(10px) scale(.98); }} to {{ opacity:1; transform:none; }} }}
  .bar {{ height:3px; background:linear-gradient(90deg,{accent},#0A2460); }}
  .head {{ padding:40px 40px 22px; text-align:center; }}
  .logo {{
    width:52px; height:52px; border-radius:14px; margin:0 auto 20px;
    background:#1A1A20; display:flex; align-items:center; justify-content:center;
    box-shadow:0 0 0 1px rgba(255,255,255,0.06), 0 8px 20px rgba(0,0,0,0.35);
  }}
  .logo img {{ width:30px; height:30px; object-fit:contain; }}
  .status-icon {{
    width:56px; height:56px; border-radius:50%; margin:2px auto 22px;
    display:flex; align-items:center; justify-content:center;
    animation:iconIn .5s cubic-bezier(.16,1,.3,1) .15s both;
  }}
  @keyframes iconIn {{ from {{ opacity:0; transform:scale(.6); }} to {{ opacity:1; transform:none; }} }}
  .status-icon.ok {{ background:rgba(52,197,127,0.12); }}
  .status-icon.err {{ background:rgba(255,123,114,0.12); }}
  .body {{ padding:4px 40px 40px; text-align:center; }}
  h1 {{ font-size:22px; font-weight:700; color:#F5F5F7; margin-bottom:10px; letter-spacing:-0.01em; }}
  p {{ font-size:14px; color:#9A9AA5; line-height:1.6; margin-bottom:6px; }}
  .pill {{
    display:inline-flex; align-items:center; gap:8px; margin-top:20px; padding:10px 18px;
    border-radius:999px; background:rgba(52,197,127,0.1); color:#34C57F; font-size:13px; font-weight:600;
  }}
  .pill.err {{ background:rgba(255,123,114,0.1); color:#ff7b72; }}
  .foot {{ padding:18px 40px; border-top:1px solid rgba(255,255,255,0.06); text-align:center; }}
  .foot span {{ font-size:11px; color:#5A5A66; }}
  /* Genuinely in-progress states ONLY (e.g. the OAuth relay page, which is
     actively finishing an async step before redirecting) -- never a
     finished state like "verified" or "error", where spinning forever
     falsely implies work is still happening. */
  .spinner {{
    width:16px; height:16px; border-radius:50%; border:2px solid rgba(52,197,127,0.25);
    border-top-color:#34C57F; animation:spin 0.8s linear infinite; display:inline-block;
  }}
  @keyframes spin {{ to {{ transform:rotate(360deg); }} }}
</style>
</head>
<body>
  <div class="card">
    <div class="bar"></div>
    <div class="head"><div class="logo"><img src="{_LOGO_URL}" alt="Kryex" /></div></div>
    <div class="body">{body}</div>
    <div class="foot"><span>Kryex Labs &copy; 2026</span></div>
  </div>
</body>
</html>"""


_CHECK_ICON = """<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#34C57F"
  stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 12.5 9.5 18 20 6"/></svg>"""

_CROSS_ICON = """<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#ff7b72"
  stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg>"""


@router.get("/auth/verified", response_class=HTMLResponse)
def auth_verified(oauth: str = Query(default="")):
    is_oauth = oauth == "1"
    body = f"""
      <div class="status-icon ok">{_CHECK_ICON}</div>
      <h1>{"You're signed in" if is_oauth else "Email verified"}</h1>
      <p>{"Kryex finished signing you in — return to the app, you're all set."
          if is_oauth else
          "Your account is confirmed. Return to Kryex — it signs you in automatically, no extra steps."}</p>
      <div class="pill">You can close this tab</div>
    """
    return HTMLResponse(_page("Verified", body))


@router.get("/auth/error", response_class=HTMLResponse)
def auth_error(reason: str = Query(default="Something went wrong")):
    body = f"""
      <div class="status-icon err">{_CROSS_ICON}</div>
      <h1>Couldn't complete sign-in</h1>
      <p>{html.escape(reason)}</p>
      <p style="margin-top:14px;">Go back to Kryex and try again — if this keeps happening, contact support@kryexlabs.com.</p>
    """
    return HTMLResponse(_page("Error", body, accent="#ff7b72"))


# ── OAuth loopback relay ───────────────────────────────────────────────────────
@router.get("/auth/providers")
def auth_providers():
    return {"providers": [{"id": k, "label": v["label"], "enabled": _provider_enabled(k)}
                          for k, v in _PROVIDERS.items()]}


class OAuthInitBody(BaseModel):
    provider: str


@router.post("/auth/oauth/init")
def oauth_init(body: OAuthInitBody):
    _gc_oauth_store()
    provider = body.provider
    if provider not in _PROVIDERS:
        raise HTTPException(422, "Unknown provider")
    if not _provider_enabled(provider):
        raise HTTPException(409, f"{_PROVIDERS[provider]['label']} sign-in isn't enabled yet")

    state = secrets.token_urlsafe(24)
    _oauth_store[state] = {"created": time.time()}
    # Kryex's own `state` rides inside `redirect_to` as a query param —
    # Supabase preserves redirect_to verbatim, so it comes back on the
    # callback URL even though the session itself lands in the fragment.
    authorize_url = (
        f"{SUPABASE_URL}/auth/v1/authorize"
        f"?provider={_PROVIDERS[provider]['supabase']}"
        f"&redirect_to={KRYEX_CLOUD_URL}/auth/oauth/callback%3Fstate={state}"
    )
    return {"ok": True, "authorize_url": authorize_url, "state": state}


@router.get("/auth/oauth/callback", response_class=HTMLResponse)
def oauth_callback(state: str = Query(default="")):
    """Supabase lands the browser here with the session in the URL FRAGMENT
    (implicit flow) — invisible to this handler. This page's JS reads the
    fragment and posts it to /auth/oauth/complete."""
    safe_state = html.escape(state)
    body = f"""
      <h1>Finishing sign-in&hellip;</h1>
      <p>One moment.</p>
      <div class="pill" id="status"><span class="spinner"></span> Completing</div>
      <script>
        (function() {{
          var hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
          var access_token = hash.get('access_token');
          var refresh_token = hash.get('refresh_token');
          var expires_in = hash.get('expires_in');
          var err = hash.get('error_description') || hash.get('error');
          var statusEl = document.getElementById('status');
          if (err || !access_token) {{
            window.location = '{KRYEX_CLOUD_URL}/auth/error?reason=' + encodeURIComponent(err || 'No session returned');
            return;
          }}
          fetch('{KRYEX_CLOUD_URL}/auth/oauth/complete', {{
            method: 'POST', headers: {{'Content-Type':'application/json'}},
            body: JSON.stringify({{
              state: '{safe_state}', access_token: access_token,
              refresh_token: refresh_token, expires_in: expires_in
            }})
          }}).then(function(r) {{ return r.json(); }}).then(function(d) {{
            if (d.ok) {{ window.location = '{KRYEX_CLOUD_URL}/auth/verified?oauth=1'; }}
            else {{ window.location = '{KRYEX_CLOUD_URL}/auth/error?reason=' + encodeURIComponent(d.error || 'Relay failed'); }}
          }}).catch(function(e) {{
            window.location = '{KRYEX_CLOUD_URL}/auth/error?reason=' + encodeURIComponent(String(e));
          }});
        }})();
      </script>
    """
    return HTMLResponse(_page("Signing in", body))


@router.post("/auth/oauth/complete")
async def oauth_complete(request: Request):
    _gc_oauth_store()
    body = await request.json()
    state = body.get("state", "")
    entry = _oauth_store.get(state)
    if not entry:
        return {"ok": False, "error": "Sign-in session expired — try again"}
    entry["tokens"] = {
        "access_token": body.get("access_token", ""),
        "refresh_token": body.get("refresh_token", ""),
        "expires_in": int(body.get("expires_in") or 3600),
    }
    return {"ok": True}


@router.get("/auth/oauth/poll")
def oauth_poll(state: str):
    """Single-use: the local extension backend calls this once to collect
    the session, then it's gone — nothing sensitive lingers server-side."""
    entry = _oauth_store.pop(state, None)
    if not entry or "tokens" not in entry:
        return {"ok": False, "error": "Not ready yet"}
    return {"ok": True, **entry["tokens"]}
