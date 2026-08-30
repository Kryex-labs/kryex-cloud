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
  • Pending sessions live in kryex.pending_auth_sessions (a real table, not
    an in-memory dict — a Railway redeploy mid-flow used to wipe an
    in-memory store out from under a real user; see _gc_oauth_store's
    docstring). Also backs /auth/login (browser-based sign-in/register,
    Cursor-style — see auth_login below), which reuses this SAME state ->
    poll -> complete handoff for email+password/OTP, not just OAuth.
"""
import html
import json
import os
import secrets

from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel

from .main import SUPABASE_URL, ANON_KEY, db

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


# state -> row in kryex.pending_auth_sessions while waiting for the browser,
# tokens populated once /complete lands, until /poll consumes it (deletes
# the row) once. TTL keeps this from growing unbounded.
#
# LIVE BUG, confirmed live, not a hypothetical: this used to be an in-memory
# dict with a 600s (10 min) TTL sized only for a quick OAuth consent click.
# Once /auth/login also started handling create-account-by-email (open the
# page, wait for a real inbox to deliver a code, copy it, type it), a real
# user got "Sign-in session expired" on /auth/oauth/complete even though
# their OTP had verified successfully against Supabase seconds earlier —
# two compounding causes: the 10-minute TTL was too short for real email
# lag, AND every Railway redeploy (which happens on every push — including
# the one that shipped this same flow) wipes an in-memory dict outright,
# regardless of TTL, if it lands mid-flow. A real user hit exactly that.
# Moved to this table specifically to kill the SECOND cause: a durable
# store survives a redeploy that happens to land while someone is mid
# sign-in. 30 minutes for the TTL comfortably covers real-world email lag
# + a distracted user without the table growing unbounded (rows are
# single-use and swept on every init/complete/poll call).
_OAUTH_TTL = 30 * 60


def _gc_oauth_store() -> None:
    with db() as con:
        con.run("delete from kryex.pending_auth_sessions where created_at < now() - interval '30 minutes'")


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
      <div class="pill">Return to Kryex Code — you can close this tab</div>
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


# ── Hosted login/register page ────────────────────────────────────────────────
# The desktop app no longer collects email/password/OTP itself — it just
# opens THIS page (after minting a `state` via /auth/session/init) and polls
# /auth/oauth/poll, same as the OAuth flow already did. Cursor-style: sign-in
# and account creation both happen entirely in the browser, one continuous
# session, no cross-app redirect to misinterpret. Everything this page's JS
# does was already exercised somewhere in this codebase before today —
# /signup/request and /signup/resend-otp (main.py), Supabase's own
# /auth/v1/token and /auth/v1/verify (previously called from the desktop,
# now called directly from the browser instead — the anon key is meant to
# ship in any client), and /auth/oauth/complete (already fully provider-
# agnostic — it only ever stores {access_token, refresh_token} against a
# state, with no idea or care where they came from).
def _sso_buttons_html() -> str:
    enabled = [(k, v) for k, v in _PROVIDERS.items() if _provider_enabled(k)]
    if not enabled:
        return ""
    btns = "".join(
        f'<button type="button" class="sso-btn" data-provider="{k}">'
        f'{"G" if k == "google" else "M"} Continue with {html.escape(v["label"])}</button>'
        for k, v in enabled
    )
    return f'<div class="sso-row">{btns}</div><div class="divider"><span>or</span></div>'


@router.get("/auth/login", response_class=HTMLResponse)
def auth_login(state: str = Query(default="")):
    with db() as con:
        exists = con.run("select 1 from kryex.pending_auth_sessions where state = :s", s=state) if state else []
    if not state or not exists:
        # A stale/missing state (e.g. this tab reopened long after the
        # desktop's poll gave up) is a dead end for the handoff back to the
        # app no matter what happens next — fail loudly here instead of
        # letting someone sign in with nowhere for the session to land.
        return HTMLResponse(_page(
            "Link expired",
            f'<div class="status-icon err">{_CROSS_ICON}</div>'
            f'<h1>This sign-in link expired</h1>'
            f'<p>Go back to Kryex and click Sign in again to get a fresh one.</p>',
            accent="#ff7b72"))

    safe_state = html.escape(state)
    return HTMLResponse(f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Sign in — Kryex</title>
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  body {{
    min-height:100vh; display:flex; align-items:center; justify-content:center;
    background:radial-gradient(120% 90% at 50% -10%, #14141a 0%, #0A0A0C 55%);
    font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Arial,sans-serif;
    padding:24px; color:#F5F5F7;
  }}
  .card {{
    width:100%; max-width:400px; background:#111114; border:1px solid rgba(255,255,255,0.08);
    border-radius:18px; overflow:hidden; box-shadow:0 24px 70px rgba(0,0,0,0.55);
  }}
  .bar {{ height:3px; background:linear-gradient(90deg,#1A6FFF,#0A2460); }}
  .body {{ padding:36px 34px 34px; }}
  .logo {{
    width:44px; height:44px; border-radius:12px; margin:0 auto 18px;
    background:#1A1A20; display:flex; align-items:center; justify-content:center;
    box-shadow:0 0 0 1px rgba(255,255,255,0.06);
  }}
  .logo img {{ width:26px; height:26px; object-fit:contain; }}
  h1 {{ font-size:20px; font-weight:700; text-align:center; margin-bottom:6px; letter-spacing:-0.01em; }}
  .sub {{ font-size:13px; color:#9A9AA5; text-align:center; margin-bottom:22px; }}
  .tabs {{ display:flex; background:#1A1A20; border-radius:9px; padding:3px; margin-bottom:18px; }}
  .tab {{ flex:1; height:32px; border:none; background:transparent; color:#9A9AA5;
    font:600 13px/1 inherit; border-radius:7px; cursor:pointer; }}
  .tab.active {{ background:#26262e; color:#F5F5F7; }}
  .sso-row {{ display:flex; flex-direction:column; gap:8px; margin-bottom:16px; }}
  .sso-btn {{
    height:38px; border-radius:9px; border:1px solid rgba(255,255,255,0.1);
    background:#17171b; color:#F5F5F7; font:600 13px/1 inherit; cursor:pointer;
  }}
  .sso-btn:hover {{ background:#1e1e24; }}
  .divider {{ display:flex; align-items:center; gap:10px; margin:0 0 16px; }}
  .divider::before, .divider::after {{ content:''; flex:1; height:1px; background:rgba(255,255,255,0.08); }}
  .divider span {{ font-size:11px; color:#5A5A66; }}
  label {{ display:block; font-size:12px; color:#9A9AA5; margin-bottom:6px; }}
  .field {{ margin-bottom:14px; }}
  input {{
    width:100%; height:38px; padding:0 12px; border-radius:9px; border:none;
    background:#1A1A20; color:#F5F5F7; font:400 14px/1 inherit;
    box-shadow:inset 0 0 0 1px rgba(255,255,255,0.08);
  }}
  input:focus {{ outline:none; box-shadow:inset 0 0 0 1.5px #1A6FFF; }}
  .primary {{
    width:100%; height:40px; border:none; border-radius:9px; margin-top:4px;
    background:#1A6FFF; color:#fff; font:600 14px/1 inherit; cursor:pointer;
  }}
  .primary:hover {{ background:#3A83FF; }}
  .primary:disabled {{ opacity:0.5; cursor:default; }}
  .linklike {{ background:none; border:none; color:#1A6FFF; font:600 12px/1 inherit;
    cursor:pointer; padding:0; }}
  .msg {{ font-size:12.5px; margin-top:12px; text-align:center; min-height:16px; }}
  .msg.err {{ color:#ff7b72; }}
  .msg.ok {{ color:#34C57F; }}
  .otp-code {{ font-size:14px; letter-spacing:2px; text-align:center; }}
  .back {{ display:block; margin:0 auto 14px; }}
  .view {{ display:none; }}
  .view.active {{ display:block; }}
  .spinner {{
    width:14px; height:14px; border-radius:50%; border:2px solid rgba(255,255,255,0.2);
    border-top-color:#fff; animation:spin 0.8s linear infinite; display:inline-block; vertical-align:-2px;
  }}
  @keyframes spin {{ to {{ transform:rotate(360deg); }} }}
</style>
</head>
<body>
  <div class="card">
    <div class="bar"></div>
    <div class="body">
      <div class="logo"><img src="{_LOGO_URL}" alt="Kryex" /></div>

      <div id="view-form" class="view active">
        <h1 id="hello-title">Welcome to Kryex</h1>
        <p class="sub" id="hello-sub">Sign in to continue to Kryex Code.</p>
        <div class="tabs">
          <button type="button" class="tab active" data-tab="signin">Sign in</button>
          <button type="button" class="tab" data-tab="signup">Create account</button>
        </div>
        {_sso_buttons_html()}
        <div class="field"><label>Email</label><input type="text" id="f-email" autocomplete="off"></div>
        <div class="field"><label>Password</label><input type="password" id="f-pass" autocomplete="off"></div>
        <button type="button" class="primary" id="btn-submit">Sign in</button>
        <div class="msg" id="msg-form"></div>
      </div>

      <div id="view-otp" class="view">
        <h1>Check your email</h1>
        <p class="sub">We sent a verification code to<br><strong id="otp-email"></strong></p>
        <div class="field"><label>Verification code</label>
          <input type="text" id="f-otp" class="otp-code" inputmode="numeric" autocomplete="one-time-code"></div>
        <button type="button" class="primary" id="btn-verify">Verify &amp; continue</button>
        <div style="text-align:center;margin-top:12px;">
          <button type="button" class="linklike" id="btn-resend">Resend code</button>
        </div>
        <div class="msg" id="msg-otp"></div>
      </div>

      <div id="view-wait" class="view">
        <h1>Finishing up&hellip;</h1>
        <p class="sub"><span class="spinner"></span>&nbsp; Signing you in</p>
      </div>
    </div>
  </div>
<script>
(function() {{
  var SUPABASE_URL = {json.dumps(SUPABASE_URL)};
  var ANON_KEY = {json.dumps(ANON_KEY)};
  var CLOUD_URL = {json.dumps(KRYEX_CLOUD_URL)};
  var STATE = {json.dumps(state)};
  var $ = function(id) {{ return document.getElementById(id); }};
  var tab = 'signin';
  var pendingEmail = '';

  function showView(id) {{
    ['view-form','view-otp','view-wait'].forEach(function(v) {{
      $(v).classList.toggle('active', v === id);
    }});
  }}
  function setMsg(el, text, ok) {{
    el.textContent = text || '';
    el.className = 'msg' + (ok ? ' ok' : text ? ' err' : '');
  }}
  function setTab(t) {{
    tab = t;
    document.querySelectorAll('.tab').forEach(function(b) {{
      b.classList.toggle('active', b.dataset.tab === t);
    }});
    $('hello-title').textContent = t === 'signup' ? 'Create your account' : 'Welcome to Kryex';
    $('hello-sub').textContent = t === 'signup' ? 'Free models, zero setup.' : 'Sign in to continue to Kryex Code.';
    $('btn-submit').textContent = t === 'signup' ? 'Create account' : 'Sign in';
    setMsg($('msg-form'), '', false);
  }}
  document.querySelectorAll('[data-tab]').forEach(function(b) {{
    b.addEventListener('click', function() {{ setTab(b.dataset.tab); }});
  }});

  async function completeSession(access_token, refresh_token, expires_in) {{
    showView('view-wait');
    try {{
      var r = await fetch(CLOUD_URL + '/auth/oauth/complete', {{
        method: 'POST', headers: {{'Content-Type':'application/json'}},
        body: JSON.stringify({{ state: STATE, access_token: access_token,
          refresh_token: refresh_token, expires_in: expires_in }})
      }});
      var d = await r.json();
      if (d.ok) {{ window.location = CLOUD_URL + '/auth/verified?oauth=1'; }}
      else {{ window.location = CLOUD_URL + '/auth/error?reason=' + encodeURIComponent(d.error || 'Relay failed'); }}
    }} catch (e) {{
      window.location = CLOUD_URL + '/auth/error?reason=' + encodeURIComponent(String(e));
    }}
  }}

  async function submitForm() {{
    var email = ($('f-email').value || '').trim();
    var pass = $('f-pass').value || '';
    var msgEl = $('msg-form');
    if (!email || !pass) {{ setMsg(msgEl, 'Enter email and password', false); return; }}
    var btn = $('btn-submit');
    btn.disabled = true;
    try {{
      if (tab === 'signup') {{
        if (pass.length < 8) {{ setMsg(msgEl, 'Password must be at least 8 characters', false); btn.disabled = false; return; }}
        var r = await fetch(CLOUD_URL + '/signup/request', {{
          method: 'POST', headers: {{'Content-Type':'application/json'}},
          body: JSON.stringify({{ email: email, password: pass }})
        }});
        var d = await r.json();
        if (!r.ok) {{ setMsg(msgEl, d.detail || 'Sign-up failed', false); btn.disabled = false; return; }}
        pendingEmail = email;
        $('otp-email').textContent = email;
        setMsg($('msg-otp'), '', false);
        showView('view-otp');
        $('f-otp').focus();
      }} else {{
        var r2 = await fetch(SUPABASE_URL + '/auth/v1/token?grant_type=password', {{
          method: 'POST', headers: {{'Content-Type':'application/json', 'apikey': ANON_KEY}},
          body: JSON.stringify({{ email: email, password: pass }})
        }});
        var d2 = await r2.json();
        if (!r2.ok || !d2.access_token) {{
          setMsg(msgEl, d2.error_description || d2.msg || 'Sign-in failed', false);
          btn.disabled = false; return;
        }}
        completeSession(d2.access_token, d2.refresh_token, d2.expires_in);
      }}
    }} catch (e) {{
      setMsg(msgEl, 'Request failed — ' + e.message, false);
      btn.disabled = false;
    }}
  }}
  $('btn-submit').addEventListener('click', submitForm);
  $('f-pass').addEventListener('keydown', function(e) {{ if (e.key === 'Enter') submitForm(); }});

  async function verifyOtp() {{
    var code = ($('f-otp').value || '').trim();
    var msgEl = $('msg-otp');
    if (!code) {{ setMsg(msgEl, 'Enter the code from your email', false); return; }}
    var btn = $('btn-verify');
    btn.disabled = true;
    try {{
      var r = await fetch(SUPABASE_URL + '/auth/v1/verify', {{
        method: 'POST', headers: {{'Content-Type':'application/json', 'apikey': ANON_KEY}},
        body: JSON.stringify({{ type: 'signup', email: pendingEmail, token: code }})
      }});
      var d = await r.json();
      if (!r.ok || !d.access_token) {{
        setMsg(msgEl, d.error_description || d.msg || "That code didn't work — check it and try again.", false);
        btn.disabled = false; return;
      }}
      completeSession(d.access_token, d.refresh_token, d.expires_in);
    }} catch (e) {{
      setMsg(msgEl, 'Verify failed — ' + e.message, false);
      btn.disabled = false;
    }}
  }}
  $('btn-verify').addEventListener('click', verifyOtp);
  $('f-otp').addEventListener('keydown', function(e) {{ if (e.key === 'Enter') verifyOtp(); }});

  $('btn-resend').addEventListener('click', async function() {{
    var msgEl = $('msg-otp');
    try {{
      var r = await fetch(CLOUD_URL + '/signup/resend-otp', {{
        method: 'POST', headers: {{'Content-Type':'application/json'}},
        body: JSON.stringify({{ email: pendingEmail }})
      }});
      var d = await r.json();
      setMsg(msgEl, r.ok ? 'Code re-sent' : (d.detail || 'Resend failed'), r.ok);
    }} catch (e) {{ setMsg(msgEl, 'Resend failed — ' + e.message, false); }}
  }});

  document.querySelectorAll('.sso-btn').forEach(function(b) {{
    b.addEventListener('click', async function() {{
      try {{
        var r = await fetch(CLOUD_URL + '/auth/oauth/init', {{
          method: 'POST', headers: {{'Content-Type':'application/json'}},
          body: JSON.stringify({{ provider: b.dataset.provider, state: STATE }})
        }});
        var d = await r.json();
        if (!d.ok) {{ setMsg($('msg-form'), d.detail || 'Could not start sign-in', false); return; }}
        window.location = d.authorize_url;
      }} catch (e) {{ setMsg($('msg-form'), 'Failed — ' + e.message, false); }}
    }});
  }});
}})();
</script>
</body>
</html>""")


class OAuthInitBody(BaseModel):
    provider: str
    state: str = ""   # reuse an existing pending session (see /auth/session/init)
                      # instead of minting a new one — lets /auth/login carry ONE
                      # state across every path the user might pick (email,
                      # Google, Microsoft, ...) so the desktop's single poll
                      # catches whichever one actually completes.


@router.post("/auth/oauth/init")
def oauth_init(body: OAuthInitBody):
    _gc_oauth_store()
    provider = body.provider
    if provider not in _PROVIDERS:
        raise HTTPException(422, "Unknown provider")
    if not _provider_enabled(provider):
        raise HTTPException(409, f"{_PROVIDERS[provider]['label']} sign-in isn't enabled yet")

    with db() as con:
        existing = con.run("select 1 from kryex.pending_auth_sessions where state = :s",
                           s=body.state) if body.state else []
        state = body.state if existing else secrets.token_urlsafe(24)
        if not existing:
            con.run("insert into kryex.pending_auth_sessions(state) values (:s)", s=state)
    # Kryex's own `state` rides inside `redirect_to` as a query param —
    # Supabase preserves redirect_to verbatim, so it comes back on the
    # callback URL even though the session itself lands in the fragment.
    authorize_url = (
        f"{SUPABASE_URL}/auth/v1/authorize"
        f"?provider={_PROVIDERS[provider]['supabase']}"
        f"&redirect_to={KRYEX_CLOUD_URL}/auth/oauth/callback%3Fstate={state}"
    )
    return {"ok": True, "authorize_url": authorize_url, "state": state}


@router.post("/auth/session/init")
def session_init():
    """Mints a fresh pending-session `state` with no provider attached yet —
    the desktop calls this ONCE before opening /auth/login, then polls
    /auth/oauth/poll (already fully provider-agnostic: it just waits for
    ANY tokens to land against this state, however they got there) exactly
    like it already does for Google/Microsoft today."""
    _gc_oauth_store()
    state = secrets.token_urlsafe(24)
    with db() as con:
        con.run("insert into kryex.pending_auth_sessions(state) values (:s)", s=state)
    return {"ok": True, "state": state}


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
    tokens = {
        "access_token": body.get("access_token", ""),
        "refresh_token": body.get("refresh_token", ""),
        "expires_in": int(body.get("expires_in") or 3600),
    }
    with db() as con:
        row = con.run("update kryex.pending_auth_sessions set tokens = :t "
                      "where state = :s returning state", t=json.dumps(tokens), s=state)
    if not row:
        return {"ok": False, "error": "Sign-in session expired — try again"}
    return {"ok": True}


@router.get("/auth/oauth/poll")
def oauth_poll(state: str):
    """Single-use: the local extension backend calls this once to collect
    the session, then it's gone — nothing sensitive lingers server-side."""
    with db() as con:
        row = con.run("select tokens from kryex.pending_auth_sessions "
                      "where state = :s and tokens is not null", s=state)
        if not row:
            return {"ok": False, "error": "Not ready yet"}
        con.run("delete from kryex.pending_auth_sessions where state = :s", s=state)
    tokens = row[0][0]
    if isinstance(tokens, str):
        tokens = json.loads(tokens)
    return {"ok": True, **tokens}
