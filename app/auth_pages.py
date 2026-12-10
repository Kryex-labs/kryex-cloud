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
import base64
import hashlib
import hmac
import html
import json
import logging
import os
import re
import secrets
from urllib.parse import quote, urlencode

import requests
from fastapi import APIRouter, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from pydantic import BaseModel

from .main import SUPABASE_URL, ANON_KEY, db

log = logging.getLogger("kryex.auth")

router = APIRouter()

KRYEX_CLOUD_URL = os.environ.get("KRYEX_CLOUD_URL", "https://auth.kryexlabs.com").rstrip("/")

# provider -> Supabase OAuth provider name. Actually usable only once the
# provider is configured in the Supabase dashboard (Auth -> Providers) with
# a real OAuth client ID/secret from that provider's own developer console —
# that registration step is external and cannot be done from this codebase
# (it needs the account/org that owns kryexlabs.com's Google Cloud project,
# Azure AD tenant, and GitHub org). Once registered there and the matching
# OAUTH_<KEY>_ENABLED env var is set true, everything below just works —
# oauth_init/callback/complete/poll are all already fully provider-agnostic.
_PROVIDERS = {
    "google":    {"supabase": "google",  "label": "Google"},
    "microsoft": {"supabase": "azure",   "label": "Microsoft"},
    "github":    {"supabase": "github",  "label": "GitHub"},
}

def _provider_enabled(key: str) -> bool:
    """True if the button should render at all — either the legacy
    Supabase-relay toggle (OAUTH_<KEY>_ENABLED, for a provider configured
    only in Supabase's own dashboard) or _direct_oauth_enabled (real
    <KEY>_OAUTH_CLIENT_ID/SECRET registered — the branded-redirect path).
    Real gap this closes: these used to be two independently-required
    switches, so setting only the direct-OAuth credentials (the ones
    actually shown in the setup instructions) left the button invisible
    with no indication why — confirmed live for GitHub."""
    if os.environ.get(f"OAUTH_{key.upper()}_ENABLED", "false").lower() == "true":
        return True
    return _direct_oauth_enabled(key)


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


def _hex_to_rgb(hex_color: str) -> str:
    h = hex_color.lstrip("#")
    return ",".join(str(int(h[i:i + 2], 16)) for i in (0, 2, 4))


# ── Brand shell ───────────────────────────────────────────────────────────────
# Same visual language as /auth/login (glassy card, curved glow lines, a
# page-level brand mark) — this used to be a visibly different, plainer
# style (flat card, solid accent bar) that read as a leftover placeholder
# next to the redesigned login page. One shared aesthetic across the whole
# flow — login through verified/error — is what actually makes it read as
# a designed product instead of several pages bolted together over time.
def _turnstile_site_key() -> str:
    from . import turnstile as _ts
    return _ts.site_key() if _ts.enabled() else ""


def _turnstile_script() -> str:
    """Cloudflare's widget script, only when Turnstile is switched on (app/turnstile.py)."""
    return ('<script src="https://challenges.cloudflare.com/turnstile/v0/api.js?onload=kxTsReady" async defer></script>'
            '<script>window.kxTsReady=function(){if(window.__kxTsWanted)window.__kxTsWanted();};</script>'
            if _turnstile_site_key() else "")


def _page(title: str, body: str, accent: str = "#1A6FFF") -> str:
    accent_rgb = _hex_to_rgb(accent)
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>{html.escape(title)} — Kryex</title>
{_turnstile_script()}
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  html, body {{ height:100%; }}
  body {{
    min-height:100vh; display:flex; align-items:center; justify-content:center;
    background:#07070A; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Arial,sans-serif;
    padding:24px; position:relative; overflow-x:hidden;
  }}
  /* Curved glow arcs -- CSS only: huge circles, mostly off-screen, with a
     thin tinted border. Only the arc segment inside the viewport shows. */
  .bg-arc {{ position:fixed; inset:0; overflow:hidden; z-index:0; pointer-events:none; }}
  .arc {{ position:absolute; border-radius:50%; border:1.5px solid rgba({accent_rgb},0.32); }}
  .arc-1 {{ width:1100px; height:1100px; left:-580px; bottom:-640px; }}
  .arc-2 {{ width:1450px; height:1450px; right:-720px; top:-760px; border-color:rgba({accent_rgb},0.18); }}
  .glow-top {{
    position:absolute; width:520px; height:280px; left:50%; top:12%; transform:translateX(-50%);
    background:radial-gradient(ellipse, rgba({accent_rgb},0.3), transparent 70%); filter:blur(32px);
  }}
  .brand {{ position:fixed; top:28px; left:32px; display:flex; align-items:center; gap:10px; z-index:2; }}
  .brand img {{ width:24px; height:24px; object-fit:contain; border-radius:6px; }}
  .brand span {{ font-size:15px; font-weight:700; letter-spacing:0.04em; color:#EDEDF2; }}
  /* Glassy premium card, matching /auth/login exactly: translucent + blur,
     hairline gradient border, soft ambient shadow. */
  .card {{
    width:100%; max-width:440px; position:relative; z-index:1; border-radius:22px;
    background:rgba(18,18,23,0.7); backdrop-filter:blur(24px) saturate(140%);
    -webkit-backdrop-filter:blur(24px) saturate(140%);
    box-shadow:0 40px 100px rgba(0,0,0,0.55), inset 0 1px 0 rgba(255,255,255,0.06);
    padding:1px; background-clip:padding-box;
    animation:cardIn .5s cubic-bezier(.16,1,.3,1);
  }}
  .card::before {{
    content:''; position:absolute; inset:0; border-radius:22px; padding:1px;
    background:linear-gradient(160deg, rgba(255,255,255,0.16), rgba(255,255,255,0.02) 40%, rgba({accent_rgb},0.28));
    -webkit-mask:linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0);
    -webkit-mask-composite:xor; mask-composite:exclude; pointer-events:none;
  }}
  @keyframes cardIn {{ from {{ opacity:0; transform:translateY(14px) scale(.97); }} to {{ opacity:1; transform:none; }} }}
  .head {{ padding:44px 44px 4px; text-align:center; position:relative; }}
  .logo {{
    width:56px; height:56px; border-radius:15px; margin:0 auto 26px;
    background:#101015; display:flex; align-items:center; justify-content:center;
    box-shadow:0 0 0 1px rgba(255,255,255,0.07), 0 0 32px rgba({accent_rgb},0.4);
  }}
  .logo img {{ width:32px; height:32px; object-fit:contain; }}
  .status-icon {{
    width:60px; height:60px; border-radius:50%; margin:2px auto 24px;
    display:flex; align-items:center; justify-content:center;
    animation:iconIn .5s cubic-bezier(.16,1,.3,1) .15s both;
  }}
  @keyframes iconIn {{ from {{ opacity:0; transform:scale(.6); }} to {{ opacity:1; transform:none; }} }}
  .status-icon.ok {{ background:rgba(52,197,127,0.12); }}
  .status-icon.err {{ background:rgba(255,123,114,0.12); }}
  .body {{ padding:4px 44px 44px; text-align:center; position:relative; }}
  h1 {{ font-size:23px; font-weight:700; color:#F5F5F7; margin-bottom:10px; letter-spacing:-0.015em; }}
  p {{ font-size:14.5px; color:#9A9AA5; line-height:1.65; margin-bottom:6px; }}
  .primary-link {{
    display:flex; align-items:center; justify-content:center; gap:9px; width:100%; height:46px;
    margin-top:26px; border-radius:12px; text-decoration:none; cursor:pointer; border:none;
    background:linear-gradient(135deg,#3A83FF,#1A6FFF); color:#fff; font:600 14.5px/1 inherit;
    box-shadow:0 1px 0 rgba(255,255,255,0.16) inset, 0 14px 32px rgba(26,111,255,0.32);
    transition:filter .15s ease-out;
  }}
  .primary-link.err {{
    background:linear-gradient(135deg,#ff8a80,#ff7b72);
    box-shadow:0 1px 0 rgba(255,255,255,0.16) inset, 0 14px 32px rgba(255,123,114,0.28);
  }}
  .primary-link:hover {{ filter:brightness(1.08); }}
  .divider {{ display:flex; align-items:center; gap:10px; margin:22px 0 14px; }}
  .divider::before, .divider::after {{ content:''; flex:1; height:1px; background:rgba(255,255,255,0.08); }}
  .divider span {{ font-size:10.5px; letter-spacing:0.06em; color:#5A5A66; }}
  .close-note {{ font-size:13px; color:#7A7A85; }}
  .close-note b {{ color:#9FB8FF; font-weight:600; }}
  .foot {{ padding:18px 44px; border-top:1px solid rgba(255,255,255,0.06); text-align:center; position:relative; }}
  .foot span {{ font-size:11px; color:#5A5A66; }}
  /* Genuinely in-progress states ONLY (e.g. the OAuth relay page, which is
     actively finishing an async step before redirecting) -- never a
     finished state like "verified" or "error", where spinning forever
     falsely implies work is still happening. */
  .waiting-row {{ display:flex; align-items:center; justify-content:center; gap:9px; margin-top:24px; color:#9A9AA5; font-size:13.5px; }}
  .spinner {{
    width:16px; height:16px; border-radius:50%; border:2px solid rgba({accent_rgb},0.25);
    border-top-color:#{accent.lstrip('#')}; animation:spin 0.8s linear infinite; display:inline-block; flex:none;
  }}
  @keyframes spin {{ to {{ transform:rotate(360deg); }} }}
</style>
</head>
<body>
  <div class="bg-arc"><div class="glow-top"></div><div class="arc arc-1"></div><div class="arc arc-2"></div></div>
  <div class="brand"><img src="{_LOGO_URL}" alt="Kryex" /><span>KRYEX</span></div>
  <div class="card">
    <div class="head"><div class="logo"><img src="{_LOGO_URL}" alt="Kryex" /></div></div>
    <div class="body">{body}</div>
    <div class="foot"><span>Kryex Labs &copy; 2026</span></div>
  </div>
</body>
</html>"""


_RETURN_ICON = ('<svg width="17" height="17" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.2" '
               'stroke-linecap="round" stroke-linejoin="round"><path d="M10 17l-5-5 5-5"/><path d="M5 12h13a2 2 0 0 0 2-2V5"/></svg>')


_CHECK_ICON = """<svg width="26" height="26" viewBox="0 0 24 24" fill="none" stroke="#34C57F"
  stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 12.5 9.5 18 20 6"/></svg>"""

_CROSS_ICON = """<svg width="24" height="24" viewBox="0 0 24 24" fill="none" stroke="#ff7b72"
  stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round"><line x1="6" y1="6" x2="18" y2="18"/><line x1="18" y1="6" x2="6" y2="18"/></svg>"""


WEB_STATE_PREFIX = "w_"   # a sign-in started on www.kryexlabs.com (the shared-artifact viewer), not the desktop app


def error_url(state: str, reason: str) -> str:
    """The error page for a failed sign-in -- the web variant for a sign-in started on a Kryex web page."""
    web = "&web=1" if str(state or "").startswith(WEB_STATE_PREFIX) else ""
    return f"{KRYEX_CLOUD_URL}/auth/error?reason={quote(reason)}{web}"


ACCOUNT_BLOCKED = ("This account ({email}) is blocked from Kryex, so it can't sign in. If you have another account, sign "
                   "in with that one. If you think this is a mistake, write to support@kryexlabs.com.")
ACCOUNT_SUSPENDED = ("This account ({email}) is suspended, so it can't sign in right now. If you have another account, sign "
                     "in with that one. If you think this is a mistake, write to support@kryexlabs.com.")
ACCOUNT_REFUSED = ACCOUNT_BLOCKED   # the wording used where we only know "the sign-in service refused this account"


def account_refusal(email: str) -> str:
    """Why an account may not sign in, in words for the person ('' when nothing stops it): blocked (auth.users
    banned_until in the future) or suspended/deleted (kryex.profiles.status). Explains a refused sign-in instead of a
    bare 'Could not create a session'. Only called with an email the provider has just vouched for."""
    email = (email or "").strip().lower()
    if not email:
        return ""
    try:
        from . import user_admin
        if user_admin.is_blocked(db, email):                # on the block list: no Kryex at all
            return ACCOUNT_BLOCKED.format(email=email)
        with db() as con:
            r = con.run("""select (u.banned_until is not null and u.banned_until > now()), coalesce(p.status, '')
                             from auth.users u left join kryex.profiles p on p.user_id = u.id
                            where lower(u.email) = :e limit 1""", e=email)
    except Exception as e:                                  # a plain Postgres without banned_until (tests), or a blip
        log.warning("account_refusal lookup failed: %s", type(e).__name__)
        return ""
    if r and r[0][0]:
        return ACCOUNT_BLOCKED.format(email=email)
    if r and r[0][1] in ("suspended", "deleted"):
        return ACCOUNT_SUSPENDED.format(email=email)
    return ""


def _jwt_email(token: str) -> str:
    """The email claim of an id_token we just received from the provider's token endpoint over TLS (the provider's
    own answer). Only used to explain a refusal -- never to sign anyone in."""
    try:
        part = token.split(".")[1]
        return str(json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4))).get("email") or "")
    except Exception:
        return ""


def _fail_signin(state: str, provider: str, step: str, reason: str, detail: str = "") -> RedirectResponse:
    """A sign-in that can't finish: logged (no secrets), remembered against the pending state so the app or web page
    polling for it shows the same reason instead of waiting, and the person sees the error page."""
    log.warning("sign-in failed: provider=%s step=%s web=%s %s", provider, step,
                str(state or "").startswith(WEB_STATE_PREFIX), detail)
    if state:
        try:
            with db() as con:
                con.run("update kryex.pending_auth_sessions set tokens = :t where state = :s and tokens is null",
                        t=json.dumps({"error": reason}), s=state)
        except Exception:
            pass
    return RedirectResponse(error_url(state, reason))


WEB_APP_URL = os.environ.get("KRYEX_WEB_APP_URL", "https://app.kryexlabs.com").rstrip("/")


def _state_app(state: str) -> str:
    """Which app started this sign-in ('web' = app.kryexlabs.com, 'site', 'desktop'; '' when unknown). A label only
    (app/signin_apps.py): it picks the wording of the finished page, never who may sign in."""
    try:
        from . import client_filter as _cf
        with db() as con:
            if not _cf.has_column(con, "pending_auth_sessions", "app"):   # before migration 087 (a failed select
                return ""                                                 # would also spoil the caller's transaction)
            r = con.run("select app from kryex.pending_auth_sessions where state = :s", s=state)
        return str(r[0][0] or "") if r else ""
    except Exception:                                       # a blip: the plain finish page
        return ""


def verified_url(state: str) -> str:
    """Where a finished sign-in lands. A website sign-in (state minted with ?client=web) gets a page that closes
    itself instead of one that launches the desktop app through kryex://. One started on Kryex on the web
    (app.kryexlabs.com) also says so (&app=web), so that page can offer the way into Kryex when it can't close."""
    if not str(state or "").startswith(WEB_STATE_PREFIX):
        return f"{KRYEX_CLOUD_URL}/auth/verified?oauth=1"
    return f"{KRYEX_CLOUD_URL}/auth/verified?oauth=1&web=1" + ("&app=web" if _state_app(state) == "web" else "")


@router.get("/auth/verified", response_class=HTMLResponse)
def auth_verified(oauth: str = Query(default=""), web: str = Query(default=""), app: str = Query(default="")):
    if web == "1" and app == "web":
        # Signed in from app.kryexlabs.com. The tab that started it is already signed in and opens Kryex by itself;
        # this window then closes. A browser only lets a page close a window a script opened, so when the sign-in
        # opened anywhere else (a link from Teams / Slack / mail opening the sign-in in another browser, a phone
        # opening it as a normal tab) the window stayed on "go back to the page you came from" with nothing to
        # click -- people reported that as "signing up didn't take me to Kryex". After a moment, if it is still
        # open, it offers Kryex itself (in this browser it is already signed in when it is the same browser; in
        # another one, Kryex asks for the sign-in once more).
        return HTMLResponse(_page("Signed in", f"""
      <div class="status-icon ok">{_CHECK_ICON}</div>
      <h1>You're signed in</h1>
      <p id="kx-web-msg">Kryex opens in the page you started from. This window closes on its own.</p>
      <a class="primary-link" id="kx-open-web" href="{html.escape(WEB_APP_URL, quote=True)}/chat" style="display:none">Open Kryex</a>
      <script>
        setTimeout(function() {{ try {{ window.close(); }} catch (e) {{}} }}, 600);
        setTimeout(function() {{
          if (window.closed) return;
          document.getElementById('kx-web-msg').textContent = 'If Kryex didn\\u2019t open where you started, continue here.';
          document.getElementById('kx-open-web').style.display = 'flex';
        }}, 1500);
      </script>
    """))
    if web == "1":
        return HTMLResponse(_page("Signed in", f"""
      <div class="status-icon ok">{_CHECK_ICON}</div>
      <h1>You're signed in</h1>
      <p>Go back to the Kryex page you came from. This window closes on its own.</p>
      <p class="close-note">If it stays open, you can <b>close it</b>.</p>
      <script>setTimeout(function() {{ try {{ window.close(); }} catch (e) {{}} }}, 600);</script>
    """))
    is_oauth = oauth == "1"
    body = f"""
      <div class="status-icon ok">{_CHECK_ICON}</div>
      <h1>{"You're signed in" if is_oauth else "Email verified"}</h1>
      <p>{"Kryex finished signing you in — return to the app, you're all set."
          if is_oauth else
          "Your account is confirmed. Return to Kryex — it signs you in automatically, no extra steps."}</p>
      <a class="primary-link" href="kryex://open" id="return-link">{_RETURN_ICON}Return to Kryex Code</a>
      <div class="divider"><span>OR</span></div>
      <p class="close-note">You can also just <b>close this tab</b>.</p>
      <script>
        // Best-effort auto-launch — the desktop app's own poll is the real
        // source of truth for "signed in" either way, so this is purely a
        // convenience: if the OS has kryex:// registered (a real install,
        // not a dev run started without the installer), jump straight back
        // without making the user click. Silently does nothing otherwise.
        try {{ window.location.href = 'kryex://open'; }} catch (e) {{}}
      </script>
    """
    return HTMLResponse(_page("Verified", body))


@router.get("/auth/error", response_class=HTMLResponse)
def auth_error(reason: str = Query(default="Something went wrong"), web: str = Query(default="")):
    refused = " is blocked from Kryex" in reason or " is suspended" in reason
    title = ("This account is blocked" if " is blocked from Kryex" in reason
             else "This account is suspended" if " is suspended" in reason else "Couldn't complete sign-in")
    if web == "1":
        # Started on a Kryex web page (a shared artifact): no "go back to the app" -- that page shows the reason too.
        nxt = ("<b>Close this window</b>, then choose sign in again on the Kryex page: Google lets you pick another "
               "account." if refused else "<b>Close this window</b> to go back to the Kryex page you came from.")
        return HTMLResponse(_page("Error", f"""
      <div class="status-icon err">{_CROSS_ICON}</div>
      <h1>{title}</h1>
      <p>{html.escape(reason)}</p>
      <p class="close-note">{nxt}</p>
      <p style="margin-top:18px;font-size:12.5px;">If this keeps happening, contact
        <a href="mailto:support@kryexlabs.com" style="color:#ff9d94;">support@kryexlabs.com</a>.</p>
    """, accent="#ff7b72"))
    body = f"""
      <div class="status-icon err">{_CROSS_ICON}</div>
      <h1>{title}</h1>
      <p>{html.escape(reason)}</p>
      {'<p class="close-note">Go back to Kryex Code and choose Sign in again: Google lets you pick another account.</p>' if refused else ''}
      <a class="primary-link err" href="kryex://open">{_RETURN_ICON}Go back to Kryex Code</a>
      <p class="close-note">Started on a Kryex web page (a shared artifact)? <b>Close this window</b> and choose
        sign in again there.</p>
      <p style="margin-top:18px;font-size:12.5px;">If this keeps happening, contact
        <a href="mailto:support@kryexlabs.com" style="color:#ff9d94;">support@kryexlabs.com</a>.</p>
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
_SSO_ICONS = {
    "google": '<svg width="16" height="16" viewBox="0 0 24 24"><path fill="#4285F4" d="M23.52 12.27c0-.85-.08-1.67-.22-2.45H12v4.63h6.47c-.28 1.5-1.13 2.77-2.4 3.62v3h3.88c2.27-2.09 3.57-5.17 3.57-8.8z"/><path fill="#34A853" d="M12 24c3.24 0 5.95-1.07 7.93-2.9l-3.87-3.01c-1.08.72-2.45 1.15-4.06 1.15-3.13 0-5.78-2.11-6.73-4.96H1.27v3.1C3.24 21.3 7.3 24 12 24z"/><path fill="#FBBC05" d="M5.27 14.28A7.2 7.2 0 0 1 4.9 12c0-.79.14-1.56.37-2.28V6.62H1.27A11.98 11.98 0 0 0 0 12c0 1.94.46 3.77 1.27 5.38l4-3.1z"/><path fill="#EA4335" d="M12 4.77c1.77 0 3.35.61 4.6 1.8l3.44-3.44C17.94 1.19 15.24 0 12 0 7.3 0 3.24 2.7 1.27 6.62l4 3.1C6.22 6.88 8.87 4.77 12 4.77z"/></svg>',
    "microsoft": '<svg width="16" height="16" viewBox="0 0 23 23"><rect x="1" y="1" width="10" height="10" fill="#F25022"/><rect x="12" y="1" width="10" height="10" fill="#7FBA00"/><rect x="1" y="12" width="10" height="10" fill="#00A4EF"/><rect x="12" y="12" width="10" height="10" fill="#FFB900"/></svg>',
    "github": '<svg width="16" height="16" viewBox="0 0 24 24" fill="#F5F5F7"><path d="M12 .5C5.65.5.5 5.65.5 12c0 5.08 3.29 9.39 7.86 10.91.58.1.79-.25.79-.56 0-.27-.01-1.17-.02-2.13-3.2.7-3.88-1.36-3.88-1.36-.52-1.34-1.28-1.69-1.28-1.69-1.04-.72.08-.7.08-.7 1.16.08 1.77 1.19 1.77 1.19 1.03 1.77 2.7 1.26 3.36.96.1-.75.4-1.26.73-1.55-2.55-.29-5.24-1.28-5.24-5.68 0-1.26.45-2.28 1.19-3.09-.12-.29-.51-1.47.11-3.06 0 0 .97-.31 3.2 1.18a11.06 11.06 0 0 1 5.82 0c2.22-1.49 3.19-1.18 3.19-1.18.63 1.59.24 2.77.12 3.06.74.81 1.19 1.83 1.19 3.09 0 4.41-2.69 5.38-5.25 5.67.42.36.78 1.07.78 2.16 0 1.56-.01 2.82-.01 3.2 0 .31.21.67.8.56A10.51 10.51 0 0 0 23.5 12C23.5 5.65 18.35.5 12 .5Z"/></svg>',
}


def _sso_buttons_html() -> str:
    """Icon-only, side by side — official brand marks (real Google/GitHub/
    Microsoft SVGs, not letters or generic shapes), rendered after the
    email step rather than before it, matching the reference layout."""
    enabled = [(k, v) for k, v in _PROVIDERS.items() if _provider_enabled(k)]
    if not enabled:
        return ""
    btns = "".join(
        f'<button type="button" class="sso-btn" data-provider="{k}" '
        f'aria-label="Continue with {html.escape(v["label"])}" title="Continue with {html.escape(v["label"])}">'
        f'{_SSO_ICONS.get(k, "")}</button>'
        for k, v in enabled
    )
    return f'<div class="divider"><span>OR</span></div><div class="sso-row">{btns}</div>'


_EYE_ICON = ('<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" '
            'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">'
            '<path d="M1 12s4-7 11-7 11 7 11 7-4 7-11 7-11-7-11-7Z"/><circle cx="12" cy="12" r="3"/></svg>')
_EYE_OFF_ICON = ('<svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" '
                'stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round">'
                '<path d="M17.94 17.94A10.94 10.94 0 0 1 12 19c-7 0-11-7-11-7a20.3 20.3 0 0 1 4.22-5.06M9.9 4.24A10.94 10.94 0 0 1 12 5c7 0 11 7 11 7a20.3 20.3 0 0 1-2.16 3.19M14.12 14.12a3 3 0 1 1-4.24-4.24"/>'
                '<line x1="1" y1="1" x2="23" y2="23"/></svg>')


def _password_field_html(field_id: str, label: str, placeholder: str = "") -> str:
    return f"""<div class="field">
      <label>{html.escape(label)}</label>
      <div class="pass-wrap">
        <input type="password" id="{field_id}" autocomplete="off" placeholder="{html.escape(placeholder)}">
        <button type="button" class="eye-btn" data-eye-for="{field_id}" aria-label="Show password">{_EYE_ICON}</button>
      </div>
    </div>"""


@router.get("/auth/login", response_class=HTMLResponse)
def auth_login(state: str = Query(default=""), mode: str = Query(default=""), reset: str = Query(default=""),
               provider: str = Query(default=""), request: Request = None):
    # The way the person already chose on the page that sent them here (app.kryexlabs.com's "Continue with Google",
    # the desktop): Google / GitHub go straight to that provider -- no second Kryex page with the same choices again
    # -- and "email" shows only the email step. Anything else: the full page, as before.
    pv = (provider or "").strip().lower()
    pv = pv if pv == "email" or pv in _PROVIDERS else ""
    with db() as con:
        exists = con.run("select 1 from kryex.pending_auth_sessions where state = :s", s=state) if state else []
        needs_confirm = bool(exists) and request is not None and not _network_ok(con, state, _request_ip(request))
        if exists and request is not None:
            # Where this person came from (migration 088, app/signup_sources.py): the website's first-visit note and the
            # approximate place, kept on the pending sign-in for staff views. Never raises, never decides anything.
            from . import client_filter as _cf, signup_sources as _ss
            if _cf.has_column(con, "pending_auth_sessions", "source"):
                _ss.capture(con, state, request)
    if needs_confirm:
        q = urlencode({"state": state, **({"mode": mode} if mode else {}), **({"provider": pv} if pv else {})})
        return _confirm_page(state, f"{KRYEX_CLOUD_URL}/auth/login?{q}")
    if pv and pv != "email" and state and exists:
        try:
            started = oauth_init(OAuthInitBody(provider=pv, state=state), request)
            if started.get("authorize_url"):
                return RedirectResponse(started["authorize_url"], status_code=302)
        except HTTPException:
            pass                                    # not switched on / too many sign-ins: the full page explains
    if (not state or not exists) and reset == "1":
        # A password-reset link opened after the sign-in it came from expired: the reset still works, there is just
        # no app or page waiting to be signed in, so the person signs in again with the new password.
        state = ""
    elif not state or not exists:
        # A stale/missing state (e.g. this tab reopened long after the
        # desktop's poll gave up) is a dead end for the handoff back to the
        # app no matter what happens next — fail loudly here instead of
        # letting someone sign in with nowhere for the session to land.
        return HTMLResponse(_page(
            "Link expired",
            f'<div class="status-icon err">{_CROSS_ICON}</div>'
            f'<h1>This sign-in link expired</h1>'
            f'<p>Go back to Kryex and click Sign in again to get a fresh one.</p>'
            f'<a class="primary-link err" href="kryex://open">{_RETURN_ICON}Return to Kryex Code</a>',
            accent="#ff7b72"))

    _FEATURES = [
        (
            '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" '
            'stroke-linecap="round" stroke-linejoin="round"><path d="M12 2 4 5.5V11c0 5.25 3.4 9.9 8 11 4.6-1.1 8-5.75 8-11V5.5L12 2Z"/>'
            '<path d="M9 12l2 2 4-4"/></svg>',
            "Execution-Level Governance",
        ),
        (
            '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" '
            'stroke-linecap="round" stroke-linejoin="round"><rect x="4" y="10" width="16" height="10" rx="2"/>'
            '<path d="M8 10V7a4 4 0 0 1 8 0v3"/></svg>',
            "Local-First &amp; Private",
        ),
        (
            '<svg viewBox="0 0 24 24" width="18" height="18" fill="none" stroke="currentColor" stroke-width="1.8" '
            'stroke-linecap="round" stroke-linejoin="round"><path d="M9 3h6l1 3H8l1-3Z"/>'
            '<rect x="5" y="6" width="14" height="15" rx="2"/><path d="M9 12h6M9 16h6"/></svg>',
            "Full Audit Trail",
        ),
    ]
    _features_html = "".join(
        f'<div class="feature"><span class="feature-ico">{ico}</span><span>{label}</span></div>'
        for ico, label in _FEATURES
    )

    return HTMLResponse(f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1.0">
<title>Sign in — Kryex</title>
{_turnstile_script()}
<style>
  * {{ box-sizing:border-box; margin:0; padding:0; }}
  html, body {{ height:100%; }}
  body {{
    min-height:100vh; display:flex; flex-direction:column;
    background:#08080B; font-family:-apple-system,BlinkMacSystemFont,'Segoe UI',Inter,Arial,sans-serif;
    color:#F5F5F7; position:relative; overflow-x:hidden;
  }}
  /* Decorative diagonal light beams -- CSS only, no image assets. */
  .bg-glow {{ position:fixed; inset:0; overflow:hidden; z-index:0; pointer-events:none; }}
  .beam {{
    position:absolute; height:2px; width:160%; left:-30%;
    background:linear-gradient(90deg, transparent, rgba(58,131,255,0.55) 45%, rgba(58,131,255,0.15) 60%, transparent);
    filter:blur(0.5px);
  }}
  .beam-1 {{ top:22%; transform:rotate(-11deg); opacity:.55; }}
  .beam-2 {{ top:60%; transform:rotate(-7deg); opacity:.3; height:1px; }}
  .beam-3 {{ top:78%; transform:rotate(-14deg); opacity:.22; height:1px; }}
  .glow-orb {{
    position:absolute; width:640px; height:640px; border-radius:50%; top:-8%; right:-14%;
    background:radial-gradient(circle, rgba(26,111,255,0.22), transparent 70%); filter:blur(10px);
  }}
  .page {{
    flex:1; display:flex; align-items:center; justify-content:center; gap:80px;
    padding:48px 56px; position:relative; z-index:1; max-width:1180px; margin:0 auto; width:100%;
  }}
  .left {{ flex:1 1 420px; max-width:480px; }}
  .left-brand {{ display:flex; align-items:center; gap:10px; margin-bottom:56px; }}
  .left-brand img {{ width:24px; height:24px; object-fit:contain; border-radius:6px; }}
  .left-brand span {{ font-size:15px; font-weight:700; letter-spacing:0.04em; color:#EDEDF2; }}
  .hero {{ font-size:40px; font-weight:700; line-height:1.15; letter-spacing:-0.02em; margin-bottom:18px; }}
  .hero .accent {{ color:#3A83FF; }}
  .hero-sub {{ font-size:15px; color:#9A9AA5; line-height:1.65; max-width:400px; margin-bottom:36px; }}
  .feature-list {{ display:flex; flex-direction:column; gap:16px; }}
  .feature {{ display:flex; align-items:center; gap:12px; font-size:14px; color:#C7C7CE; }}
  .feature-ico {{
    flex:none; width:32px; height:32px; border-radius:9px; display:flex; align-items:center; justify-content:center;
    background:rgba(58,131,255,0.1); border:1px solid rgba(58,131,255,0.22); color:#5B9BFF;
  }}
  .right {{ flex:none; width:100%; max-width:392px; }}
  /* Glassy premium card: translucent + blur, hairline gradient border, soft ambient shadow. */
  .card {{
    width:100%; position:relative; border-radius:20px;
    background:rgba(20,20,25,0.72); backdrop-filter:blur(22px) saturate(140%);
    -webkit-backdrop-filter:blur(22px) saturate(140%);
    box-shadow:0 30px 80px rgba(0,0,0,0.5), inset 0 1px 0 rgba(255,255,255,0.06);
    padding:1px; background-clip:padding-box;
  }}
  .card::before {{
    content:''; position:absolute; inset:0; border-radius:20px; padding:1px;
    background:linear-gradient(160deg, rgba(255,255,255,0.14), rgba(255,255,255,0.02) 40%, rgba(26,111,255,0.18));
    -webkit-mask:linear-gradient(#fff 0 0) content-box, linear-gradient(#fff 0 0);
    -webkit-mask-composite:xor; mask-composite:exclude; pointer-events:none;
  }}
  .body {{ padding:38px 32px 32px; position:relative; }}
  .card-logo {{
    width:52px; height:52px; border-radius:14px; margin:0 auto 20px; overflow:hidden;
    box-shadow:0 0 0 1px rgba(255,255,255,0.08), 0 10px 26px rgba(26,111,255,0.22);
  }}
  .card-logo img {{ width:100%; height:100%; object-fit:cover; display:block; }}
  h1 {{ font-size:20px; font-weight:700; text-align:center; margin-bottom:6px; letter-spacing:-0.01em; }}
  .sub {{ font-size:13px; color:#9A9AA5; text-align:center; margin-bottom:24px; line-height:1.5; }}
  .sso-row {{ display:flex; gap:10px; margin-top:14px; }}
  .sso-btn {{
    flex:1; height:44px; border-radius:10px; border:1px solid rgba(255,255,255,0.09);
    background:rgba(255,255,255,0.03); color:#F5F5F7; cursor:pointer;
    display:flex; align-items:center; justify-content:center;
    transition:background .15s ease-out, border-color .15s ease-out;
  }}
  .sso-btn:hover {{ background:rgba(255,255,255,0.07); border-color:rgba(255,255,255,0.16); }}
  .divider {{ display:flex; align-items:center; gap:10px; margin:20px 0 0; }}
  .divider::before, .divider::after {{ content:''; flex:1; height:1px; background:rgba(255,255,255,0.08); }}
  .divider span {{ font-size:10.5px; letter-spacing:0.06em; color:#5A5A66; }}
  label {{ display:block; font-size:12px; color:#9A9AA5; margin-bottom:6px; }}
  .field {{ margin-bottom:14px; }}
  input {{
    width:100%; height:42px; padding:0 13px; border-radius:10px; border:none;
    background:rgba(255,255,255,0.04); color:#F5F5F7; font:400 14px/1 inherit;
    box-shadow:inset 0 0 0 1px rgba(255,255,255,0.09);
  }}
  input:focus {{ outline:none; box-shadow:inset 0 0 0 1.5px #1A6FFF; }}
  input::placeholder {{ color:#5A5A66; }}
  .icon-wrap {{ position:relative; }}
  .icon-wrap input {{ padding-left:40px; }}
  .icon-wrap .field-ico {{
    position:absolute; left:13px; top:50%; transform:translateY(-50%); color:#6A6A76; display:flex;
  }}
  .pass-wrap {{ position:relative; }}
  .pass-wrap input {{ padding-right:40px; }}
  .eye-btn {{
    position:absolute; right:4px; top:50%; transform:translateY(-50%);
    width:32px; height:32px; border:none; background:transparent; color:#7A7A85;
    cursor:pointer; border-radius:7px; display:flex; align-items:center; justify-content:center;
  }}
  .eye-btn:hover {{ color:#C5C5CC; background:rgba(255,255,255,0.06); }}
  .primary {{
    width:100%; height:43px; border:none; border-radius:10px; margin-top:4px;
    background:linear-gradient(135deg,#3A83FF,#1A6FFF); color:#fff; font:600 14px/1 inherit; cursor:pointer;
    box-shadow:0 1px 0 rgba(255,255,255,0.16) inset, 0 10px 26px rgba(26,111,255,0.3);
    transition:filter .15s ease-out, transform .1s ease-out;
    display:flex; align-items:center; justify-content:center; gap:8px;
  }}
  .primary .arrow {{ transition:transform .15s ease-out; }}
  .primary:hover {{ filter:brightness(1.08); }}
  .primary:hover .arrow {{ transform:translateX(3px); }}
  .primary:active {{ transform:translateY(1px); }}
  .primary:disabled {{ opacity:0.5; cursor:default; transform:none; box-shadow:none; }}
  .linklike {{ background:none; border:none; color:#6FA3FF; font:600 12.5px/1 inherit;
    cursor:pointer; padding:0; }}
  .linklike:hover {{ color:#8FB8FF; }}
  .switch-mode {{ text-align:center; margin-top:20px; font-size:12.5px; color:#7A7A85; }}
  .back-row {{ margin-bottom:14px; }}
  .back-row button {{
    background:none; border:none; color:#7A7A85; font:500 12.5px/1 inherit; cursor:pointer;
    display:inline-flex; align-items:center; gap:5px; padding:0;
  }}
  .back-row button:hover {{ color:#C5C5CC; }}
  .as-email {{ font-size:12.5px; color:#7A7A85; text-align:center; margin-bottom:18px; }}
  .as-email strong {{ color:#D5D5DA; font-weight:600; }}
  .msg {{ font-size:12.5px; margin-top:12px; text-align:center; min-height:16px; }}
  .msg.err {{ color:#ff7b72; }}
  .msg.ok {{ color:#34C57F; }}
  .otp-code {{ font-size:16px; letter-spacing:4px; text-align:center; }}
  .view {{ display:none; }}
  .view.active {{ display:block; }}
  .spinner {{
    width:14px; height:14px; border-radius:50%; border:2px solid rgba(255,255,255,0.2);
    border-top-color:#fff; animation:spin 0.8s linear infinite; display:inline-block; vertical-align:-2px;
  }}
  @keyframes spin {{ to {{ transform:rotate(360deg); }} }}
  .trust-footer {{
    position:relative; z-index:1; display:flex; align-items:center; justify-content:center; gap:22px;
    flex-wrap:wrap; padding:20px 24px 26px; font-size:12px; color:#6A6A76;
  }}
  .trust-footer .lock {{ display:inline-flex; vertical-align:-2px; margin-right:6px; color:#5A5A66; }}
  .trust-footer a {{ color:#7A7A85; text-decoration:none; }}
  .trust-footer a:hover {{ color:#B5B5BC; text-decoration:underline; }}
  @media (max-width: 900px) {{
    .left {{ display:none; }}
    .page {{ padding:32px 20px; }}
  }}
</style>
</head>
<body>
  <div class="bg-glow"><div class="glow-orb"></div><div class="beam beam-1"></div><div class="beam beam-2"></div><div class="beam beam-3"></div></div>
  <div class="page">
    <div class="left">
      <div class="left-brand"><img src="{_LOGO_URL}" alt="Kryex" /><span>KRYEX</span></div>
      <h1 class="hero">Build. Govern.<br><span class="accent">Ship</span> with confidence.</h1>
      <p class="hero-sub">Kryex Code pairs an autonomous coding agent with execution-level governance — every tool call is policy-checked before it ever runs.</p>
      <div class="feature-list">{_features_html}</div>
    </div>
    <div class="right">
      <div class="card"><div class="body">
        <div class="card-logo"><img src="{_LOGO_URL}" alt="Kryex" /></div>

        <div id="view-email" class="view active">
          <h1 id="hello-title">Welcome back</h1>
          <p class="sub" id="hello-sub">Sign in to continue to Kryex Code.</p>
          <div class="field icon-wrap"><label>Email</label>
            <span class="field-ico"><svg viewBox="0 0 24 24" width="16" height="16" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><rect x="2.5" y="4.5" width="19" height="15" rx="2.5"/><path d="m3 6 9 6.5L21 6"/></svg></span>
            <input type="text" id="f-email" placeholder="you@example.com" autocomplete="off">
          </div>
          <div id="cf-turnstile" style="display:none;margin:12px 0 4px;min-height:65px;"></div>
          <button type="button" class="primary" id="btn-continue"><span>Continue with email</span><span class="arrow">&rarr;</span></button>
          <div class="msg" id="msg-email"></div>
          {_sso_buttons_html() if pv != "email" else ""}
          <div class="switch-mode">
            <span id="switch-copy">Don't have an account?</span>
            <button type="button" class="linklike" id="btn-switch-mode">Sign up</button>
          </div>
        </div>

        <div id="view-signin-pass" class="view">
          <div class="back-row"><button type="button" data-back="view-email">&larr; Back</button></div>
          <h1>Enter your password</h1>
          <p class="as-email">Signing in as <strong id="signin-email-label"></strong></p>
          {_password_field_html("f-pass", "Password")}
          <button type="button" class="primary" id="btn-signin">Sign in</button>
          <div style="text-align:center;margin-top:12px;">
            <button type="button" class="linklike" id="btn-forgot">Forgot password?</button>
          </div>
          <div class="msg" id="msg-signin"></div>
          <div class="switch-mode">
            <span>New to Kryex?</span>
            <button type="button" class="linklike" id="btn-signin-to-signup">Create an account</button>
          </div>
        </div>

        <div id="view-forgot" class="view">
          <div class="back-row"><button type="button" data-back="view-email">&larr; Back</button></div>
          <h1>Reset your password</h1>
          <p class="sub">Enter your account's email. We'll send you a link to choose a new password.</p>
          <div class="field"><label for="f-forgot-email">Email</label>
            <input type="email" id="f-forgot-email" autocomplete="email" spellcheck="false"></div>
          <button type="button" class="primary" id="btn-forgot-send">Send reset link</button>
          <div class="msg" id="msg-forgot"></div>
        </div>

        <div id="view-forgot-sent" class="view">
          <h1>Check your email</h1>
          <p class="sub">If <strong id="forgot-sent-email"></strong> has a Kryex account, a link to reset its password
            is on its way. It works once, for one hour.</p>
          <p class="sub">Nothing arrived after a few minutes? Check spam, or try again.</p>
          <div style="text-align:center;margin-top:12px;">
            <button type="button" class="linklike" data-back="view-email">Back to sign in</button>
          </div>
        </div>

        <div id="view-reset" class="view">
          <h1>Choose a new password</h1>
          <p class="sub">At least 8 characters. Signing in elsewhere with the old password stops working.</p>
          {_password_field_html("f-new-pass", "New password")}
          {_password_field_html("f-new-pass2", "Confirm new password")}
          <button type="button" class="primary" id="btn-reset">Save new password</button>
          <div class="msg" id="msg-reset"></div>
        </div>

        <div id="view-reset-done" class="view">
          <h1>Password updated</h1>
          <p class="sub" id="reset-done-text">Go back to Kryex and sign in with your new password.</p>
        </div>

        <div id="view-otp" class="view">
          <div class="back-row"><button type="button" data-back="view-email">&larr; Back</button></div>
          <h1>Check your email</h1>
          <p class="sub">We sent a verification code to<br><strong id="otp-email"></strong></p>
          <div class="field"><label>Verification code</label>
            <input type="text" id="f-otp" class="otp-code" inputmode="numeric" autocomplete="one-time-code"></div>
          <button type="button" class="primary" id="btn-verify"><span>Verify &amp; continue</span></button>
          <div style="text-align:center;margin-top:12px;">
            <button type="button" class="linklike" id="btn-resend">Resend code</button>
          </div>
          <div class="msg" id="msg-otp"></div>
        </div>

        <div id="view-signup-pass" class="view">
          <h1>Create a password</h1>
          <p class="sub">Last step — this is what you'll sign in with next time.</p>
          {_password_field_html("f-newpass", "Password")}
          {_password_field_html("f-newpass2", "Confirm password")}
          <button type="button" class="primary" id="btn-register">Create account</button>
          <div class="msg" id="msg-signup-pass"></div>
        </div>

        <div id="view-wait" class="view">
          <h1>Finishing up&hellip;</h1>
          <p class="sub"><span class="spinner"></span>&nbsp; Signing you in</p>
        </div>

      </div></div>
    </div>
  </div>
  <div class="trust-footer">
    <span><span class="lock">&#128274;</span>Governed execution — nothing runs without a policy check.</span>
    <a href="https://www.kryexlabs.com/privacy" target="_blank" rel="noopener">Privacy Policy</a>
    <a href="https://www.kryexlabs.com/terms" target="_blank" rel="noopener">Terms of Service</a>
  </div>
<script>
(function() {{
  var SUPABASE_URL = {json.dumps(SUPABASE_URL)};
  var ANON_KEY = {json.dumps(ANON_KEY)};
  var CLOUD_URL = {json.dumps(KRYEX_CLOUD_URL)};
  var STATE = {json.dumps(state)};
  // Cloudflare Turnstile on account creation (app/turnstile.py): '' when not switched on.
  var TS_SITE_KEY = {json.dumps(_turnstile_site_key())};
  var TS_TOKEN = '', TS_WIDGET = null;
  function tsShow(on) {{
    var el = document.getElementById('cf-turnstile');
    if (!TS_SITE_KEY || !el) return;
    el.style.display = on ? 'block' : 'none';
    if (on && TS_WIDGET === null && window.turnstile) {{
      TS_WIDGET = window.turnstile.render('#cf-turnstile', {{
        sitekey: TS_SITE_KEY, theme: 'dark',
        callback: function(t) {{ TS_TOKEN = t; }},
        'expired-callback': function() {{ TS_TOKEN = ''; }},
        'error-callback': function() {{ TS_TOKEN = ''; }}
      }});
    }}
  }}
  function tsReset() {{ TS_TOKEN = ''; if (window.turnstile && TS_WIDGET !== null) window.turnstile.reset(TS_WIDGET); }}
  // Cloudflare's script loads in the background: draw the widget as soon as it arrives if we're signing up.
  window.__kxTsWanted = function() {{ if (mode === 'signup') tsShow(true); }};
  var VERIFIED_URL = {json.dumps(verified_url(state))};
  var ERR_WEB = {json.dumps('&web=1' if str(state or '').startswith(WEB_STATE_PREFIX) else '')};
  var SUSPENDED = 'This account is blocked from Kryex, so it can\u2019t sign in. If you have another account, sign in with that one. If you think this is a mistake, write to support@kryexlabs.com.';
  function authErr(d, fallback) {{
    var m = (d && (d.error_description || d.msg || d.message)) || '';
    return /banned/i.test(m) || (d && d.error_code === 'user_banned') ? SUSPENDED : (m || fallback);
  }}
  var $ = function(id) {{ return document.getElementById(id); }};
  var mode = 'signin';   // 'signin' | 'signup'
  // ?mode=signup (the desktop's "Create account") opens on the sign-up view.
  var INITIAL_MODE = {json.dumps("signup" if mode == "signup" else "signin")};
  var pendingEmail = '';
  var verifiedTokens = null;   // {{access_token, refresh_token, expires_in}} — held between
                                // the OTP step and the password step for a NEW account.

  var VIEWS = ['view-email', 'view-signin-pass', 'view-otp', 'view-signup-pass', 'view-wait',
               'view-forgot', 'view-forgot-sent', 'view-reset', 'view-reset-done'];
  function showView(id) {{
    VIEWS.forEach(function(v) {{ $(v).classList.toggle('active', v === id); }});
  }}
  function setMsg(el, text, ok) {{
    el.textContent = text || '';
    el.className = 'msg' + (ok ? ' ok' : text ? ' err' : '');
  }}
  document.querySelectorAll('[data-back]').forEach(function(b) {{
    b.addEventListener('click', function() {{ showView(b.dataset.back); }});
  }});

  // Eye-toggle: click shows plaintext, click again hides it. Shared across
  // every password field on this page via the shared markup helper.
  document.querySelectorAll('.eye-btn').forEach(function(btn) {{
    btn.addEventListener('click', function() {{
      var input = $(btn.dataset.eyeFor);
      var showing = input.type === 'text';
      input.type = showing ? 'password' : 'text';
      btn.setAttribute('aria-label', showing ? 'Show password' : 'Hide password');
      btn.innerHTML = showing ? {json.dumps(_EYE_ICON)} : {json.dumps(_EYE_OFF_ICON)};
    }});
  }});

  function setMode(m) {{
    mode = m;
    $('hello-title').textContent = m === 'signup' ? 'Create your account' : 'Welcome to Kryex';
    $('hello-sub').textContent = m === 'signup' ? 'Free models, zero setup — takes seconds.' : 'Sign in to continue to Kryex Code.';
    $('btn-continue').textContent = m === 'signup' ? 'Continue with email' : 'Continue with email';
    $('switch-copy').textContent = m === 'signup' ? 'Already have an account?' : "Don't have an account?";
    $('btn-switch-mode').textContent = m === 'signup' ? 'Sign in' : 'Sign up';
    setMsg($('msg-email'), '', false);
    tsShow(m === 'signup');
  }}
  $('btn-switch-mode').addEventListener('click', function() {{ setMode(mode === 'signup' ? 'signin' : 'signup'); }});
  if (INITIAL_MODE === 'signup') setMode('signup');

  async function completeSession(access_token, refresh_token, expires_in) {{
    showView('view-wait');
    try {{
      var r = await fetch(CLOUD_URL + '/auth/oauth/complete', {{
        method: 'POST', headers: {{'Content-Type':'application/json'}},
        body: JSON.stringify({{ state: STATE, access_token: access_token,
          refresh_token: refresh_token, expires_in: expires_in }})
      }});
      var d = await r.json();
      if (d.ok) {{ window.location = VERIFIED_URL; }}
      else {{ window.location = CLOUD_URL + '/auth/error?reason=' + encodeURIComponent(d.error || 'Relay failed') + ERR_WEB; }}
    }} catch (e) {{
      window.location = CLOUD_URL + '/auth/error?reason=' + encodeURIComponent(String(e)) + ERR_WEB;
    }}
  }}

  // Step 1 (both modes): email only. Sign-in reveals a password field next;
  // sign-up creates the account (no password yet — see /signup/request's
  // docstring) and moves straight to the verification code.
  async function continueWithEmail() {{
    var email = ($('f-email').value || '').trim();
    var msgEl = $('msg-email');
    if (!email || email.indexOf('@') === -1) {{ setMsg(msgEl, 'Enter a valid email', false); return; }}
    var btn = $('btn-continue');
    btn.disabled = true;
    pendingEmail = email;
    try {{
      // Work email on an SSO domain: sign in through the organization's
      // identity provider instead of a Kryex password (sign-up too).
      try {{
        var sr = await fetch(CLOUD_URL + '/auth/sso/discover?email=' + encodeURIComponent(email));
        var sd = await sr.json();
        if (sd && sd.sso) {{
          setMsg(msgEl, 'Continuing with ' + (sd.label || 'your organization') + '\u2026', true);
          window.location = CLOUD_URL + '/auth/sso/start?state=' + encodeURIComponent(STATE)
                          + '&email=' + encodeURIComponent(email);
          return;
        }}
      }} catch (e) {{ /* discovery unavailable: fall through to the normal path */ }}
      if (mode === 'signup') {{
        if (TS_SITE_KEY && !TS_TOKEN) {{
          tsShow(true);
          setMsg(msgEl, 'Please complete the security check above.', false); btn.disabled = false; return;
        }}
        var r = await fetch(CLOUD_URL + '/signup/request', {{
          method: 'POST', headers: {{'Content-Type':'application/json'}},
          body: JSON.stringify({{ email: email, turnstile_token: TS_TOKEN }})
        }});
        var d = await r.json();
        tsReset();
        if (!r.ok) {{ setMsg(msgEl, d.detail || 'Sign-up failed', false); btn.disabled = false; return; }}
        $('otp-email').textContent = email;
        setMsg($('msg-otp'), '', false);
        showView('view-otp');
        $('f-otp').focus();
      }} else {{
        $('signin-email-label').textContent = email;
        setMsg($('msg-signin'), '', false);
        showView('view-signin-pass');
        $('f-pass').focus();
      }}
    }} catch (e) {{
      setMsg(msgEl, 'Request failed — ' + e.message, false);
    }}
    btn.disabled = false;
  }}
  $('btn-continue').addEventListener('click', continueWithEmail);
  $('f-email').addEventListener('keydown', function(e) {{ if (e.key === 'Enter') continueWithEmail(); }});

  // Step 2 (sign-in only): password -> straight to session.
  async function signIn() {{
    var pass = $('f-pass').value || '';
    var msgEl = $('msg-signin');
    if (!pass) {{ setMsg(msgEl, 'Enter your password', false); return; }}
    var btn = $('btn-signin');
    btn.disabled = true;
    try {{
      var r = await fetch(SUPABASE_URL + '/auth/v1/token?grant_type=password', {{
        method: 'POST', headers: {{'Content-Type':'application/json', 'apikey': ANON_KEY}},
        body: JSON.stringify({{ email: pendingEmail, password: pass }})
      }});
      var d = await r.json();
      if (!r.ok || !d.access_token) {{
        var m = authErr(d, 'Sign-in failed');
        // Supabase says "Invalid login credentials" both for a wrong password and for an email with no account yet
        // (people who are new often type their email under Sign in). Say what it means and both ways forward,
        // without telling which of the two it is.
        if (/invalid login credentials/i.test(m)) {{
          m = 'That email and password don’t match an account. New to Kryex? Choose Create an account below. '
            + 'Forgot your password? Reset it above.';
        }}
        setMsg(msgEl, m, false);
        btn.disabled = false; return;
      }}
      completeSession(d.access_token, d.refresh_token, d.expires_in);
    }} catch (e) {{
      setMsg(msgEl, 'Request failed — ' + e.message, false);
      btn.disabled = false;
    }}
  }}
  // Someone new who typed their email under Sign in lands on a password field for an account they don't have. One
  // click takes them to account creation with the email kept (the security check shows there when it is on).
  $('btn-signin-to-signup').addEventListener('click', function() {{
    setMode('signup');
    $('f-email').value = pendingEmail || $('f-email').value || '';
    showView('view-email');
    if (!TS_SITE_KEY) {{ continueWithEmail(); }} else {{ $('btn-continue').focus(); }}
  }});
  $('btn-signin').addEventListener('click', signIn);
  $('f-pass').addEventListener('keydown', function(e) {{ if (e.key === 'Enter') signIn(); }});

  // Forgot password: one request, the same answer whether or not the account exists (no probing for accounts).
  $('btn-forgot').addEventListener('click', function() {{
    $('f-forgot-email').value = pendingEmail || $('f-email').value || '';
    setMsg($('msg-forgot'), '', false);
    showView('view-forgot');
    $('f-forgot-email').focus();
  }});
  async function sendReset() {{
    var email = ($('f-forgot-email').value || '').trim().toLowerCase();
    var msgEl = $('msg-forgot');
    if (!/^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$/.test(email)) {{ setMsg(msgEl, 'Enter a valid email address', false); return; }}
    var btn = $('btn-forgot-send');
    btn.disabled = true;
    try {{
      var r = await fetch(CLOUD_URL + '/auth/password/forgot', {{
        method: 'POST', headers: {{'Content-Type':'application/json'}},
        body: JSON.stringify({{ email: email, state: STATE }})
      }});
      var d = await r.json().catch(function() {{ return {{}}; }});
      if (!r.ok) {{ setMsg(msgEl, d.detail || 'Could not send the link. Try again in a minute.', false); btn.disabled = false; return; }}
      $('forgot-sent-email').textContent = email;
      showView('view-forgot-sent');
    }} catch (e) {{
      setMsg(msgEl, 'Request failed — ' + e.message, false);
    }}
    btn.disabled = false;
  }}
  $('btn-forgot-send').addEventListener('click', sendReset);
  $('f-forgot-email').addEventListener('keydown', function(e) {{ if (e.key === 'Enter') sendReset(); }});

  // Opened from the reset email: /auth/login?reset=1#t=<one-time token>. The token stays in the fragment (never sent
  // in a URL to any server or kept in history) and is wiped from the address bar straight away.
  var RESET_TOKEN = '';
  (function() {{
    var h = new URLSearchParams(window.location.hash.replace(/^#/, ''));
    RESET_TOKEN = h.get('t') || '';
    if (RESET_TOKEN) {{
      try {{ history.replaceState(null, '', window.location.pathname + window.location.search); }} catch (e) {{}}
      showView('view-reset');
    }}
  }})();
  async function saveNewPassword() {{
    var a = $('f-new-pass').value || '', b = $('f-new-pass2').value || '';
    var msgEl = $('msg-reset');
    if (a.length < 8) {{ setMsg(msgEl, 'Use at least 8 characters', false); return; }}
    if (a !== b) {{ setMsg(msgEl, "The two passwords don't match", false); return; }}
    var btn = $('btn-reset');
    btn.disabled = true;
    try {{
      var r = await fetch(CLOUD_URL + '/auth/password/set', {{
        method: 'POST', headers: {{'Content-Type':'application/json'}},
        body: JSON.stringify({{ token: RESET_TOKEN, password: a, state: STATE }})
      }});
      var d = await r.json().catch(function() {{ return {{}}; }});
      if (!r.ok) {{ setMsg(msgEl, authErr({{ msg: d.detail }}, 'Could not save the new password.'), false); btn.disabled = false; return; }}
      if (d.signed_in) {{ window.location = VERIFIED_URL; return; }}
      $('reset-done-text').textContent = ERR_WEB
        ? 'Close this window and sign in again on the Kryex page you came from, with your new password.'
        : 'Go back to Kryex Code and sign in with your new password.';
      showView('view-reset-done');
    }} catch (e) {{
      setMsg(msgEl, 'Request failed — ' + e.message, false);
      btn.disabled = false;
    }}
  }}
  $('btn-reset').addEventListener('click', saveNewPassword);
  $('f-new-pass2').addEventListener('keydown', function(e) {{ if (e.key === 'Enter') saveNewPassword(); }});

  // Step 2 (sign-up): verify the emailed code. Success hands back a REAL
  // Supabase session already — held here, not completed yet, until the
  // user picks their actual password in step 3.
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
        setMsg(msgEl, authErr(d, "That code didn't work — check it and try again."), false);
        btn.disabled = false; return;
      }}
      verifiedTokens = {{ access_token: d.access_token, refresh_token: d.refresh_token, expires_in: d.expires_in }};
      setMsg($('msg-signup-pass'), '', false);
      showView('view-signup-pass');
      $('f-newpass').focus();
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

  // Step 3 (sign-up): set the REAL password now that the user is verified
  // and holds a real session — a direct, Supabase-authenticated PUT to
  // their own user record. This endpoint never sees or needs Kryex's own
  // backend at all; it's Supabase's standard "update the signed-in user"
  // call, using the access_token verifyOtp already got back.
  async function registerPassword() {{
    var p1 = $('f-newpass').value || '';
    var p2 = $('f-newpass2').value || '';
    var msgEl = $('msg-signup-pass');
    if (p1.length < 8) {{ setMsg(msgEl, 'Password must be at least 8 characters', false); return; }}
    if (p1 !== p2) {{ setMsg(msgEl, "Passwords don't match", false); return; }}
    var btn = $('btn-register');
    btn.disabled = true;
    try {{
      var r = await fetch(SUPABASE_URL + '/auth/v1/user', {{
        method: 'PUT',
        headers: {{'Content-Type':'application/json', 'apikey': ANON_KEY,
                   'Authorization': 'Bearer ' + verifiedTokens.access_token}},
        body: JSON.stringify({{ password: p1 }})
      }});
      var d = await r.json();
      if (!r.ok) {{ setMsg(msgEl, d.error_description || d.msg || 'Could not set password', false); btn.disabled = false; return; }}
      completeSession(verifiedTokens.access_token, verifiedTokens.refresh_token, verifiedTokens.expires_in);
    }} catch (e) {{
      setMsg(msgEl, 'Request failed — ' + e.message, false);
      btn.disabled = false;
    }}
  }}
  $('btn-register').addEventListener('click', registerPassword);
  $('f-newpass2').addEventListener('keydown', function(e) {{ if (e.key === 'Enter') registerPassword(); }});

  document.querySelectorAll('.sso-btn').forEach(function(b) {{
    b.addEventListener('click', async function() {{
      try {{
        var r = await fetch(CLOUD_URL + '/auth/oauth/init', {{
          method: 'POST', headers: {{'Content-Type':'application/json'}},
          body: JSON.stringify({{ provider: b.dataset.provider, state: STATE }})
        }});
        var d = await r.json();
        if (!d.ok) {{ setMsg($('msg-email'), d.detail || 'Could not start sign-in', false); return; }}
        window.location = d.authorize_url;
      }} catch (e) {{ setMsg($('msg-email'), 'Failed — ' + e.message, false); }}
    }});
  }});
}})();
</script>
</body>
</html>""")


# ── Direct OAuth (Google / Microsoft) — kryex-cloud owns the redirect ────────
# Google's (and Microsoft's) consent screen always shows the domain of the
# ACTUAL redirect_uri — a deliberate anti-phishing safeguard, not a
# branding setting an app name can override. Routing through Supabase's own
# /auth/v1/authorize meant that redirect_uri was Supabase's raw project
# domain (dtbqczgyiqoawmulaean.supabase.co) — accurate, but reads as
# untrustworthy to a real user mid-signup. This section does the OAuth code
# exchange directly with the provider ourselves instead: our own domain
# (auth.kryexlabs.com, a free Railway custom domain — no paid Supabase add-
# on needed) is what the user is asked to trust, because it genuinely is
# where the redirect goes now. Supabase remains the identity store
# underneath — once we have the provider's own verified id_token, we hand
# it to Supabase's grant_type=id_token endpoint, which mints a real session
# without Supabase ever touching the browser. This is also a real step
# toward not being hard-coupled to Supabase: kryex-cloud already holds
# verified identity straight from the provider before Supabase enters the
# picture at all.
#
# GitHub gets the same branded redirect but NOT the id_token shortcut:
# classic GitHub OAuth Apps only issue an access_token for calling GitHub's
# own REST API, never an OIDC id_token. See _finish_github_session below
# for the custom (still fully server-side) path that covers it instead.
#
# Rollout is zero-risk by construction: _direct_oauth_enabled() is only
# true once BOTH env vars for a provider are actually set. Until then,
# oauth_init falls through to the exact same Supabase-relay code that was
# already live and working — nothing about Google's current behavior
# changes until GOOGLE_OAUTH_CLIENT_ID/SECRET are added.
_OAUTH_REDIRECT_BASE = os.environ.get("OAUTH_REDIRECT_BASE_URL", "https://auth.kryexlabs.com").rstrip("/")

_DIRECT_OAUTH = {
    "google": {
        "authorize_url": "https://accounts.google.com/o/oauth2/v2/auth",
        "token_url": "https://oauth2.googleapis.com/token",
        "scope": "openid email profile",
        "supabase_provider": "google",
    },
    "microsoft": {
        "authorize_url": "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
        "token_url": "https://login.microsoftonline.com/common/oauth2/v2.0/token",
        "scope": "openid email profile",
        "supabase_provider": "azure",
    },
    "github": {
        "authorize_url": "https://github.com/login/oauth/authorize",
        "token_url": "https://github.com/login/oauth/access_token",
        "scope": "read:user user:email",
        # No supabase_provider -- GitHub doesn't issue an id_token, so this
        # provider is handled by _finish_github_session's magiclink path
        # instead of the grant_type=id_token shortcut Google/Microsoft use.
    },
}


def _direct_oauth_creds(provider: str) -> tuple[str, str]:
    cid = os.environ.get(f"{provider.upper()}_OAUTH_CLIENT_ID", "")
    secret = os.environ.get(f"{provider.upper()}_OAUTH_CLIENT_SECRET", "")
    return cid, secret


def _direct_oauth_enabled(provider: str) -> bool:
    cid, secret = _direct_oauth_creds(provider)
    return provider in _DIRECT_OAUTH and bool(cid and secret)


def _direct_oauth_redirect_uri(provider: str) -> str:
    return f"{_OAUTH_REDIRECT_BASE}/auth/oauth/direct/{provider}/callback"


def _finish_github_session(gh_access_token: str) -> dict | None:
    """GitHub's classic OAuth Apps issue only an access_token (no OIDC
    id_token), so it can't use Supabase's grant_type=id_token shortcut like
    Google/Microsoft. Instead: fetch the user's GitHub-VERIFIED primary
    email — never an unverified one, that would let anyone claim an email
    they don't actually own — then use Supabase's admin generate_link
    (type="magiclink") + an immediate /auth/v1/verify to mint a real
    session for that email server-side. This is the EXACT same OTP
    primitive already proven live for the signup flow (see
    /signup/request), just consumed internally instead of emailed.
    magiclink auto-creates the account if this is a brand-new email, or
    authenticates the existing one if they'd already signed up some other
    way — same-email linking, the identical rule Supabase's own id_token-
    based providers use. Returns None on any failure (never partial)."""
    try:
        ur = requests.get("https://api.github.com/user",
                          headers={"Authorization": f"Bearer {gh_access_token}",
                                   "Accept": "application/vnd.github+json"}, timeout=15)
        er = requests.get("https://api.github.com/user/emails",
                          headers={"Authorization": f"Bearer {gh_access_token}",
                                   "Accept": "application/vnd.github+json"}, timeout=15)
    except requests.RequestException:
        return None
    if ur.status_code != 200 or er.status_code != 200:
        return None
    emails = er.json() if isinstance(er.json(), list) else []
    verified = [e for e in emails if e.get("verified")]
    primary = next((e for e in verified if e.get("primary")), None) or (verified[0] if verified else None)
    if not primary or not primary.get("email"):
        return None
    return mint_session_for_email(primary["email"].strip().lower())


def mint_session_for_email(email: str) -> dict | None:
    """A real Supabase session for an email address the CALLER has already
    verified (GitHub's verified primary email, or an SSO identity whose token
    and domain app/sso.py checked). Admin generate_link(magiclink) + an
    immediate /auth/v1/verify: creates the account for a new email, or signs
    in the existing one. Returns the session dict, or None (never partial).
    Never call this for an address nobody verified."""
    email = (email or "").strip().lower()
    if not email:
        return None
    from .admin_api import _supabase_admin_headers
    try:
        gl = requests.post(f"{SUPABASE_URL}/auth/v1/admin/generate_link",
                           headers=_supabase_admin_headers(),
                           json={"type": "magiclink", "email": email}, timeout=15)
    except requests.RequestException:
        return None
    if gl.status_code not in (200, 201):
        return None
    otp = gl.json().get("email_otp") or ""
    if not otp:
        return None

    try:
        # "email", not "magiclink" -- confirmed live: generate_link's own
        # `verification_type` in its response can come back "signup" (a
        # brand-new email) or "magiclink" (an existing one) depending on
        # whether the account already existed, but verify's matching type
        # in EITHER case is the generic "email", not whatever generate_link
        # itself reported. Verifying with "magiclink" specifically 403s
        # with "otp_expired" even on a token that's seconds old.
        vr = requests.post(f"{SUPABASE_URL}/auth/v1/verify",
                           headers={"apikey": ANON_KEY, "Content-Type": "application/json"},
                           json={"type": "email", "email": email, "token": otp}, timeout=15)
    except requests.RequestException:
        return None
    if vr.status_code != 200 or not vr.json().get("access_token"):
        return None
    return vr.json()


GOOGLE_TOKENINFO_URL = "https://oauth2.googleapis.com/tokeninfo"


def _mint_from_google_id_token(id_token: str) -> dict | None:
    """A Supabase session for the Google account behind `id_token`, WITHOUT Supabase's public sign-up: Google itself
    confirms the token (issued by Google, for OUR client id, for a verified email), then mint_session_for_email creates
    or signs in the account through the admin API. Strict on purpose -- a forged or foreign token must get nothing.
    None on any doubt (never partial)."""
    cid, _ = _direct_oauth_creds("google")
    if not cid or not id_token:
        return None
    try:
        r = requests.get(GOOGLE_TOKENINFO_URL, params={"id_token": id_token}, timeout=15)
    except requests.RequestException:
        return None
    if r.status_code != 200:
        return None
    try:
        info = r.json()
    except ValueError:
        return None
    if info.get("aud") != cid:
        return None
    if info.get("iss") not in ("https://accounts.google.com", "accounts.google.com"):
        return None
    if str(info.get("email_verified", "")).lower() != "true" or not info.get("email"):
        return None
    return mint_session_for_email(info["email"])


@router.get("/auth/oauth/direct/{provider}/callback")
def direct_oauth_callback(provider: str, code: str = Query(default=""), state: str = Query(default=""),
                          error: str = Query(default=""), request: Request = None):
    """Google/Microsoft/GitHub land the browser here with a real
    authorization `code` (server-side code flow, not the implicit/fragment
    flow the Supabase-relay path uses) — this exchanges it for the
    provider's own token, turns that into a real Supabase session (via the
    id_token shortcut for Google/Microsoft, or _finish_github_session for
    GitHub), and stores it exactly like oauth_complete does for every
    other path."""
    if error:
        why = "You cancelled the sign-in." if error == "access_denied" else f"{provider.title()} returned: {error}"
        return _fail_signin(state, provider, "provider", why, error[:80])
    if not _direct_oauth_enabled(provider):
        return _fail_signin(state, provider, "config", "This sign-in method isn't set up. Try another one.")
    if not code or not state:
        return RedirectResponse(error_url(state, "The sign-in response was incomplete. Try again."))

    cfg = _DIRECT_OAUTH[provider]
    client_id, client_secret = _direct_oauth_creds(provider)
    try:
        tr = requests.post(cfg["token_url"], data={
            "code": code, "client_id": client_id, "client_secret": client_secret,
            "redirect_uri": _direct_oauth_redirect_uri(provider), "grant_type": "authorization_code",
        }, headers={"Accept": "application/json"}, timeout=15)
    except requests.RequestException:
        return _fail_signin(state, provider, "token", f"Couldn't reach {provider.title()}. Try again.")
    if tr.status_code != 200:
        return _fail_signin(state, provider, "token", f"{provider.title()} rejected the sign-in. Try again.",
                            f"status={tr.status_code}")
    token_data = tr.json()

    if provider == "github":
        gh_access_token = token_data.get("access_token") or ""
        if not gh_access_token:
            reason = token_data.get("error_description") or "GitHub rejected the sign-in"
            return _fail_signin(state, provider, "token", reason)
        sd = _finish_github_session(gh_access_token)
        if not sd:
            return _fail_signin(state, provider, "session", "Couldn't verify an email address on your GitHub account.")
    else:
        id_token = token_data.get("id_token") or ""
        if not id_token:
            return _fail_signin(state, provider, "token", "No identity came back from the sign-in. Try again.")
        email = _jwt_email(id_token)
        refused = account_refusal(email)
        if refused:
            return _fail_signin(state, provider, "account", refused, "account refused")
        sr = requests.post(f"{SUPABASE_URL}/auth/v1/token?grant_type=id_token",
                           headers={"apikey": ANON_KEY, "Content-Type": "application/json"},
                           json={"provider": cfg["supabase_provider"], "id_token": id_token}, timeout=15)
        sd = sr.json() if sr.status_code == 200 else {}
        if not sd.get("access_token") and provider == "google":
            # Public sign-ups are switched off in Supabase (that is what stops the direct /auth/v1/signup abuse), so
            # the id_token grant refuses a brand-new Google user. Verify the id_token with Google ourselves and mint
            # the session through the admin API -- the exact path GitHub sign-in already takes.
            sd = _mint_from_google_id_token(id_token) or {}
        if not sd.get("access_token"):
            return _fail_signin(state, provider, "session",
                                "Kryex couldn't finish signing you in. Try again in a minute.",
                                f"id_token_grant={sr.status_code}")

    if not _store_completed_session(state, sd["access_token"], sd.get("refresh_token", ""), sd.get("expires_in"),
                                    ip=_request_ip(request)):
        return RedirectResponse(error_url(state, "This sign-in expired or wasn't confirmed. Start again from Kryex."))
    from . import console_auth
    back = console_auth.console_redirect_for(state)   # "Continue with Google" on the admin console
    return RedirectResponse(back or verified_url(state))


class OAuthInitBody(BaseModel):
    provider: str
    state: str = ""   # reuse an existing pending session (see /auth/session/init)
                      # instead of minting a new one — lets /auth/login carry ONE
                      # state across every path the user might pick (email,
                      # Google, Microsoft, ...) so the desktop's single poll
                      # catches whichever one actually completes.


def _signin_pace(request) -> None:
    """One network starting sign-ins far faster than people do: 429 for a few minutes (app/free_guard.py).
    No request (a direct call, e.g. console_auth's own Google sign-in): nothing to count."""
    if request is None:
        return
    from . import free_guard as _free_guard
    from .client_ip import client_ip as _real_ip
    ip = _real_ip(request)
    with db() as con:
        _free_guard.check_signin(con, ip)


@router.post("/auth/oauth/init")
def oauth_init(body: OAuthInitBody, request: Request = None):
    _signin_pace(request)
    _gc_oauth_store()
    provider = body.provider
    if provider not in _PROVIDERS:
        raise HTTPException(422, "Unknown provider")

    with db() as con:
        existing = con.run("select 1 from kryex.pending_auth_sessions where state = :s",
                           s=body.state) if body.state else []
        state = body.state if existing else secrets.token_urlsafe(24)
        if not existing:
            # A sign-in minted here is tied to whoever started it, like /auth/session/init's (migration 076): before,
            # this path made unbound states, so someone could start one, send a victim the provider's link and
            # collect the victim's session by polling.
            # Only older Kryex Code apps start a sign-in here without a state of their own (migration 087's label).
            from . import client_filter as _cf
            if _cf.has_column(con, "pending_auth_sessions", "app"):
                con.run("insert into kryex.pending_auth_sessions(state, creator_net, app) values (:s, :n, 'desktop')",
                        s=state, n=_net(_request_ip(request)))
            else:
                con.run("insert into kryex.pending_auth_sessions(state, creator_net) values (:s, :n)",
                        s=state, n=_net(_request_ip(request)))

    if _direct_oauth_enabled(provider):
        cfg = _DIRECT_OAUTH[provider]
        client_id, _ = _direct_oauth_creds(provider)
        qs = urlencode({
            "client_id": client_id,
            "redirect_uri": _direct_oauth_redirect_uri(provider),
            "response_type": "code",
            "scope": cfg["scope"],
            "state": state,
            # Several accounts signed in to Google / Microsoft: always ask which one, never silently reuse the last.
            **({"prompt": "select_account"} if provider in ("google", "microsoft") else {}),
        })
        return {"ok": True, "authorize_url": f"{cfg['authorize_url']}?{qs}", "state": state}

    if not _provider_enabled(provider):
        raise HTTPException(409, f"{_PROVIDERS[provider]['label']} sign-in isn't enabled yet")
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
def session_init(request: Request = None, client: str = Query(default=""), bind: str = Query(default=""),
                 src: str = Query(default="")):
    """Mints a fresh pending-session `state` with no provider attached yet —
    the desktop calls this ONCE before opening /auth/login, then polls
    /auth/oauth/poll (already fully provider-agnostic: it just waits for
    ANY tokens to land against this state, however they got there) exactly
    like it already does for Google/Microsoft today."""
    _signin_pace(request)
    _gc_oauth_store()
    state = (WEB_STATE_PREFIX if client == "web" else "") + secrets.token_urlsafe(24)
    # Tied to whoever started it (migration 076): their network, and -- for apps that ask (bind=1) -- a secret only
    # they get back, needed to collect the session.
    poll_key = secrets.token_urlsafe(32) if bind == "1" else ""
    # Which app is signing in (migration 087, app/signin_apps.py): a label for staff views, never a permission.
    from . import signin_apps as _sa, client_filter as _cf, signup_sources as _ss
    app = _sa.label(client, request.headers.get("origin") if request is not None else "")
    # How someone who came straight to the web app found it (signin.js's first-visit note; migration 088): staff views
    # only, /auth/login decides with the website's cookie. Never fails the sign-in.
    note = _ss.app_note(src[:2048]) if src else ""
    with db() as con:
        if _cf.has_column(con, "pending_auth_sessions", "app"):
            with_src = bool(note) and _cf.has_column(con, "pending_auth_sessions", "source")
            con.run(f"""insert into kryex.pending_auth_sessions(state, creator_net, poll_key_hash, app{', source' if with_src else ''})
                       values (:s, :n, :h, :a{', cast(:j as jsonb)' if with_src else ''})""", s=state, n=_net(_request_ip(request)),
                    h=hashlib.sha256(poll_key.encode()).hexdigest() if poll_key else "", a=app, **({"j": note} if with_src else {}))
        else:
            con.run("""insert into kryex.pending_auth_sessions(state, creator_net, poll_key_hash)
                       values (:s, :n, :h)""", s=state, n=_net(_request_ip(request)),
                    h=hashlib.sha256(poll_key.encode()).hexdigest() if poll_key else "")
    return {"ok": True, "state": state, **({"poll_key": poll_key} if poll_key else {})}


# ── a sign-in is tied to whoever started it ─────────────────────────────────────────────────────────────────────────
def _request_ip(request) -> str:
    if request is None:
        return ""
    from .client_ip import client_ip as _real_ip
    ip = _real_ip(request) or ""
    return "" if ip in ("direct", "unknown") else ip


def _net(ip: str) -> str:
    from .free_access import network_prefix
    return network_prefix(ip) if ip else ""


def _is_console_state(con, state: str) -> bool:
    return bool(con.run("select 1 from kryex.admin_login_tickets where ticket = :t and kind = 'console_oauth'", t=state))


def _network_ok(con, state: str, ip: str) -> bool:
    """A browser on `ip` may finish this sign-in: it started on that network, or someone on that network confirmed it.
    States from before migration 076, and the console's own, carry no network: not judged here."""
    r = con.run("select creator_net, confirmed_net from kryex.pending_auth_sessions where state = :s", s=state)
    if not r or not r[0][0]:
        return True
    net = _net(ip)
    return bool(net) and net in (r[0][0], r[0][1])


@router.post("/auth/session/confirm")
def session_confirm(body: dict, request: Request = None):
    """The person in this browser says "yes, I started this sign-in" (shown when the browser is on another network
    than the app that started it). Records this browser's network for that sign-in."""
    _signin_pace(request)
    state = str((body or {}).get("state") or "")[:80]
    net = _net(_request_ip(request))
    with db() as con:
        if not state or not net or _is_console_state(con, state):
            raise HTTPException(400, "This sign-in can't be confirmed.")
        r = con.run("""update kryex.pending_auth_sessions set confirmed_net = :n
                        where state = :s and tokens is null returning state""", n=net, s=state)
    if not r:
        raise HTTPException(404, "This sign-in expired. Start again from Kryex.")
    return {"ok": True}


def _confirm_page(state: str, then_url: str) -> HTMLResponse:
    js_confirm_url = json.dumps(KRYEX_CLOUD_URL + "/auth/session/confirm")
    js_state = json.dumps(state)
    js_then = json.dumps(then_url)
    body = (
        "<h1>Is this you?</h1>"
        "<p>This sign-in to Kryex was started on another network than this browser.</p>"
        "<p><strong>Only continue if you just clicked Sign in in Kryex Code on this computer.</strong> "
        "If someone sent you this link, close this page: they could get access to your account.</p>"
        '<button type="button" class="primary" id="kx-confirm" style="margin-top:16px">Yes, I started this sign-in</button>'
        '<div class="msg" id="kx-msg"></div>'
        "<script>"
        "document.getElementById('kx-confirm').addEventListener('click', async function() {"
        "  var btn = this; btn.disabled = true;"
        "  var r = await fetch(" + js_confirm_url + ", {method: 'POST', headers: {'Content-Type': 'application/json'},"
        "    body: JSON.stringify({state: " + js_state + "})});"
        "  if (r.ok) { window.location = " + js_then + "; return; }"
        "  var d = await r.json().catch(function() { return {}; });"
        "  document.getElementById('kx-msg').textContent = d.detail || 'This sign-in expired. Start again from Kryex.';"
        "  btn.disabled = false;"
        "});"
        "</script>")
    return HTMLResponse(_page("Confirm sign-in", body))


@router.get("/auth/oauth/callback", response_class=HTMLResponse)
def oauth_callback(state: str = Query(default="")):
    """Supabase lands the browser here with the session in the URL FRAGMENT
    (implicit flow) — invisible to this handler. This page's JS reads the
    fragment and posts it to /auth/oauth/complete."""
    safe_state = html.escape(state)
    err_web = "&web=1" if str(state or "").startswith(WEB_STATE_PREFIX) else ""
    body = f"""
      <h1>Finishing sign-in&hellip;</h1>
      <p>One moment.</p>
      <div class="waiting-row" id="status"><span class="spinner"></span> Completing</div>
      <script>
        (function() {{
          var hash = new URLSearchParams(window.location.hash.replace(/^#/, ''));
          var access_token = hash.get('access_token');
          var refresh_token = hash.get('refresh_token');
          var expires_in = hash.get('expires_in');
          var err = hash.get('error_description') || hash.get('error');
          var statusEl = document.getElementById('status');
          if (err || !access_token) {{
            window.location = '{KRYEX_CLOUD_URL}/auth/error?reason=' + encodeURIComponent(/banned/i.test(err || '') ? {json.dumps(ACCOUNT_REFUSED.format(email='this account').replace(' (this account)', ''))} : (err || 'No session returned')) + '{err_web}';
            return;
          }}
          fetch('{KRYEX_CLOUD_URL}/auth/oauth/complete', {{
            method: 'POST', headers: {{'Content-Type':'application/json'}},
            body: JSON.stringify({{
              state: '{safe_state}', access_token: access_token,
              refresh_token: refresh_token, expires_in: expires_in
            }})
          }}).then(function(r) {{ return r.json(); }}).then(function(d) {{
            if (d.ok) {{ window.location = {json.dumps(verified_url(state))}; }}
            else {{ window.location = '{KRYEX_CLOUD_URL}/auth/error?reason=' + encodeURIComponent(d.error || 'Relay failed') + '{err_web}'; }}
          }}).catch(function(e) {{
            window.location = '{KRYEX_CLOUD_URL}/auth/error?reason=' + encodeURIComponent(String(e)) + '{err_web}';
          }});
        }})();
      </script>
    """
    return HTMLResponse(_page("Signing in", body))


def _store_completed_session(state: str, access_token: str, refresh_token: str, expires_in,
                             ip: "str | None" = None, from_browser: bool = False) -> bool:
    """Shared by /auth/oauth/complete (posted from the browser's own JS —
    email sign-in, the OTP flow, and the Supabase-relay GitHub path all go
    through here) and direct_oauth_callback below (Google/Microsoft, once
    kryex-cloud does the code exchange itself). One place that actually
    writes a completed session against a pending state."""
    tokens = {"access_token": access_token, "refresh_token": refresh_token,
             "expires_in": int(expires_in or 3600)}
    with db() as con:
        if from_browser and _is_console_state(con, state):
            # The admin console's sign-ins are completed only by the server's own provider callbacks: a session posted
            # from a browser must never be recorded as a "Google" / "SSO" console sign-in (it skipped two-step).
            return False
        if ip is not None and not _network_ok(con, state, ip):
            return False
        from . import client_filter as _cf
        with_app = _cf.has_column(con, "pending_auth_sessions", "app")
        with_src = with_app and _cf.has_column(con, "pending_auth_sessions", "source")
        row = con.run("update kryex.pending_auth_sessions set tokens = :t "
                      f"where state = :s and tokens is null returning state{', app' if with_app else ''}"
                      f"{', source' if with_src else ''}",
                      t=json.dumps(tokens), s=state)
    if row and with_app:
        # Which app this person signed in from (migration 087): recorded in the background, after Supabase Auth has
        # vouched for the token. The sign-in itself never waits for it.
        from . import signin_apps as _sa
        _sa.note(row[0][1], access_token)
    if row and with_src:
        # Where a NEW person came from (migration 088): the same way, in the background, never waited for.
        from . import signup_sources as _ss
        _ss.note(row[0][2], row[0][1], access_token)
    return bool(row)


@router.post("/auth/oauth/complete")
async def oauth_complete(request: Request):
    body = await request.json()
    from starlette.concurrency import run_in_threadpool
    return await run_in_threadpool(_oauth_complete, body, _request_ip(request))   # database work off the event loop


def _oauth_complete(body: dict, ip: str) -> dict:
    _gc_oauth_store()
    state = body.get("state", "")
    with db() as con:
        if not _network_ok(con, state, ip):
            return {"ok": False, "error": "Confirm this sign-in first: open the sign-in page from Kryex again."}
    ok = _store_completed_session(state, body.get("access_token", ""),
                                  body.get("refresh_token", ""), body.get("expires_in"), ip=ip, from_browser=True)
    if not ok:
        return {"ok": False, "error": "Sign-in session expired — try again"}
    return {"ok": True}


# ── Password reset (forgot password on the hosted sign-in page) ───────────────────────────────────────────────────
RESET_PER_EMAIL_HOUR = 3
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[^@\s]+$")


class ForgotBody(BaseModel):
    email: str
    state: str = ""


def _send_reset_email(email: str, state: str) -> None:
    """Runs in the background: a one-time recovery token from the admin API (no Supabase mailer, no redirect
    allow-list), linked to Kryex's own sign-in page, sent through Kryex's mail route. Never raises."""
    from .admin_api import _supabase_admin_headers, _send_invite_email
    try:
        r = requests.post(f"{SUPABASE_URL}/auth/v1/admin/generate_link", headers=_supabase_admin_headers(),
                          json={"type": "recovery", "email": email}, timeout=15)
        if r.status_code not in (200, 201):
            log.warning("password reset: generate_link answered %s", r.status_code)
            return
        body = r.json()
        token = body.get("hashed_token") or (body.get("properties") or {}).get("hashed_token") or ""
        if not token or (body.get("email") or email).strip().lower() != email:
            log.warning("password reset: no token in the recovery link")
            return
        q = urlencode({"reset": "1", **({"state": state} if state else {})})
        _send_invite_email(email, f"{KRYEX_CLOUD_URL}/auth/login?{q}#t={token}", "", kind="user_password_reset")
    except Exception as e:
        log.warning("password reset email failed: %s", type(e).__name__)


@router.post("/auth/password/forgot")
def password_forgot(body: ForgotBody, request: Request = None):
    """Forgot password. Always the same answer, whether or not the email has an account, so the form can't be used to
    find out who uses Kryex. A link is sent only to an existing account that may sign in (not blocked / suspended),
    at most RESET_PER_EMAIL_HOUR an hour; the IP is paced like every sign-in start."""
    _signin_pace(request)
    email = (body.email or "").strip().lower()
    if not _EMAIL_RE.match(email) or len(email) > 254:
        raise HTTPException(422, "Enter a valid email address")
    # The reset link is never attached to a waiting sign-in any more: anyone can start one, so a genuine reset email
    # could otherwise hand the victim's new session to whoever started it (2026-11-15 audit). Reset, then sign in.
    state = ""
    from . import free_guard as _fg
    with db() as con:
        n = _fg._bump(con, [(f"pwreset:{email}", "date_trunc('hour', now())")]).get(f"pwreset:{email}", 0)
        exists = con.run("select 1 from auth.users where lower(email) = :e and deleted_at is null limit 1", e=email)
        if state and not con.run("select 1 from kryex.pending_auth_sessions where state = :s", s=state):
            state = ""
    if n > RESET_PER_EMAIL_HOUR:
        raise HTTPException(429, "We've sent a few reset links to this address already. Check your inbox, or try again in an hour.")
    if exists and not account_refusal(email):
        from . import notify as _notify
        _notify._run(_send_reset_email, email, state)
    else:
        log.info("password reset requested for an address that gets no link")
    return {"ok": True}


class SetNewPasswordBody(BaseModel):
    token: str
    password: str
    state: str = ""


@router.post("/auth/password/set")
def password_set(body: SetNewPasswordBody, request: Request = None):
    """The new password, with the one-time token from the reset email. Exchanges the token for a session (the token
    is the credential; it works once), sets the password, signs out every other session of the account, and -- when
    the reset started from a sign-in that is still waiting (the app, or a Kryex web page) -- completes that sign-in."""
    _signin_pace(request)
    if len(body.password or "") < 8:
        raise HTTPException(422, "Use at least 8 characters")
    if len(body.password) > 200:
        raise HTTPException(422, "That password is too long")
    if not body.token or len(body.token) > 200:
        raise HTTPException(400, "This reset link is incomplete. Ask for a new one.")
    try:
        vr = requests.post(f"{SUPABASE_URL}/auth/v1/verify", headers={"apikey": ANON_KEY, "Content-Type": "application/json"},
                           json={"type": "recovery", "token_hash": body.token}, timeout=15)
    except requests.RequestException:
        raise HTTPException(502, "Couldn't reach Kryex's sign-in service. Try again.")
    sess = vr.json() if vr.status_code == 200 else {}
    if not sess.get("access_token"):
        msg = str((vr.json() if vr.content else {}).get("msg") or "") if vr.status_code != 200 else ""
        if "banned" in msg.lower():
            raise HTTPException(403, ACCOUNT_REFUSED.format(email="this account").replace(" (this account)", ""))
        raise HTTPException(400, "This reset link has expired or was already used. Ask for a new one.")
    email = str((sess.get("user") or {}).get("email") or "").lower()
    refused = account_refusal(email)
    if refused:
        raise HTTPException(403, refused)
    auth_h = {"apikey": ANON_KEY, "Authorization": f"Bearer {sess['access_token']}"}
    pr = requests.put(f"{SUPABASE_URL}/auth/v1/user", headers=auth_h, json={"password": body.password}, timeout=15)
    if pr.status_code != 200:
        why = str((pr.json() if pr.content else {}).get("msg") or "")
        if "weak" in why.lower() or "short" in why.lower():
            raise HTTPException(422, "Choose a stronger password: longer, and not one you use elsewhere.")
        if "different" in why.lower() or "same" in why.lower():
            raise HTTPException(422, "Choose a password different from your old one.")
        log.warning("password reset: set password answered %s", pr.status_code)
        raise HTTPException(400, "Could not save the new password. Ask for a new link and try again.")
    try:   # every other session of the account ends: whoever had the old password is out
        requests.post(f"{SUPABASE_URL}/auth/v1/logout?scope=others", headers=auth_h, timeout=10)
    except requests.RequestException:
        pass
    log.info("password reset completed")
    signed_in = bool(body.state) and _store_completed_session(body.state, sess["access_token"],
                                                             sess.get("refresh_token", ""), sess.get("expires_in"),
                                                             ip=_request_ip(request), from_browser=True)
    return {"ok": True, "signed_in": bool(signed_in)}


@router.get("/auth/oauth/poll")
def oauth_poll(state: str, poll_key: str = Query(default="")):
    """Single-use: the local extension backend calls this once to collect
    the session, then it's gone — nothing sensitive lingers server-side.
    A sign-in started with a collect key (newer apps) is handed only to whoever has that key; the admin console's own
    sign-ins are never handed out here (they go through /admin/session/exchange)."""
    with db() as con:
        row = con.run("select tokens, poll_key_hash from kryex.pending_auth_sessions "
                      "where state = :s and tokens is not null", s=state)
        if not row or _is_console_state(con, state):
            return {"ok": False, "error": "Not ready yet"}
        want = row[0][1] or ""
        if want and not hmac.compare_digest(want, hashlib.sha256((poll_key or "").encode()).hexdigest()):
            return {"ok": False, "error": "Not ready yet"}
        con.run("delete from kryex.pending_auth_sessions where state = :s", s=state)
    tokens = row[0][0]
    if isinstance(tokens, str):
        tokens = json.loads(tokens)
    if tokens.get("error") and not tokens.get("access_token"):
        # The sign-in failed (see _fail_signin): say why, once, so the caller stops waiting.
        return {"ok": False, "final": True, "error": tokens["error"]}
    return {"ok": True, **tokens}
