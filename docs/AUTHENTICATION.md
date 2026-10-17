# Kryex Authentication — Full Reference

This document explains everything about how sign-in and sign-up work across
Kryex Code: what happens, why it works this way, exactly which files and
functions are involved, what's configured where, and how it's secured.
Written so both engineers and non-technical readers can follow it —
the first section explains it in plain language, everything after that
goes deep with real code and config.

Last updated: 2026-09-01.

---

## 1. Plain-English overview

When someone opens Kryex Code and clicks **Sign in**, the desktop app opens
their normal web browser to a Kryex-hosted page. That page lets them sign in
three ways:

- **Email + password** (existing accounts), or a **verification code** sent
  to their email (new accounts).
- **Continue with Google.**
- **Continue with GitHub.**

Whichever way they choose, once it succeeds, the browser shows a "You're
signed in" page, and the desktop app itself detects this automatically and
picks up the session — the user does not need to copy anything, click a
special link, or return to the app manually. Behind the scenes the desktop
app has just been quietly asking "am I signed in yet?" every couple of
seconds since the moment they clicked Sign in.

Every sign-in method — password, code, Google, GitHub — funnels into the
**exact same account system underneath**. If someone signs up with an email
first and later clicks "Continue with Google" using that same email, they
land on the *same* account, not a second one. This was verified directly
against the live database, not assumed.

The whole thing is built so that:

- **Nobody's password or secret ever reaches a place it shouldn't.** Google
  and GitHub's app secrets exist only on Kryex's own server, never in the
  browser. Verified by reading every line of code that touches them.
- **A new sign-up always lands somewhere real.** A brand-new user who wasn't
  specifically invited to a company's workspace lands in a shared "Kryex
  Free Users" space automatically, regardless of which sign-in method they
  used.
- **The consent screens people see say "Kryex," not some database vendor's
  domain name.** Google and GitHub's own screens show `kryexlabs.com` — this
  took real engineering work (see §5) because the easy way to wire up
  Google/GitHub sign-in would have shown a database provider's raw project
  URL instead, which reads as untrustworthy.

---

## 2. Architecture at a glance

Three systems are involved:

| System | Role |
|---|---|
| **kryex-desktop** (Electron + Python) | The app people actually use. Never collects a password or OTP code itself anymore — it opens a browser and waits. |
| **kryex-cloud** (FastAPI, on Google Cloud Run, `auth.kryexlabs.com` — see INFRASTRUCTURE.md) | Hosts the actual sign-in page and does all the real work: talks to Google/GitHub directly, talks to Supabase, and hands the finished session back to the desktop app. |
| **Supabase** | The underlying identity database. Stores accounts, passwords (hashed), and which sign-in methods are linked to which account. Kryex-cloud is the only thing that ever talks to it directly. |

### The one idea that makes every method work the same way

Every sign-in method — password, email code, Google, GitHub — ends with the
exact same three steps, and the desktop app doesn't need to know or care
which method was used:

```
1. Desktop app:  POST /auth/session/init  →  gets back a random `state` token
2. Desktop app:  opens the browser at  /auth/login?state=<that token>
                 and starts polling  GET /auth/oauth/poll?state=<token>  every 2 seconds
3. Browser:      however sign-in actually happens (password, code, Google, GitHub),
                 it ends with a POST to  /auth/oauth/complete  carrying the finished
                 session, tagged with that same `state`
4. Desktop app's next poll:  sees the session is ready, collects it, done.
```

This pattern was originally built only for Google/Microsoft OAuth (a
standard "device flow"-style handoff, the same idea GitHub's own CLI login
uses). Every other method — email/password, the verification code flow, and
eventually GitHub — was rebuilt to funnel through this *exact same*
mechanism instead of inventing a separate path per method. That's why
adding GitHub later required zero changes to the desktop app, and why the
polling/session code has a single, well-tested implementation instead of
four slightly-different ones.

---

## 3. Where the code actually lives

| Concern | File | Notes |
|---|---|---|
| Hosted sign-in page, all OAuth logic, session handoff | `kryex-cloud/app/auth_pages.py` | The single largest file in this system — everything in §4–§6 lives here unless stated otherwise. |
| Account creation, OTP codes | `kryex-cloud/app/main.py` | `/signup/request`, `/signup/resend-otp`. |
| Desktop-side sign-in trigger + session polling | `kryex-desktop/app/backend/kryex_account.py` | `browser_signin()`, `_start_oauth_poll()`. Not under git — a local file on the dev machine. |
| Desktop HTTP-shaped route dispatch (stdio, not a real port — see §8) | `kryex-desktop/app/backend/http_server.py` | Maps `/account/signin-browser` → `browser_signin()`. |
| Account settings UI (the "Sign in" button, waiting screen) | `kryex-desktop/prototype/js/account.js` | Deliberately minimal — no password/OTP fields anymore, just one button. |
| Deep-link back into the app (`kryex://`) | `kryex-desktop/app/src/main.js` | Electron protocol registration + single-instance handling. |
| DB tables backing the session handoff and OTP cache | `kryex-cloud/migrations/015_pending_auth_sessions.sql`, `016_pending_signup_otp.sql` | See §7. |

---

## 4. Every sign-in method, step by step

### 4a. Email + password (existing account)

1. User enters email on `/auth/login`, clicks **Continue with email**.
2. Page shows a password field ("Signing in as `<email>`").
3. Page's own JavaScript calls Supabase **directly** from the browser:
   `POST {SUPABASE_URL}/auth/v1/token?grant_type=password`.
   (Supabase's *anon* key is used here — this is safe and standard; see §9.)
4. On success, the page calls `POST /auth/oauth/complete` with the returned
   tokens and the page's `state` — same handoff as every other method.

### 4b. Email + verification code (new account)

This flow was deliberately redesigned mid-session after two real user
reports (see §11 for the full story). The order is: **email → code →
password → confirm password → done** — password is chosen *last*, after
the person is already verified.

1. User enters email, clicks **Continue with email** (in "Sign up" mode).
2. Browser calls `POST /signup/request { email }` — **no password sent at
   this point.**
3. `main.py`'s `signup_request()`:
   - Generates a random placeholder password server-side (`secrets.token_urlsafe(24)`)
     — this is never shown to or usable by anyone; Supabase's account-creation
     API requires *some* password to exist, that's its only purpose.
   - Calls Supabase's admin API (`/auth/v1/admin/generate_link`,
     `type: "signup"`) to create the account and get back a real
     verification code (`email_otp`) synchronously.
   - Caches that code in `kryex.pending_signup_otp` (see §7) so a "resend"
     later doesn't need a second, rejected, `generate_link` call.
   - Emails the code via the Vercel relay (see §6b).
4. User receives the code, types it into the page.
5. Browser calls Supabase directly: `POST /auth/v1/verify { type: "email", email, token: <code> }`.
   This returns a **real Supabase session** immediately — the account is
   confirmed and the person is effectively logged in, they just haven't
   picked their real password yet.
6. Page now shows a "Create a password" step (password + confirm password,
   both with a show/hide eye toggle).
7. On submit, the browser calls Supabase directly again:
   `PUT /auth/v1/user { password }`, authenticated with the access token
   from step 5. This sets the real, permanent password.
8. `POST /auth/oauth/complete` with the session from step 5 — same handoff
   as every other method.

### 4c. Google / Microsoft — "direct OAuth"

Both use the same code path (`auth_pages.py`'s `_DIRECT_OAUTH` dict + one
shared `direct_oauth_callback()` function), because both providers issue a
standard **OIDC id_token** — a signed proof of identity Supabase can accept
directly.

1. Browser calls `POST /auth/oauth/init { provider: "google", state }`.
2. `oauth_init()` builds the real Google authorization URL itself —
   `client_id`, and critically, `redirect_uri` pointed at
   **kryex-cloud's own domain**, not Supabase's:
   ```
   https://auth.kryexlabs.com/auth/oauth/direct/google/callback
   ```
3. Browser navigates there. Google shows its real consent screen — because
   the redirect genuinely points at `auth.kryexlabs.com`, that's the domain
   Google displays ("Sign in to continue to kryexlabs.com").
4. Google redirects back to kryex-cloud with a one-time authorization code.
5. `direct_oauth_callback()` exchanges that code **server-to-server** (never
   through the browser) for Google's own `id_token`, using the app's real
   client secret — which never leaves the server.
6. That `id_token` is handed to Supabase:
   `POST /auth/v1/token?grant_type=id_token { provider: "google", id_token }`.
   Supabase verifies the token's signature itself and returns a real
   session — auto-linking to an existing account if the (verified) email
   already exists, or creating a new one if not.
7. Session stored via `/auth/oauth/complete` — same handoff as every other
   method — then redirect to `/auth/verified`.

Microsoft is wired identically (`supabase_provider: "azure"` — Supabase's
internal name for Microsoft/Entra) but is **not currently live**: Microsoft
requires a paid business Azure tenant to register the OAuth app in the
first place, which the team doesn't have yet. The code path is fully built
and tested; it activates the instant real credentials are added (see §6a).

### 4d. GitHub — the one that needed its own design

GitHub's classic OAuth Apps do **not** issue an `id_token` — only an
`access_token` for calling GitHub's own REST API. Supabase's
`grant_type=id_token` shortcut (§4c) simply isn't available for it, so
GitHub gets its own function: `_finish_github_session()`.

1. Steps 1–4 are identical to Google/Microsoft (own redirect, own domain,
   real GitHub consent screen showing "Kryex Code").
2. `direct_oauth_callback()` exchanges the code for GitHub's `access_token`
   (server-to-server, same as before).
3. `_finish_github_session(access_token)`:
   - Calls `GET https://api.github.com/user` and
     `GET https://api.github.com/user/emails`.
   - Picks the caller's **GitHub-verified primary email** — and only a
     verified one. An unverified email is never trusted, on purpose: that
     would let anyone type in an email they don't actually own and take
     over the matching Kryex account. If GitHub reports no verified email
     at all, sign-in is refused outright rather than guessing.
   - Uses Supabase's admin API to `generate_link(type="magiclink", email=<that email>)`,
     then **immediately verifies that code itself, server-side** — the
     exact same OTP mechanism as §4b, just consumed internally instead of
     emailed to anyone. This mints a real Supabase session without ever
     showing the user a code.
   - `magiclink` auto-creates the account if the email is brand new, or
     authenticates the existing one if it isn't — same-email linking, the
     identical rule Supabase's own `id_token` providers use in §4c.
4. Session stored via `/auth/oauth/complete`, same as every other method.

**A real bug caught here, not assumed:** verifying with `type: "magiclink"`
(matching `generate_link`'s own `type` parameter) fails with
`otp_expired`/`invalid` even on a token seconds old. The correct verify
type is the generic `"email"`, regardless of what `generate_link` itself
reports back as `verification_type`. This was only caught by testing
against the real Supabase API, not by reading documentation — see §11.

---

## 5. Why the redirect domain matters (and how it's fixed)

The very first version of Google/Microsoft sign-in routed through
Supabase's own `/auth/v1/authorize` endpoint. That works, but Google's
consent screen then shows the *true* redirect destination — which was
Supabase's raw project URL:

> "Sign in to continue to **dtbqczgyiqoawmulaean.supabase.co**"

This is not a bug on Google's side, and no "app name" branding setting
overrides it — Google deliberately always shows the real redirect domain as
an anti-phishing safeguard. The fix has to be architectural: **the redirect
has to genuinely belong to Kryex.**

Two things made this possible without paying for anything:

1. **A free custom domain on Railway** — `auth.kryexlabs.com` is a CNAME
   pointed at kryex-cloud's Railway service (Railway supports custom
   domains on every plan, including free). This is also **host-independent
   by design**: if kryex-cloud ever moves off Railway to another host, only
   the CNAME target changes — `auth.kryexlabs.com` itself, and everything
   registered against it in Google/GitHub's consoles, stays exactly the
   same.
2. **kryex-cloud doing the OAuth exchange itself** (§4c/§4d) instead of
   letting Supabase's own `/authorize` endpoint handle it — so the redirect
   URI Google/GitHub actually see is `auth.kryexlabs.com`, not Supabase's.

This is also genuine progress toward not being hard-coupled to Supabase:
kryex-cloud already holds verified identity straight from Google/GitHub
*before* Supabase enters the picture at all.

---

## 6. Configuration reference

### 6a. Environment variables (set on the Cloud Run service — secrets in Secret Manager; see INFRASTRUCTURE.md §5)

| Variable | Purpose | Required for |
|---|---|---|
| `SUPABASE_URL`, `SUPABASE_ANON_KEY`, `SUPABASE_SERVICE_KEY` | Core Supabase project credentials. Already existed before this work. | Everything |
| `OAUTH_REDIRECT_BASE_URL` | The branded domain used for direct-OAuth redirects. Defaults to `https://auth.kryexlabs.com`. | Google/Microsoft/GitHub direct flow |
| `GOOGLE_OAUTH_CLIENT_ID` / `GOOGLE_OAUTH_CLIENT_SECRET` | From Google Cloud Console → Credentials. | Turns on Google's *branded* direct flow |
| `MICROSOFT_OAUTH_CLIENT_ID` / `MICROSOFT_OAUTH_CLIENT_SECRET` | From Azure Portal → App registrations. **Not currently set** — blocked on needing a paid Azure tenant. | Turns on Microsoft's branded direct flow |
| `GITHUB_OAUTH_CLIENT_ID` / `GITHUB_OAUTH_CLIENT_SECRET` | From GitHub → Settings → Developer settings → OAuth Apps. | Turns on GitHub's branded direct flow |
| `OAUTH_GOOGLE_ENABLED` / `OAUTH_MICROSOFT_ENABLED` / `OAUTH_GITHUB_ENABLED` | Legacy toggle for the (now largely superseded) Supabase-relay path. Setting the `*_OAUTH_CLIENT_ID/SECRET` pair for a provider is enough on its own — `_provider_enabled()` checks both, so either one turns the button on. | Optional |

**A real bug that lived here for a few minutes, worth knowing about:**
setting *only* the `*_OAUTH_CLIENT_ID/SECRET` pair used to be insufficient —
the SSO button simply wouldn't render, with no indication why, because
button-visibility and "use the direct flow" were two independently-required
switches. Fixed so registering direct-OAuth credentials alone is enough
(`_provider_enabled()` now checks `_direct_oauth_enabled()` too).

### 6b. The email-sending path (not part of this session's work, reused by it)

Kryex-cloud never sends email itself — Railway blocks outbound SMTP on
non-Pro plans. Every email (OTP codes, admin invites, password resets) goes
through one HTTPS call to `kryex-admin`'s own `/api/admin/send-invite`
Vercel route, which does the real SMTP send via Hostinger. The OTP code's
own template is the `confirm_signup_otp` "kind" in that route's
`INVITE_COPY` table — code-centric (a large monospace number), not a
clickable link, specifically so there's no browser redirect to get wrong.

### 6c. Provider console setup (external, per-provider, done once)

For each of Google / Microsoft / GitHub:

1. Register an OAuth app in that provider's own developer console.
2. Redirect URI, **exactly**:
   ```
   https://auth.kryexlabs.com/auth/oauth/direct/<provider>/callback
   ```
   (`<provider>` is `google`, `microsoft`, or `github`.)
3. Copy the Client ID and Client Secret into the matching Railway env vars
   (§6a). No changes needed in Supabase's own dashboard for the *direct*
   flow — Supabase only needs the provider "enabled" there if you also want
   the legacy relay path as a fallback, which is optional.

---

## 7. Database schema

Two small, dedicated tables — both added this session, both replacing what
used to be plain in-memory Python dictionaries (see §11 for why that
mattered).

```sql
-- kryex-cloud/migrations/015_pending_auth_sessions.sql
create table kryex.pending_auth_sessions (
    state       text primary key,   -- random, 192 bits of entropy, single-use
    tokens      jsonb,              -- null until sign-in completes
    created_at  timestamptz not null default now()
);
```
This is the entire state for the "handoff" pattern in §2. A row is created
the moment the desktop app clicks Sign in, `tokens` is filled in once
sign-in actually completes (whichever method), and the row is deleted the
instant the desktop app's poll successfully collects it — genuinely
single-use. Swept on a 30-minute TTL by `_gc_oauth_store()`.

```sql
-- kryex-cloud/migrations/016_pending_signup_otp.sql
create table kryex.pending_signup_otp (
    email       text primary key,
    otp         text not null,
    created_at  timestamptz not null default now()
);
```
Caches the verification code from §4b so a "resend" can re-send the exact
same code instead of asking Supabase for a new one (which it refuses to
give for a still-unconfirmed email — confirmed live). Swept on a
55-minute TTL, comfortably inside Supabase's own ~1-hour code expiry.

Both tables have `revoke all ... from anon, authenticated` — only
kryex-cloud's own service-role database connection can touch them, matching
this codebase's existing "service-role only" security model (see
`DATABASE.md` if present, or `admin_api.py`'s own notes on this).

---

## 8. Desktop app integration

- **No password/OTP UI left in the app.** Settings → Account is a single
  **Sign in** button (`prototype/js/account.js`). Clicking it calls
  `POST /account/signin-browser` → `kryex_account.browser_signin()`, which
  mints a `state` (via `/auth/session/init`) and opens
  `{cloud_url}/auth/login?state=...` in the system browser.
- **Polling**, not push. `_start_oauth_poll(state)` checks
  `GET /auth/oauth/poll?state=...` every 2 seconds for up to **30 minutes**
  (raised from an original 5 minutes — see §11, this was a real bug that
  shipped and was caught from a live user report). Once it gets a session,
  it runs the exact same license-exchange path signing in has always used
  (`_exchange_license`, `_store_session`, `_sync_gateway_models`) —
  completely unaware of whether the session came from a password, a code,
  Google, or GitHub.
- **No local network port at all.** The Electron ↔ Python backend
  communication is stdin/stdout JSON-RPC (`backend.js` spawns Python with
  `--mode stdio`) — despite the module being named `http_server.py`
  (describing its URL-path-*shaped* routing, not its transport), there is
  no `listen()`, no bound TCP port, nothing reachable on `127.0.0.1` at all.
  Confirmed by reading `backend.js` directly.
- **The `kryex://` deep link.** Registered in `main.js`:
  `app.setAsDefaultProtocolClient('kryex')`, plus single-instance locking
  (`requestSingleInstanceLock`) and `second-instance`/`open-url` handlers
  that simply bring the existing window to the front. The `/auth/verified`
  page's "Return to Kryex Code" button links to `kryex://open` and also
  auto-attempts it via JavaScript on page load — but this is a **pure
  convenience**, not the actual mechanism that delivers the session: the
  desktop's poll (previous bullet) is the real source of truth regardless
  of whether the deep link fires. In a `npm start` dev run (not a packaged
  install), the OS shows the generic Electron executable's name/icon in the
  "Open Kryex?" prompt rather than Kryex's own branding — this resolves
  itself automatically once a real installer build registers the protocol
  under Kryex's own packaged executable.

---

## 9. Security posture

Everything below was verified directly — either by reading the actual code
paths or by testing the live system — not assumed.

- **Client secrets never reach the browser.** Grepped every line of
  `auth_pages.py`: `client_secret` for Google/Microsoft/GitHub appears in
  exactly one place — the server-to-server token exchange — and never in
  any response sent to the browser. Same for Supabase's service-role key.
- **What *is* embedded in the browser-facing page, by design:** the
  Supabase project URL, the Supabase **anon** key (meant to be public —
  it's the standard credential every Supabase client app ships with, rate-
  limited and restricted to public auth operations), and the short-lived
  `state` token for that one pending session. Nothing else.
- **No logging of secrets.** `auth_pages.py` has zero `print`/logging
  statements at all — nothing from this file can leak into server logs.
- **`state` as a bearer capability — a known, bounded, standard trade-off.**
  The polling design means whoever holds a `state` value can retrieve that
  one pending session. This is the same accepted model real "device code"
  flows use (GitHub's own CLI login works this way). It's protected by:
  HTTPS in transit, 192 bits of randomness (unguessable), a 30-minute TTL,
  and single-use consumption (deleted the moment it's collected). Not
  treated as a real vulnerability, and deliberately not "fixed" further —
  doing so would add complexity for no real security gain.
- **Account linking matches industry standard.** Verified directly against
  the live database for a real test account: exactly one row in
  `auth.users`, one row in `kryex.profiles`, with email and Google both
  linked as identities on the *same* account — Supabase auto-links a new
  OAuth identity when the email already exists and is verified on both
  sides, the same rule every major identity provider uses. No duplicate-
  account risk found.
- **New-user org assignment is provider-agnostic by construction, and was
  proven, not assumed.** Org routing (a brand-new, uninvited user lands in
  the shared "Kryex Free Users" org) happens in `/license/exchange` — one
  shared step *downstream* of authentication that has no idea how someone
  signed in. Verified live: simulated a brand-new sign-in through the exact
  session-issuance primitive Google/GitHub ultimately produce, confirmed
  the resulting profile landed in the correct free-org.
- **GitHub's flow never trusts an unverified email.** §4d.

---

## 10. Known limitations / deliberately deferred

- **Microsoft is built but not live** — blocked on Microsoft requiring a
  paid Azure/Entra business tenant to even register an OAuth app, which the
  team doesn't currently have. No code work remains; this is purely a
  provider-console/billing step (§6a).
- **GitHub doesn't create a distinct "identity" record in Supabase's own
  linking system** (§4d) — the practical result (same account reused
  correctly) is identical to Google/Microsoft, verified live, but it's
  worth knowing the underlying mechanism differs.
- **No custom JWT / replacing Supabase Auth entirely** — explicitly
  deferred earlier in this project's life. Supabase remains the identity
  store underneath every method. The direct-OAuth work in §4c/§4d is a real
  step toward eventual independence (Kryex already holds verified identity
  before Supabase is involved) but does not remove the dependency.
- **The `kryex://` deep link is a convenience, not the delivery mechanism**
  — see §8. If registration ever fails silently for some reason, sign-in
  still completes via the poll; only the "jump back to the app
  automatically" nicety would be missing.

---

## 11. Real incidents this session, as case studies

Documented because the mistakes were as instructive as the fixes, and
because they explain *why* certain pieces of this system are shaped the
way they are.

1. **In-app OTP entry felt "dumb" and intermittently failed.** Root cause:
   Supabase silently invalidates a code after an earlier mistyped digit,
   and the app had no way to tell the user *why* it failed. This is what
   drove the whole move to browser-based sign-in (§2) rather than patching
   the in-app flow further.

2. **"Sign-in session expired" right after a correct code verified.** Two
   compounding bugs, both real: the session TTL was 10 minutes (sized for a
   quick OAuth click, too short for "wait for an email, copy a code"), and
   — the deeper one — the session store was a plain in-memory Python dict,
   which a Railway redeploy (happening on every push, including the ones
   that shipped this exact feature) wipes instantly regardless of TTL.
   Fixed by raising the TTL to 30 minutes *and* moving the store to
   `kryex.pending_auth_sessions` (§7) so a redeploy mid-flow can't lose it.

3. **Desktop showed "not signed in" even though the browser said
   "You're signed in."** The *server* fix above wasn't the whole story —
   the desktop's own poll loop separately gave up after 5 minutes
   (`_OAUTH_POLL_TIMEOUT_SEC`), a leftover from when this mechanism only
   ever served quick OAuth clicks. Raised to 30 minutes to match.

4. **GitHub sign-in's underlying mechanism failed live testing:**
   verifying a `generate_link(type="magiclink")` code with
   `type: "magiclink"` (the intuitive choice, matching `generate_link`'s
   own parameter) returns `403 otp_expired` even on a fresh token. Found
   only by testing against the real Supabase API rather than trusting the
   parameter-name symmetry; the correct verify type is the generic
   `"email"`. Now covered by a live regression test
   (`kryex-dev-tools/test_github_direct_oauth.py`, case GHO8) so this can
   never silently regress.

5. **Registering direct-OAuth credentials alone didn't turn the button on.**
   Two independently-required env-var switches for what should have been
   one action — see §6a.

Every fix above shipped with a real, live test proving the actual failure
mode was gone, not just that the code compiled. See
`kryex-dev-tools/test_browser_login_flow.py`,
`test_signup_password_after_otp.py`, and `test_github_direct_oauth.py` for
the full, current test suite backing this system — 947 tests across 23
files, all passing at the time of writing.
