# Kryex editions: Individual and Enterprise

One codebase per product (Kryex Code desktop, the web version, Kryex Server, Kryex Admin). Two editions of it, chosen
**per organization** by the server and sent to every client in the manifest. No forks: a fix lands once, for both.

| | Individual (self-serve) | Enterprise (governed) |
|---|---|---|
| Who decides | The person, for themselves | The organization's admins |
| Catalog connectors | Connect themselves | Admin decides who may connect |
| Their own MCP servers (remote URL) | Add, test and use them themselves | Only admins register MCP servers; per-engineer grants |
| Local MCP servers (run on the laptop) | Add them in Kryex Code | Off unless an admin allows them |
| Plugins | Install themselves | Admin approves and assigns |
| Browser / web search | On, the person's own permission mode only | Admin grants, domain rules, approvals |
| Access requests to an admin | Never shown | As today |
| Models | Kryex Pass (pay Kryex, all models) or own keys | Own keys / company endpoint |
| Runs | Kryex cloud: desktop + web version | Kryex cloud, self-hosted VPC, air-gapped |
| Admin side | Personal Account page (connections, plugins, usage, billing); Kryex staff use the platform console | Full Kryex Admin |

## 1. How the edition is chosen

`app/editions.py` is the only place that answers "which edition is this person in?":

- `orgs.settings.edition` = `"individual"` or `"enterprise"`.
- Not set: `"individual"` for the free-users org (`policy.FREE_ORG`), `"enterprise"` for every other org. So every
  existing company org stays governed with no data change, and nothing an individual can do depends on a new row.
- A self-hosted build (`KRYEX_EDITION=enterprise`) answers `"enterprise"` for every org, whatever the settings say.

Everything else asks `editions.self_serve(con, org_id)` / `editions.for_org(...)`. New "is this the free org?" checks
for governance are not allowed; the existing ones (free models, free plan safety, top-ups) are about Kryex's own free
models and stay as they are.

The manifest carries `edition: {"name", "self_serve", "features": {...}}` so the desktop and the web version follow
the same decision. A client that doesn't know the field behaves exactly as today (governed), which is the safe side.

## 2. What "self-serve" changes, and what it never changes

Changes (individual edition only):
- Personal MCP servers: `POST/GET/DELETE /v1/me/mcp-servers` (+ test, + OAuth). The person's own connections, their own
  credentials, their own tools. In the enterprise edition these endpoints answer 403 `edition_governed`.
- No admin access requests: the desktop hides "Request access" and the agent's request-access tools; the person's
  own permission mode (Ask / Auto / Bypass) is the gate, as in Claude Code.
- Plugins installed by the person (plugin work, after this foundation).

Never changes, in any edition:
- Kryex's platform safety: blocked networks and accounts, free-model rules, rate limits, the circuit breaker, Kryex
  Code-only clients. Self-serve means "no admin of your own", not "no rules".
- Every tool call is still decided and audited server-side for Kryex-hosted credentials (so the web version and the
  desktop see the same connections, and abuse can be stopped).
- Enterprise behaviour. The enterprise suite (`kryex-dev-tools/test_editions_enterprise_gate.py`) must pass before any
  server deploy or desktop release: governed orgs still need grants, approvals still hold calls, personal MCP is
  refused, the manifest says `self_serve: false`.

## 3. Credentials: where they live

Same split as Claude: remote connections live on the server so every client (desktop, web, phone) can use them; things
that run on one laptop keep their secrets on that laptop.

| Kind | Stored | Why |
|---|---|---|
| Catalog connectors, personal remote MCP servers (OAuth tokens, API keys, headers) | Kryex Server, encrypted | Must work in the web version and on every device |
| Local MCP servers (stdio, launched on the laptop) | That laptop only (DPAPI / Keychain via `kryex_secrets`) | They can't run in a browser anyway |
| Enterprise connections | The org's Kryex Server (their VPC when self-hosted) | Admin-owned |

Encryption on the server (`crypto_vault.py`, AES-256-GCM, envelope):
- Today: one data key per org, wrapped by `KRYEX_MASTER_KEY_B64`. All individuals share the free org's key.
- Individual edition: **one data key per person** (`kryex.user_data_keys`, AAD = user id), so one person's secrets are
  never decrypted with another's key, and deleting an account can destroy its key (crypto-shredding).
- The master key moves to Google Cloud KMS through the existing `MasterKeyProvider` seam (`KRYEX_KMS_KEY`), env key
  kept as the fallback and for self-hosted installs without a KMS.
- Wording we use: "encrypted with a key of your own, decrypted only at the moment of use." Not "end-to-end": the server
  has to use the credential to make the call.

## 4. Kryex Pass (cloud only)

Pay Kryex, every model enabled. Builds on what exists: per-call cost (`gateway_usage.cost_usd`), quotas, top-ups.
Adds a prepaid credit ledger and payments (Razorpay/UPI first). Lives in cloud-only code: a self-hosted build never
contains billing.

## 5. Data for "help Kryex improve" (individual edition only)

Off by default. A person can opt in ("Help improve Kryex by sharing usage data"); the EULA is updated before it ships.
Never in the enterprise edition, never for design partners' work accounts, and the opt-in can be withdrawn. RAG over a
person's own code runs on their machine and collects nothing.

## 6. Order of work

1. Desktop 0.2.39 (automatic updates) — released 2026-11-15, so later desktop changes reach people by themselves.
2. Foundation: `editions.py`, the manifest field, the enterprise gate suite, desktop + web follow `self_serve`.
3. Per-person data keys; personal remote MCP servers (API: add / test / list / remove / call) + Settings UI.
4. Local MCP servers in Kryex Code (individual edition; enterprise only if an admin allows).
5. Plugins (Claude Code plugin format): free install for individuals, admin-approved for enterprise.
6. Kryex Pass. 7. Opt-in data, skills / Kryex Cowork.

## 7. Release channels

- Cloud + individual desktop: ship when ready (automatic updates since 0.2.39).
- Self-hosted enterprise: a pinned, slower channel (monthly), only builds that passed the enterprise gate.
