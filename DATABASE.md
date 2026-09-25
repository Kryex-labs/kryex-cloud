# Kryex Cloud — Database Reference

Everything lives in the **`kryex`** schema on Supabase Postgres, cleanly
separated from Supabase's `auth` and `public`. Identity is owned by Supabase
Auth (`auth.users`); every kryex table keys people by that uuid. The schema is
**service-role only** — every migration ends with
`revoke all ... from anon, authenticated`, so PostgREST/browser access is
impossible by construction; only the FastAPI backend (via `DATABASE_URL`)
touches these tables.

Migrations: `migrations/00X_*.sql`, applied with
`python scripts/apply_migration.py migrations/00X_name.sql`. All migrations
are idempotent (`if not exists` + guarded seeds) — re-running is safe.

---

## 1. Identity & licensing (001, 002)

| Table | What it holds | Notes |
|---|---|---|
| `profiles` | One row per user: `user_id` (= `auth.users.id`), `email`, `status`, `org_id` (006) | **The hub** — nearly every table FKs here. `status='suspended'` blocks gateway calls immediately (re-checked live per request, not per license TTL). |
| `entitlements` | Tier grants: `tier` (free/pro/enterprise), `source`, `starts_at`/`ends_at` | Latest non-expired row wins → tier claim in the license JWT. |
| `coupons` | Prepaid entitlement codes | Redeemed via `/coupons/redeem`; single-use (`redeemed_by`). |

## 2. Model gateway (001, 003, 004, 005)

| Table | What it holds | Notes |
|---|---|---|
| `gateway_models` | Admin-managed model catalog: `key` (public id like `kryex/opus-4.5`), upstream `base_url`/`upstream_model`/`api_key`, `kind` (openai/anthropic), `enabled`, `open_to_all` | Upstream keys deliberately live here (runtime rotation without redeploy); service-role-only + masked in the admin API. |
| `user_model_access` | Per-user model grants | Access rule (018): `enabled AND (a grant row OR (open_to_all AND the model is in the user's own org))`. |
| `user_model_quota` | **Per-user per-model override**: `limit_tokens` (0 = unlimited), `reset_hours`, rolling `window_start`/`tokens_used` | When a row exists it REPLACES the tier default for that model. Window resets lazily on next check — no cron. |
| `quota_counters` | Tier-default daily counter: `(user_id, day) → tokens_used` | Midnight-UTC calendar day; only used when no override row exists. |
| `gateway_usage` | Per-call usage log: model, tokens in/out, duration, status | Feeds `/admin/usage/summary`. |
| `access_requests` | Model access requests from the extension (429 card) | One pending per (user, model) via partial unique index. Auto-resolved when the admin grants. |
| `telemetry_events` | Extension telemetry (opt-in) | Not governance data. |

### Tenant-scoped models (018)

Models belong to a tenant. `gateway_models` gained (all additive):

| Column | Meaning |
|---|---|
| `org_id` | The owning org (`orgs.id`). `open_to_all` now means "everyone in the OWNING org". `null` = an old shared model, visible under the old rule to all orgs (read-only for tenant admins). |
| `provider` | What the admin picked on the LLM config page (`openrouter`, `azure-openai`, ...). `kind` stays the wire protocol the gateway uses: `openai`, `anthropic`, `gemini`, `azure-openai`. |
| `extra_headers` | jsonb: custom request headers sent upstream on every call (APIM, corporate gateways). Values are secrets: never returned by any API. |
| `inputs` | `text`, `image`, `image+pdf`, or empty (unknown: clients keep their own guess). |

- **Configure is not expose.** A model created in the console is `enabled = false`. Turning it on gives it to the whole
  org (`open_to_all`), or only to users granted it (`user_model_access`).
- An explicit grant is always honoured, even across orgs, so access an admin already gave never silently disappears.
  New grants are only allowed for a model of the caller's own org (or a shared one) and a user of the caller's org.
- Every admin endpoint resolves the org from the admin's identity (`_caller_org`), never from the client. Another org's
  model answers 404, exactly like a model that does not exist.
- Server-side calls to an admin-typed endpoint (Test connection, Search models) refuse private/internal addresses and
  never follow redirects (`app/model_config.py: guard_url`).
- Public ids are unique across all tenants: `<org model_prefix or slugged org name>/<slug>` (`orgs.settings.model_prefix`;
  `kryex` for the `kryex-free-users` org).
- `scripts/convert_models_to_orgs.py` (one-time, already run): gave the six original models an owner and added explicit
  grants so no existing user gained or lost access (it compares every user's access before and after, and rolls back on any difference).

## 3. Org structure & RBAC (006)

| Table | What it holds | Notes |
|---|---|---|
| `orgs` | Tenant root | Seeded: `00000000-…-0001` "Default Organization". Single-tenant installs still carry it so the model is identical everywhere. |
| `scopes` | Hierarchy containers: org → dept → team → project (`parent_id` chain) | Seeded root scope `00000000-…-0002`. Grants/bindings attach at any level. |
| `groups`, `group_members` | Local groups today; mirrored IdP groups when SSO/SCIM lands (`source`, `external_id`) | Grants prefer groups over individuals. |
| `roles` | Permission bundles; `org_id NULL` = built-in | Seeded: `org_admin`, `policy_admin`, `team_admin`, `developer`, `auditor`. `permissions` is jsonb so new permissions never need a migration. |
| `role_bindings` | (user\|group) × role × scope | The org chart reads placement from here (a user's binding scope = their team on the chart). |
| `delegations` | Bounded admin slices for managers: `grantee` × `scope_id` × `ceilings` jsonb (`{connection_id: max_capability}`) + `redelegable`, `expires_at` | Managers may grant only inside their scope, at/below their ceiling, never to themselves. Grants created under a delegation carry `delegation_id` — the audit chain. |

## 4. Connection registry & grants (006)

| Table | What it holds | Notes |
|---|---|---|
| `connections` | Admin-registered integrations: `type` (`postgres` today, `generic_mcp` next), endpoint, `credentials` jsonb, `status` | Connection is live-tested before insert. Credentials never reach clients or model context; `vault_ref` is the seam for real KMS later. |
| `connection_tools` | Tools each connection exposes: `tool_name`, `schema_json`, `op_class` (read/write/admin/**unknown** = classified per call), `status` | **Drift quarantine**: new/changed tools from an upstream refresh get `status='quarantined'` → resolve as capability NONE until an admin re-approves. Builtin postgres `query` tool starts active (admin explicitly registered it). |
| `grants` | **The atomic policy unit**: (principal × resource × capability × scope × conditions), `approve_first`, soft revoke (`revoked_at`) | Capability ladder: none < read < write < admin. Explicit `none` = deny that beats everything. One active grant per (user, connection) — creating a new one auto-revokes the prior (`revoked_by='admin (superseded)'`) so history stays queryable. |
| `approvals` | Two kinds: `access_request` ("give me READ on orders-db") and `action_approval` (an approve-first call held by the proxy) | `subject` jsonb carries full context. One pending access request per (user, connection) enforced in the API. |
| `manifest_versions` | Per-user manifest version counter | Bumped on any grant/connection change; live sessions refetch when stale. |
| `audit_events` | **Append-only** event spine: actor, kind, payload jsonb, `prev_hash`/`hash` | Hash-chained per `session_id` (or org-wide for admin events): `hash = sha256(prev_hash + kind + actor + payload)`. Nothing ever updates or deletes rows here. |
| `policy_bundles` | Signed terminal-policy bundles (Phase 3, unused yet) | Exists now so the local-runtime contract is stable. |

---

## How it connects (the request paths)

**Model call (brain):** extension → `POST /v1/chat/completions` with license JWT
→ `profiles.status` live check → `gateway_models` + `user_model_access` →
`user_model_quota` override else `quota_counters` → upstream → `gateway_usage`.

**Tool call (hands):** agent → `POST /v1/tools/call` with license JWT →
`connections` (by name) → `connection_tools` (active?) → SQL classifier
(`app/policy.py`) → PDP `resolve()` reads `grants` (+ `group_members`) →
allow: execute with `connections.credentials`; deny: structured refusal;
approve-first: `approvals` row → **always** one `audit_events` row.

**Manifest:** agent → `GET /v1/manifest` → granted connections with tool
schemas + denied stubs → agent system context. `manifest_versions` says when
to refetch.

**Admin mutation:** admin panel → `/admin/grants` etc. → grant row +
`audit_events('grant.created')` + `manifest_versions` bump + pending
`approvals` auto-resolve.

---

## Debugging guide — "something broke"

**A user says the agent can't reach a DB it should reach**
1. `select * from kryex.grants where principal_id='<uid>' and revoked_at is null;`
   — no row = default deny (working as designed). Row with `capability='none'` = explicit deny.
2. Connection active? `select status from kryex.connections where name='…';`
3. Tool quarantined? `select tool_name,status from kryex.connection_tools where connection_id='…';`
4. What did the PDP actually say? The audit log always knows:
   `select ts,payload from kryex.audit_events where kind='tool.decision' and payload->>'connection'='…' order by id desc limit 10;`
   — `payload.reason` is the exact denial reason shown to the agent.

**A write ran that you expected blocked**
- Check the classifier verdict in the same audit row (`payload.op_class`).
  The classifier fails closed (unknown verbs → admin), so an unexpected allow
  means the user's grant capability really covers that class — check
  `payload.grant_id` and look the grant up.

**Grant made but agent still denied**
- Manifest staleness: `select version, computed_at from kryex.manifest_versions where user_id='…';`
  — the agent refetches on next turn; mid-turn it may still act on the old
  manifest. The proxy decision is always current though — denial after a
  grant means the grant didn't match (wrong connection id? revoked_at set?).

**429 / quota on models**
- Override first: `select * from kryex.user_model_quota where user_id='…';`
  (window elapsed? `window_start + reset_hours < now()` resets lazily on next call).
- Else tier default: `select * from kryex.quota_counters where user_id='…' and day=current_date;`

**License 401s everywhere**
- `profiles.status` suspended? Licenses are 24 h RS256 JWTs but status is
  re-checked live on every call — suspension is immediate.

**Audit chain looks broken**
- Verify a session chain: each row's `hash` must equal
  `sha256(prev_hash + kind + actor_id + payload-json-sorted)`; the first row
  of a session has `prev_hash=''`. A mismatch = rows were altered or deleted.

**Migration apply fails midway**
- All migrations are idempotent — fix the statement and re-run the same file.
- The runner splits on `;` after stripping `--` comments: never put a
  semicolon inside a string literal in a migration (use an em-dash), and no
  function bodies (`DO $$ … $$`) in these files.

**Never do**
- `update`/`delete` on `kryex.audit_events` (append-only — the compliance story).
- Hard-delete grant rows (use `revoked_at`; history is evidence).
- Return `connections.credentials` or `gateway_models.api_key` from any API.

## Migration 019 - usage prompt breakdown
`kryex.gateway_usage` gains nullable `sys_prompt_tokens`, `sys_tools_tokens`, `mcp_tools_tokens` (estimates, chars/4; NULL = not measured)
and index `gateway_usage_model_ts_idx (model, ts)`.

## Migration 020 - quota layers
`gateway_models.default_limit_tokens/default_reset_hours` (per-model org default); tables `org_pool_default(org_id, tier)`,
`user_pool_quota(user_id)` (overall pool settings), `user_pool_usage(user_id)` and `user_model_window(user_id, model_key)`
(current windows). Logic in app/quota.py.
