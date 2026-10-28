# Kryex infrastructure — where everything runs, how to change it, what to do when it breaks

Last updated: 2026-10-17 (move from Railway to Google Cloud).
No secret values are in this file — only where each one lives and how to change it.

---

## 1. The picture

```
                       kryexlabs.com DNS  (Vercel, team "deepak-khimavath-s-projects")
                                │
          auth.kryexlabs.com ── A 34.107.225.42
                                │
             Google global HTTPS load balancer  (kryex-fr-https :443, kryex-fr-http :80 → 301 to https)
              certificate: Certificate Manager "kryex-cert" (Google-managed, renews itself)
                                │
             Cloud Run service "kryex-cloud"  (asia-southeast1 / Singapore)
              image from Artifact Registry  asia-southeast1-docker.pkg.dev/<project>/kryex/kryex-cloud
              secrets from Secret Manager, plain settings as env vars
               │                     ▲                        ▲
               │          Cloud Tasks queue          Cloud Scheduler (4 jobs)
               │          "kryex-notify" (emails)    signup alerts / connector health / seal secrets
               ▼
        Supabase (ap-southeast-1 / Singapore) — Postgres + Supabase Auth (accounts, sign-in)

  Admin console   kryex-admin.vercel.app      (Vercel project "kryex-admin", calls auth.kryexlabs.com)
  Website         www.kryexlabs.com           (Vercel project "kryex-labs-webapp")
  Desktop app     GitHub Kryex-labs/kryex-code-main → releases in Kryex-labs/kryex-code-releases
  Emails          kryex-cloud → kryex-admin /api/admin/send-notification → Hostinger SMTP
```

Everything that serves users lives in **Singapore**, next to the database, so database calls are ~1–2 ms.

---

## 2. Where each thing is

| What | Name / ID | Console |
|---|---|---|
| Google Cloud project | `project-dbd0eb40-650b-4012-9b0` (number 1020338463216) | https://console.cloud.google.com/home/dashboard?project=project-dbd0eb40-650b-4012-9b0 |
| Billing account / credits | `01D5B0-0B5318-8884C5` | https://console.cloud.google.com/billing/01D5B0-0B5318-8884C5/credits |
| Server | Cloud Run service `kryex-cloud`, region `asia-southeast1` | https://console.cloud.google.com/run/detail/asia-southeast1/kryex-cloud/metrics?project=project-dbd0eb40-650b-4012-9b0 |
| Server logs | (same service → Logs) | https://console.cloud.google.com/run/detail/asia-southeast1/kryex-cloud/logs?project=project-dbd0eb40-650b-4012-9b0 |
| Direct server URL (skips the load balancer) | https://kryex-cloud-1020338463216.asia-southeast1.run.app | — |
| Public URL | https://auth.kryexlabs.com | — |
| Secrets | Secret Manager (10 secrets, Singapore-only) | https://console.cloud.google.com/security/secret-manager?project=project-dbd0eb40-650b-4012-9b0 |
| Images | Artifact Registry repo `kryex` | https://console.cloud.google.com/artifacts/docker/project-dbd0eb40-650b-4012-9b0/asia-southeast1/kryex?project=project-dbd0eb40-650b-4012-9b0 |
| Builds / auto-deploy | Cloud Build trigger `kryex-cloud-main` (region asia-southeast1) | https://console.cloud.google.com/cloud-build/triggers;region=asia-southeast1?project=project-dbd0eb40-650b-4012-9b0 |
| Email queue | Cloud Tasks queue `kryex-notify` | https://console.cloud.google.com/cloudtasks/queue/asia-southeast1/kryex-notify/tasks?project=project-dbd0eb40-650b-4012-9b0 |
| Timed jobs | Cloud Scheduler (asia-southeast1) | https://console.cloud.google.com/cloudscheduler?project=project-dbd0eb40-650b-4012-9b0 |
| Load balancer | url map `kryex-urlmap`, IP `kryex-ip` = 34.107.225.42 | https://console.cloud.google.com/net-services/loadbalancing/list/loadBalancers?project=project-dbd0eb40-650b-4012-9b0 |
| Certificate | Certificate Manager `kryex-cert`, map `kryex-certmap` | https://console.cloud.google.com/security/ccm/list/certificates?project=project-dbd0eb40-650b-4012-9b0 |
| Database + accounts | Supabase project `dtbqczgyiqoawmulaean` (ap-southeast-1) | https://supabase.com/dashboard/project/dtbqczgyiqoawmulaean |
| DNS | Vercel → team `deepak-khimavath-s-projects` → Domains → kryexlabs.com | https://vercel.com/deepak-khimavath-s-projects/~/domains |
| Admin console | Vercel project `kryex-admin` | https://vercel.com/deepak-khimavath-s-projects/kryex-admin |
| Code | GitHub `Kryex-labs/kryex-cloud`, `Kryex-labs/kryex-code-main` (desktop), admin repo | https://github.com/Kryex-labs |
| Desktop downloads | GitHub `Kryex-labs/kryex-code-releases` | https://github.com/Kryex-labs/kryex-code-releases/releases/latest |
| Old server (backup, retiring) | Railway project `jubilant-passion`, service `kryex-cloud` | https://railway.com |

### Google service accounts (robot identities)

| Account | Used by | Allowed to |
|---|---|---|
| `kryex-run@…` | the running server | read each of the 10 secrets, write logs, add tasks to `kryex-notify`, act as `kryex-invoker` (to sign tasks) |
| `kryex-build@…` | Cloud Build (auto-deploy) | push images, deploy Cloud Run, act as `kryex-run`, write logs |
| `kryex-invoker@…` | Cloud Tasks + Cloud Scheduler | nothing by itself — it's the identity whose signed token the server accepts on `/internal/*` |

---

## 3. Who signs in where

| Tool | Account |
|---|---|
| Google Cloud console + `gcloud` | **deepak@kryexlabs.com** (the only project owner) |
| Vercel (DNS, admin console, website) | **khimavathd@gmail.com**, team "Deepak khimavath's projects" (the other Vercel account `deepakkhimavathbb` has no domains) |
| GitHub | the account that administers the **Kryex-labs** org (personal GitHub) |
| Supabase | the Supabase owner account |
| Railway (old) | bhagyanaikbb@gmail.com |

Opening a Google console link in a browser signed in to a different Google account gives "Permission denied" — switch account or use a private window.

---

## 4. What it costs (monthly, Singapore prices)

| Item | Setting | ≈ / month |
|---|---|---|
| Cloud Run | 1 vCPU, 512 MiB, **request-based billing** ("CPU only during requests"), **1 instance always warm**, max 2 | ~$14 |
| Load balancer | 2 forwarding rules (443 + 80 redirect) | ~$18 |
| Secret Manager, Artifact Registry, Cloud Build, Cloud Tasks, Scheduler | small / inside free tiers | < $1 |
| **Total** | | **≈ $32** (paid from the startup credits) |

Why these choices:
- **1 warm instance** = no cold starts (a cold start would add 3–5 s to the first request).
- **Request-based billing** = the CPU is billed only while serving; idle costs the low "idle" rate. Background work was moved to Cloud Tasks / Scheduler so it still runs (section 7).
- **Load balancer** = lets `auth.kryexlabs.com` point at Google with a Google-managed certificate. It adds ~45–60 ms per request compared to the raw run.app URL; the server itself is as fast as Railway was. Moving hosts later is just a DNS change.

---

## 5. Configuration (environment variables)

### How settings reach the server

- **Secrets** live in Secret Manager. The Cloud Run service references them as `NAME=NAME:latest`; Cloud Run reads the latest version **when an instance starts** and puts it in the environment. Nobody sees the value in the console or in logs.
- **Plain settings** (not secret) are set directly on the Cloud Run service.
- Code reads both the same way: `os.environ["NAME"]`.
- A change only applies to **new instances** — after changing a secret, deploy a new revision (below) so the running instance picks it up.

### Secrets (Secret Manager)

| Name | What it is |
|---|---|
| `DATABASE_URL` | Supabase Postgres connection string (session pooler, port 5432) |
| `SUPABASE_SERVICE_KEY` | Supabase service-role key (admin API) |
| `KRYEX_MASTER_KEY_B64` | master key that unwraps every org's encryption key — **losing it means stored credentials can't be decrypted** |
| `JWT_PRIVATE_KEY_PEM` | signs desktop licences |
| `ADMIN_TOKEN` | legacy admin API token (X-Admin-Token) |
| `INTERNAL_EMAIL_SECRET` | shared with the admin console's email route |
| `GOOGLE_OAUTH_CLIENT_SECRET`, `GITHUB_OAUTH_CLIENT_SECRET` | sign-in with Google / GitHub |
| `SMTP_PASSWORD` | Hostinger mailbox |
| `POOL_GROQ_KEY` | shared model key |

### Plain settings (on the Cloud Run service)

| Name | Value / meaning |
|---|---|
| `SUPABASE_URL`, `SUPABASE_ANON_KEY` | Supabase project URL + public key |
| `JWT_PUBLIC_KEY_PEM`, `JWT_PREVIOUS_PUBLIC_KEY_PEM`, `JWT_PREVIOUS_KEY_VALID_UNTIL` | licence verification keys (key rotation window) |
| `GOOGLE_OAUTH_CLIENT_ID`, `GITHUB_OAUTH_CLIENT_ID`, `OAUTH_GOOGLE_ENABLED` | sign-in providers |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER` | Hostinger mail |
| `KRYEX_CLOUD_URL` | `https://auth.kryexlabs.com` — base for sign-in redirects |
| `DB_POOL_SIZE` | `3` — hard cap on database connections per instance; see section 9 (database connection limit) |
| `KRYEX_BG_MODE` | `cloud` — background work via Cloud Tasks / Scheduler (section 7) |
| `KRYEX_INTERNAL_AUDIENCE` | the run.app URL — audience of the signed tokens on `/internal/*` |
| `KRYEX_INTERNAL_INVOKER` | `kryex-invoker@…` — the only identity allowed on `/internal/*` |
| `KRYEX_TASKS_QUEUE` | `projects/<project>/locations/asia-southeast1/queues/kryex-notify` |

Optional switches (unset = default): `KRYEX_CONNECTOR_HEALTH`, `KRYEX_MODEL_HEALTH`, `KRYEX_SIGNUP_NOTIFY`, `KRYEX_SEAL_ON_START` (`0` turns a background job off, `1` forces it on), `NOTIFICATIONS_DISABLED=1` (silences every notification email), `KRYEX_ADMIN_URL` (defaults to https://kryex-admin.vercel.app).

### Changing them

All commands run in PowerShell on Windows (bash quoting breaks gcloud there). `$g` is the gcloud path:

```powershell
$g = "$env:LOCALAPPDATA\Google\Cloud SDK\google-cloud-sdk\bin\gcloud.cmd"
```

Change a plain setting (creates a new revision, no downtime):
```powershell
& $g run services update kryex-cloud --region asia-southeast1 --update-env-vars "NAME=value"
```

Change a secret (type or paste the value at the prompt — never put secrets in a command line or a file in the repo):
```powershell
& $g secrets versions add NAME --data-file=-
# then make running instances pick it up:
& $g run services update kryex-cloud --region asia-southeast1 --update-env-vars "SECRETS_REFRESHED_AT=$(Get-Date -Format yyyyMMddHHmm)"   # any env change = new revision = secrets re-read
```

Add a brand-new secret:
```powershell
& $g secrets create NEW_NAME --replication-policy=user-managed --locations=asia-southeast1 --data-file=-
& $g secrets add-iam-policy-binding NEW_NAME --member="serviceAccount:kryex-run@project-dbd0eb40-650b-4012-9b0.iam.gserviceaccount.com" --role=roles/secretmanager.secretAccessor
& $g run services update kryex-cloud --region asia-southeast1 --update-secrets "NEW_NAME=NEW_NAME:latest"
```

See what's set (names only for secrets):
```powershell
& $g run services describe kryex-cloud --region asia-southeast1 --format=yaml | Select-String "name:|key:"
```

**Audit log (tamper-evident)**: `app/audit_seal.py`, migration 053. Events are written with one INSERT and sealed within a minute into one hash chain per org (`seq`, `seal_prev`, `seal_hash` cover every field); the chain head is signed with the licence key (`JWT_PRIVATE_KEY_PEM`) every 15 min into `kryex.audit_checkpoints`. Admin console → Audit log → Verify now / Export signed log; auditors run `scripts/verify_audit_export.py export.jsonl --public-key key.pem`. Sealing runs only on a server (`K_SERVICE` / Railway / `KRYEX_ON_SERVER=1`; `KRYEX_AUDIT_SEAL=0|1` overrides) -- never from a laptop or a test run, because a checkpoint signed with any other key reads as broken forever. **When rotating the licence key, append the old public key to `KRYEX_AUDIT_TRUSTED_KEYS`** (keep every retired one) or older checkpoints stop verifying.

**Master key rotation** (still owed): add `KRYEX_MASTER_KEY_PREVIOUS_B64` (old value) and a new `KRYEX_MASTER_KEY_B64`, deploy, let the hourly `kryex-seal-existing` job re-wrap every org key, then remove the previous one.

---

## 6. Deploying

### Normal path: push to `main`

`git push` to `Kryex-labs/kryex-cloud` `main` → Cloud Build trigger `kryex-cloud-main` runs `cloudbuild.yaml`:
1. compile check (`python -m compileall app`)
2. `docker build` (the `Dockerfile`; secrets / keys / deploy files are excluded by `.dockerignore`)
3. push the image tagged with the commit (`…/kryex-cloud:<short sha>`)
4. `gcloud run deploy kryex-cloud --image …` — **only the image changes**; env vars, secrets, scaling and billing stay as configured.

If the new revision fails to start, Cloud Run keeps serving the previous one — users don't see a broken deploy. Takes ~2 minutes. Watch it: Cloud Build → History (link in section 2).

> Railway also still auto-deploys from `main` until it's switched off. Harmless (it runs in the old thread mode), but remove the Railway service when retiring it.

### Manual deploy (same thing, from your machine)

```powershell
cd kryex-cloud
& $g builds submit --region=asia-southeast1 --config cloudbuild.yaml --service-account=projects/project-dbd0eb40-650b-4012-9b0/serviceAccounts/kryex-build@project-dbd0eb40-650b-4012-9b0.iam.gserviceaccount.com .
```

### Roll back to the previous version

```powershell
& $g run revisions list --service kryex-cloud --region asia-southeast1 --limit 5
& $g run services update-traffic kryex-cloud --region asia-southeast1 --to-revisions <previous-revision-name>=100
```
To go forward again later: `--to-latest`.

### Database migrations

Migrations are SQL files in `migrations/`, applied by hand **before** deploying code that needs them:
```bash
python scripts/apply_migration.py migrations/0NN_name.sql
```
(reads `DATABASE_URL` from `.env` locally — never commit `.env`).

---

## 7. Background work (emails and timed jobs)

The server only gets CPU while it's answering a request, so nothing is left running on a thread after a reply. Instead (`app/background.py`):

| Work | How it runs | Schedule |
|---|---|---|
| Notification emails (welcome, new device, approvals, alerts…) | each email = one **Cloud Task** in `kryex-notify` → `POST /internal/tasks/notify`. A failed send is retried (6 attempts, 10 s → 5 min backoff). If Cloud Tasks is unreachable, the email falls back to a thread so it's never lost. Duplicates are blocked by `kryex.email_log`. | immediately |
| New-signup alert to staff | Scheduler `kryex-signup-notify` → `POST /internal/jobs/signup-notify` | every 2 min |
| Connector health checks | Scheduler `kryex-connector-health` → `/internal/jobs/connector-health` | every 30 min (each connector every 6 h) |
| Encrypt leftover plaintext secrets / re-wrap after key rotation | Scheduler `kryex-seal-existing` → `/internal/jobs/seal-existing` | hourly at :17 |
| Seal new audit events into each org's tamper-evident chain + signed checkpoints | Scheduler `kryex-audit-seal` → `/internal/jobs/audit-seal` (also on every read of the audit log) | every minute |
| Pull what Anthropic actually billed (cost report → `kryex.provider_costs`, shown on the staff Spend page). Does nothing until the `ANTHROPIC_ADMIN_KEY` secret (an `sk-ant-admin01-…` Admin API key) is set | Scheduler `kryex-provider-costs` → `/internal/jobs/provider-costs` (also "Pull bills now" on the Spend page) | hourly at :23 |

`/internal/*` accepts only a Google-signed token for `kryex-invoker` with the run.app URL as audience — anything else gets 401/403. Each job takes a database lock, so two copies can never run at once.

Useful commands:
```powershell
& $g scheduler jobs run kryex-connector-health --location=asia-southeast1      # run a job now
& $g scheduler jobs pause kryex-signup-notify --location=asia-southeast1       # stop a job
& $g scheduler jobs resume kryex-signup-notify --location=asia-southeast1
& $g tasks list --queue=kryex-notify --location=asia-southeast1               # emails waiting / retrying
& $g tasks queues pause kryex-notify --location=asia-southeast1               # hold all emails
```

Going back to thread mode (e.g. moving to a VM): remove `KRYEX_BG_MODE` and switch the service to instance billing (`--no-cpu-throttling`).

---

## 8. Domain, DNS and certificate

DNS for kryexlabs.com is on **Vercel** (the domain was bought at Hostinger; its nameservers point to Vercel). Records that matter:

| Record | Value | Purpose |
|---|---|---|
| `auth` A | `34.107.225.42` | the load balancer |
| `_acme-challenge.auth` CNAME | `…authorize.certificatemanager.goog` | lets Google renew the certificate — **don't delete** |
| `@` TXT `google-site-verification=…` | | proves ownership to Google — **don't delete** |
| MX / SPF / DKIM / DMARC | Hostinger | company email — unrelated to the server |
| `_railway-verify.auth` TXT | | left from Railway; delete after Railway is retired |

Change DNS from the CLI (`vercel login` as khimavathd@gmail.com first):
```bash
vercel dns ls kryexlabs.com
vercel dns add kryexlabs.com <name> <TYPE> <value>
vercel dns rm <record-id>
```

The certificate is Google-managed and renews automatically as long as the `_acme-challenge.auth` record stays. Status: `& $g certificate-manager certificates describe kryex-cert`.

---

## 9. Database (Supabase)

- Postgres + Supabase Auth, project `dtbqczgyiqoawmulaean`, Singapore. Kryex tables are in schema `kryex`; accounts are Supabase's own `auth.users`.
- The server connects through Supabase's **session pooler**, which allows **15 connections in total** for everyone (every running instance of every revision, migrations, admin scripts, developers). Budget: the service's max instances (**4**, across all revisions) × `DB_POOL_SIZE=3` = **12**, leaving **3** for everything else.
  - `DB_POOL_SIZE` is a hard cap on connections an instance has open, in use or idle. A request that finds all of them busy waits up to `DB_POOL_WAIT_S` (15 s), then gets a 503 with `Retry-After`. Idle connections are closed after `DB_POOL_IDLE_S` (60 s).
  - Why 4 instances and not 2: after a deploy, the old revision's instance stays alive while requests are still open on it. `/v1/manifest/stream` ends itself after 10 minutes, so an old instance is gone within ~10 minutes of a deploy. On 2026-10-28 the streams ran to the 3600 s timeout, and four instances (three of them old) exhausted the pool (`EMAXCONNSESSION`).
  - If you raise the instance count or `DB_POOL_SIZE`, raise the pool size in Supabase too (Database → Connection pooling), keeping instances × `DB_POOL_SIZE` at least 3 below it.
- Backups: Supabase dashboard → Database → Backups.

---

## 10. Admin console (Vercel)

- Project `kryex-admin`. It calls the server at `NEXT_PUBLIC_KRYEX_API = https://auth.kryexlabs.com` (Production and Preview). Its own secrets: `SMTP_PASSWORD`, `INTERNAL_EMAIL_SECRET` (must match the server's).
- Deploys on push to its GitHub repo. Rebuild the current production commit with new env vars:
  ```bash
  vercel env ls
  vercel redeploy <production-deployment-url> --target production
  ```

## 11. Desktop app releases

- Repo `Kryex-labs/kryex-code-main`. Push a tag `vX.Y.Z` → GitHub Actions builds the Windows installer and the universal Mac .dmg and publishes them to `Kryex-labs/kryex-code-releases` as Latest.
- Test build without publishing: Actions → Release → Run workflow (version `0.0.0-test`, publish off).
- The Mac app is **ad-hoc signed** (no Apple Developer certificate); the build fails if the signature doesn't verify. With a Developer ID later, set `CSC_LINK`/`CSC_NAME` (+ `APPLE_ID`, `APPLE_APP_SPECIFIC_PASSWORD`, `APPLE_TEAM_ID` for notarization) as repo secrets — signing, hardening and notarization switch on automatically.
- The app's default server is `https://auth.kryexlabs.com`; installs that had the old Railway address saved move over automatically (0.2.27+).

---

## 12. Setting up the command-line tools (new machine)

| Tool | Install | Sign in | Check |
|---|---|---|---|
| Google Cloud CLI | https://cloud.google.com/sdk/docs/install | `gcloud auth login` (deepak@kryexlabs.com) then `gcloud config set project project-dbd0eb40-650b-4012-9b0` and `gcloud config set run/region asia-southeast1` | `gcloud run services list` |
| Vercel CLI | `npm i -g vercel` | `vercel login` (khimavathd@gmail.com) | `vercel domains ls` shows kryexlabs.com |
| GitHub CLI | https://cli.github.com | `gh auth login` | `gh repo view Kryex-labs/kryex-cloud` |
| Railway CLI (old) | `npm i -g @railway/cli` | `railway login` | `railway status` |

Windows notes: run gcloud from **PowerShell**; if `git push` hangs on a credential prompt, push with the GitHub CLI's credentials: `git -c credential.helper= -c "credential.helper=!gh auth git-credential" push origin main`.

---

## 13. When something breaks

**Start here:** https://auth.kryexlabs.com/health should answer `{"ok":true,...}`. Then compare with the direct URL https://kryex-cloud-1020338463216.asia-southeast1.run.app/health.

| Symptom | Likely cause | Do this |
|---|---|---|
| Both URLs fail | server down / crash on start | Cloud Run → Logs. If a bad deploy: roll back (section 6). |
| Direct URL works, auth.kryexlabs.com doesn't | DNS, load balancer or certificate | `nslookup auth.kryexlabs.com` must give 34.107.225.42; check `kryex-cert` is ACTIVE; check the `_acme-challenge.auth` record still exists. |
| 500s mentioning `EMAXCONNSESSION` / "max clients reached" | Supabase pooler's 15 connections used up | Something else is holding connections (Railway, a script, an interrupted test). In Supabase SQL: `select pg_terminate_backend(pid) from pg_stat_activity where application_name='Supavisor' and state like 'idle%' and now()-state_change > interval '5 minutes';` The app reconnects by itself. |
| Emails not arriving | queue paused / sends failing | `& $g tasks list --queue=kryex-notify …` — tasks with many attempts = sends failing; check server logs for "notification … failed" and that the admin console's `/api/admin/send-notification` works (Vercel logs). |
| Signup alerts / connector checks stopped | Scheduler job paused or failing | Cloud Scheduler page: last run status; `jobs run` to test; server logs for `/internal/jobs/…`. |
| A push didn't deploy | Cloud Build failed | Cloud Build → History → the failed step's log. Compile errors fail before anything ships. |
| Sign-in with Google/GitHub fails | OAuth redirect or secret | Redirect URIs at Google/GitHub must stay on `https://auth.kryexlabs.com/...`; check the `*_OAUTH_CLIENT_SECRET` secrets. |
| Desktop says it can't reach Kryex | app on a very old version, or a custom gateway | Update the app (0.2.27+). Settings → Gateway shows which server it uses. |

**Emergency fallback to Railway** (only while the Railway service still exists): in Vercel DNS, replace the `auth` A record with `CNAME yf8go8k2.up.railway.app`. Both servers use the same database, so nothing is lost.

---

## 14. Security notes

- Secrets are only in Secret Manager (server) and Vercel env (admin console). The repo's `.env`, `keys/` and `deploy/*.env.json` are git-ignored and never enter the image.
- Each Google robot account has only the permissions it needs (section 2).
- Only deepak@kryexlabs.com can change the Google project. Add a second owner (a break-glass account) so a lost login can't lock you out.
- `/internal/*` endpoints refuse anything not signed by Google for `kryex-invoker`.
