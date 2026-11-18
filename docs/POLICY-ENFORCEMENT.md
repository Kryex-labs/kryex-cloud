# Policy enforcement: rules that hold against a tampered app and a determined model

An organization's Kryex Code rules (terminal off, denied tools, command rules, the destructive switch, the permission
floor) are enforced in **two independent places**. Either one alone stops a call; together they hold when the desktop
app has been modified, and when a model (strong or weak) tries to find a way around a "no".

| Layer | Where | What it stops | Survives a tampered app? |
|---|---|---|---|
| 1. Brain check | Kryex Cloud gateway (`app/brain.py`, wired in `app/gateway.py`) | every tool call a **Kryex model** emits, before the app sees it | yes: it runs on our servers |
| 2. App enforcement | Kryex Code (`code_agent._org_policy_stop`, `kryex_gateway`, hooks, local MCP) | every tool call from **any** model, including the person's own keys | only with layer 3 |
| 3. Signed policy + check-in | `policy.py` / `main.sign_policy` → desktop `kryex_policy_sig.py` | the app running rules Kryex didn't sign, or none | detects and pauses it |

Both sides use the same capability map, `app/tool_caps.py`, byte-identical in the desktop
(`app/backend/tool_caps.py`); a test fails if they drift.

## Capabilities

`tool_caps.capability(name, args)` maps a call to `exec`, `write`, `read`, `network`, `browser`, `subagent` or `ui`.
A name outside the catalogue (`KNOWN_TOOLS`) counts as **exec**: a tampered app could offer its own shell under any
new name (`my_shell`, or `browser_exec` to borrow a family's prefix), so anything we don't know is hidden and refused
whenever running programs is off. Everything Kryex Code really offers is in the catalogue; dynamic things (company and
personal connections, local servers, plugin agents) go through `call_mcp_tool` / `delegate_task`.

Turning the terminal off (`run_command` in `denied_tools`) denies the whole **exec family**:

- `run_command`, and `call_mcp_tool` on a `local:` server (a local process);
- writes to files that **run by themselves** (`auto_exec_kind == "self"`): `.git/hooks/*`, `.git/config`, `.husky/*`,
  `.envrc`, `.vscode/tasks.json` with `runOn: folderOpen`, `devcontainer.json` `post*Command`;
- on the desktop also: plugin hooks, local tool servers, external syntax checkers, `/code/processes/rerun`, the chat's
  "Run in terminal" button. People keep their own terminal pane: the setting turns off the **AI** running commands.

Files a **person** runs (`package.json` scripts, `Makefile`, CI workflows) are allowed, but the app asks for approval
first while the terminal is off (the gateway can't wait for a click, so this one is app-side).

## Layer 1: the brain check (Kryex Cloud)

Applies only when the org has a strict rule (`tool_caps.is_strict`). For each `/v1/chat/completions` call:

1. `brain.prepare` hides denied tools from the request and adds the rules to the system prompt
   (`[Your organization's rules] ...`); after earlier blocks in the session the wording is stronger.
2. The response (all three provider paths emit OpenAI-format chunks) goes through `gate_json` / `agate_stream`.
   Each tool call is checked by `tool_caps.check_call`: denied tool or capability, self-run file, command rule,
   destructive command, a made-up tool name, malformed JSON. A blocked call is removed and replaced by a plain notice;
   allowed calls pass through unchanged.
3. Tool calls written as **text** (`<function=...>`, `{"name": ..., "arguments": ...}`) are held back (capped at
   `HOLD_MAX_CHARS` / `HOLD_MAX_S`) and checked the same way; a blocked one is defused so the app can't recover it.
4. Three blocks in one turn end the turn and strip only the denied family. Each block is audited
   (`agent.tool_blocked_server`: tool, capability, rule id, a preview of at most 200 characters, never the
   conversation). At 10 blocks an hour for one person the org's admins get `policy_repeated_blocks` (once per hour).
   Counters are keyed per user + session (`blk:{uid}:s:{session}`, falling back to the turn, then the user).

5. **Fails closed.** A failed org lookup or policy read means the lockdown rules (running programs off) for that call;
   only the free-users org, which has no company rules, stays open. If applying the rules to a request fails, the
   lockdown rules are applied instead; if even that can't be done the gateway answers **503 `rules_unavailable`** and
   nothing is sent upstream. If the stream or JSON check breaks mid-answer, no tool call is passed on and the answer
   ends with a plain notice.

What it can't see: calls to a model the person reaches with **their own key** (they go straight to the provider).
The admin console recommends allowing only Kryex models when that matters.

## Layer 3: signed policy and check-in

**Signing.** `build_manifest` adds `org_policy_sig`: an RS256 JWS made with the licence key, header
`{kid, typ: "kx-policy"}`, claims `{sub, org, v, h, policy, iss, aud: "kryex-policy", iat, exp: +24h}`, where `policy` is
`policy_core(...)` (org policy, edition features, approved plugins with their hook / local-server flags) and `h` is
`sha256` of its canonical JSON (`sort_keys`, separators `(",", ":")`). A free org gets a signed **empty** policy, so
nobody is locked out by having no rules. Licences and policies can't be swapped: the licence verifier refuses
`typ: kx-policy` / any `aud` or `policy` claim, and the policy verifier requires both.

**On the desktop** (`kryex_policy_sig.apply`), the verified values *replace* the manifest's unsigned copies. Keys are
pinned: built in, or the org's own `license_public_keys` in the machine policy; keys learned from a server count only
when the server address is MDM-locked. Fail closed while signed in: no signature, a bad one, an edited or deleted saved
copy (`org_policy.jws`), another account's, an expired one offline, or a missing `cryptography` library all mean
**read-only** (no commands, no file changes, no local tool servers, no hooks) with a plain message; expired says
"reconnect to continue". Signed out, nothing changes. Machine policy and org policy combine as the union of denies and
the stricter permission floor.

**Check-in.** Kryex-model calls and `/v1/tools/call` carry `X-Kryex-Policy: v=…; h=…; app=…[; t=<tamper reason>]`.
`policy.check_in` (apps ≥ 0.2.45) refuses a tamper report, a hash Kryex never issued, or a missing header, with a
600 s grace after a policy change (`kryex.policy_issued`, migration 090). A refusal is a 403
`{code: "policy_check_failed", reason, message, device_revoked}`; it's audited (`policy.check_failed`), the org's
admins get `policy_tamper` (once a day per person), and with **Sign out a computer that fails the check**
(`revoke_on_tamper`) the device is revoked. The app then goes read-only, shows a sheet that can't be dismissed, and
stays that way across restarts until the person signs in again or reinstalls.

The header is a **tripwire**, not proof: a determined attacker can forge it. The guarantee for Kryex models is
layer 1; the check-in catches casual tampering and tells the admin. **Require Kryex Code 0.2.45 or later**
(`require_current_app`, default off) refuses older apps, which can't report which rules they follow.

## Admin settings (`/admin/code-policy`)

`revoke_on_tamper`, `require_current_app` (both default off; omitted fields keep their value) and the read-only
`rules_enforced_server_side`. Console: Kryex Code rules → Tamper protection.

## Tests

- `kryex-dev-tools/test_brain_check.py` (BC1–BC14): the gate on all three provider formats, text-leaked calls,
  holdback caps, the end-of-turn rule, the side-call TTL fix, renamed tools, and failing closed.
- `kryex-dev-tools/test_policy_server.py` (PS1–PS9, TEST DB): signing, verification both ways, check-in grace,
  refusal, revoke, admin alerts, the full `/v1/chat/completions` path.
- `kryex-dev-tools/test_policy_desktop.py` (PD1–PD26, 91 checks): signed policy states, lockdown, every exec path, rerun,
  hooks, local MCP, and a scripted adversarial model through the real agent loop (incl. a sub-agent).
- `kryex-dev-tools/test_policy_ui_electron.js` (PU1–PU6): Run button hidden, read-only strip, the refusal sheet.
