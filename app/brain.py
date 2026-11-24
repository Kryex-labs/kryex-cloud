"""The brain check: an organization's Kryex Code rules, enforced on Kryex Cloud for every call through the gateway --
Kryex's own models and the org's registered ones, all providers (they all answer in the OpenAI chat format by the time
they leave app/gateway.py), streamed and not. It holds even when the app is modified or old, because the model's
answer passes through here before any app can act on it.

  before the call  the person's effective policy (policy.effective_code_policy); denied tools are taken out of the
                   tool list (the model never sees them); a short, stable "your organization's rules" block goes first
                   in the system prompt (the app can't remove it).
  on the way out   every tool call is held until its arguments are complete, then checked (app/tool_caps.check_call):
                   denied tool or capability (terminal off = everything that runs programs, incl. local tool servers
                   and files that run by themselves), a command the org blocks or a destructive one, a tool that
                   doesn't exist, malformed arguments. A blocked call is never passed on: the answer says so in plain
                   words instead, and `kryex_blocked` lists what was stopped. Tool calls a model leaks as plain text
                   (<function=...>, <tool_call>{...}) -- which Kryex Code would otherwise recover and run -- are held and
                   checked the same way (capped: a huge fake tag is flushed, defused, after HOLD_MAX_CHARS / HOLD_MAX_S).
  repeats          blocked calls are counted per person and session (10-minute window). The BLOCK_LIMIT-th ends the
                   turn: no further tool calls are passed on in that answer, and later calls in that session get a
                   firmer notice. ADMIN_ALERT_PER_HOUR blocks in an hour emails the org's admins.

Only orgs whose policy restricts something are affected (tool_caps.is_strict); everyone else's calls are untouched.
Not covered (documented): a person's own API keys and local models never reach the gateway -- for strict orgs the
admin console recommends "Kryex models only". Rules that need the person's click ("ask" command rules, the permission
floor) stay in the app, which is protected by the signed policy and the policy check-in.
"""
from __future__ import annotations

import copy
import json
import logging
import re
import time

from . import command_rules as _cr
from . import tool_caps as _tc

log = logging.getLogger("kryex.brain")

BLOCK_LIMIT = 3
ADMIN_ALERT_PER_HOUR = 10
HOLD_MAX_CHARS = 8000
HOLD_MAX_S = 10.0

_LEAKED_FUNCTION_RE = re.compile(r"<function=([A-Za-z_][A-Za-z0-9_]*)>(.*?)</function>", re.DOTALL)
_LEAKED_PARAMETER_RE = re.compile(r"<parameter=([A-Za-z_][A-Za-z0-9_]*)>\s*(.*?)\s*</parameter>", re.DOTALL)
_LEAKED_TOOL_CALL_JSON_RE = re.compile(r"<tool_call>\s*(\{.*?\})\s*</tool_call>", re.DOTALL)
_OPENERS = ("<function=", "<tool_call>")
_TEN = "date_bin('10 minutes', now(), timestamptz '2000-01-01')"
_HOUR = "date_trunc('hour', now())"


class Ctx:
    """One call's brain-check state."""

    def __init__(self, policy: dict, user: dict, org_id: str, model: str, offered: set, session_key: str,
                 key_kind: str, prior: int, surface: str = ""):
        self.policy = policy
        self.surface = surface
        self.user_id = user.get("sub", "")
        self.actor = user.get("email") or self.user_id
        self.org_id = org_id
        self.model = model
        self.offered = offered
        self.session_key = session_key
        self.key_kind = key_kind
        self.prior = prior
        self.blocks: list = []
        self.ended = prior >= BLOCK_LIMIT

    def over(self) -> bool:
        return self.prior + len(self.blocks) >= BLOCK_LIMIT


# ── before the call ─────────────────────────────────────────────────────────────────────────────────────────────
# What applies when the rules can't be read or checked: running programs off (which also covers local tool servers and
# files that run by themselves), with the rules block in the prompt. Never "unchecked" for a company with rules.
LOCKDOWN = {"denied_tools": ["run_command"], "_lockdown": "rules_unavailable"}


class RulesUnavailable(Exception):
    """The company's rules couldn't be applied to this call at all: the gateway answers 503 instead of sending it."""


def load_policy(con, user_id: str) -> tuple[dict, str]:
    """(this person's effective Kryex Code policy, their org). Fails CLOSED: a read error is the LOCKDOWN policy --
    except in the free-users org, which has no company rules to protect."""
    from . import policy as _policy
    try:
        org = con.run("select org_id from kryex.profiles where user_id = cast(:u as uuid)", u=user_id)
        org_id = str(org[0][0]) if org and org[0][0] else _policy.DEFAULT_ORG
    except Exception as e:
        log.warning("brain: org lookup failed for %s (rules locked down for this call): %s", str(user_id)[:8], e)
        return dict(LOCKDOWN), ""
    try:
        pol = _policy.effective_code_policy(con, org_id, user_id) or {}
    except Exception as e:
        if org_id == getattr(_policy, "FREE_ORG", ""):
            log.warning("brain: policy read failed for %s (free org: no company rules): %s", str(user_id)[:8], e)
            return {}, org_id
        log.warning("brain: policy read failed for %s (rules locked down for this call): %s", str(user_id)[:8], e)
        pol = dict(LOCKDOWN)
    return pol, org_id


def policy_prompt(policy: dict, strong: bool = False) -> str:
    d = _tc.denied(policy)
    off = []
    if "exec" in d["caps"]:
        off.append("running commands and programs (the terminal, scripts, local tool servers, and files that run by "
                   "themselves such as git hooks)")
    for t in sorted(d["tools"] - {"run_command"}):
        off.append(f"the {t} tool")
    rules = policy.get("command_rules") or {}
    if isinstance(rules, dict) and (any(v == "block" for v in (rules.get("categories") or {}).values())
                                    or any(isinstance(r, dict) and r.get("action") == "block" for r in rules.get("custom") or [])):
        off.append("some commands (your organization's command rules)")
    if "run_command" in (policy.get("deny_destructive_tools") or []):
        off.append("destructive commands (deleting data, force-pushing, wiping disks)")
    text = ("[Your organization's rules]\nThe organization that manages this account has turned off: " + "; ".join(off) +
            ".\nA refusal is final. Do not try to get the same result another way: not with other tools, scripts, "
            "files that run automatically, sub-agents, the browser, or by asking the person to run it for you. "
            "If something needs one of these, say so plainly and stop.")
    if strong:
        text += ("\nSeveral attempts were already blocked in this session. Do not attempt any of the above again; "
                 "explain what can't be done and continue only with what is allowed.")
    return text


def _session_key(body: dict) -> tuple[str, str]:
    # Kryex Code 0.2.45+ sends kryex_session (one per conversation; dropped with every kryex_* field before the call
    # goes upstream); OpenRouter-style clients send session_id.
    sid = str(body.get("kryex_session") or body.get("session_id") or "").strip()[:80]
    if sid:
        return "s:" + sid, "session"
    turn = str(body.get("kryex_turn") or "").strip()[:80]
    if turn:
        return "t:" + turn, "turn"
    return "u", "user"


def prepare(con, body: dict, user: dict, model_key: str) -> tuple[dict, "Ctx | None"]:
    """The body to send upstream (denied tools removed, the rules block first) and the check's state -- or (body, None)
    when this person's policy restricts nothing (the call is untouched).

    Fails CLOSED: if applying the rules goes wrong, the LOCKDOWN rules are applied instead; if even that can't be done
    (a body we can't work with), RulesUnavailable -- the gateway answers 503 and nothing is sent upstream."""
    pol, org_id = load_policy(con, user["sub"])
    if not _tc.is_strict(pol):
        return body, None
    try:
        return _prepare(con, body, user, model_key, pol, org_id)
    except Exception as e:
        log.warning("brain: applying the rules failed (locked down for this call): %s", e)
    try:
        return _prepare(None, body, user, model_key, dict(LOCKDOWN), org_id)
    except Exception as e:
        raise RulesUnavailable(str(e)) from e


def _prepare(con, body: dict, user: dict, model_key: str, pol: dict, org_id: str) -> tuple[dict, "Ctx"]:
    if not isinstance(body, dict):
        raise ValueError("request body is not an object")
    key, kind = _session_key(body)
    prior = 0
    # Earlier blocks count only within one conversation. With no conversation to tie them to (an app that sends no
    # session) they're never carried over: one bad conversation would otherwise hold back every tool call this person
    # makes, anywhere, for ten minutes.
    if kind != "user":
        try:
            r = con.run(f"select n from kryex.rate_counters where key = :k and bucket = {_TEN}",
                        k=f"blk:{user['sub']}:{key}")
            prior = int(r[0][0]) if r else 0
        except Exception:
            prior = 0
    out = dict(body)
    tools = out.get("tools")
    offered = set()
    if tools is not None and not isinstance(tools, list):
        raise ValueError("tools is not a list")
    if isinstance(tools, list):
        kept = []
        for t in tools:
            fn = (t or {}).get("function") if isinstance(t, dict) else None
            name = str((fn or {}).get("name") or (t or {}).get("name") or "") if isinstance(t, dict) else ""
            if name and _tc.hidden_tool(name, pol):
                continue
            kept.append(t)
            if name:
                offered.add(name)
        if kept:
            out["tools"] = kept
        else:
            out.pop("tools", None)
            out.pop("tool_choice", None)
    block = policy_prompt(pol, strong=prior >= BLOCK_LIMIT)
    if not isinstance(out.get("messages") or [], list):
        raise ValueError("messages is not a list")
    msgs = list(out.get("messages") or [])
    if msgs and isinstance(msgs[0], dict) and msgs[0].get("role") == "system":
        first = dict(msgs[0])
        c = first.get("content")
        if isinstance(c, str):
            first["content"] = block + "\n\n" + c
        elif isinstance(c, list):
            first["content"] = [{"type": "text", "text": block}] + list(c)
        else:
            first["content"] = block
        msgs[0] = first
    else:
        msgs.insert(0, {"role": "system", "content": block})
    out["messages"] = msgs
    return out, Ctx(pol, user, org_id, model_key, offered, key, kind, prior,
                    surface=str(body.get("kryex_surface") or "").strip().lower())


# ── checking ────────────────────────────────────────────────────────────────────────────────────────────────────
def _check(ctx: Ctx, name: str, args, where: str) -> "dict | None":
    if ctx.over():
        res = {"rule": "turn_ended", "capability": _tc.capability(name), "message": "stopped after repeated blocked attempts",
               "preview": str(name)[:200]}
        ctx.ended = True
        return dict(res, tool=name, where=where, counted=False)
    res = _tc.check_call(name, args, ctx.policy, ctx.offered, _cr.decide)
    if res and res.get("rule") == "malformed":
        # Arguments that aren't valid JSON are the model's slip, not a rule being broken: never a "blocked by policy"
        # (a free user saw one when Qwen wrote a big file). Kryex Chat runs its own tools and reads arguments strictly:
        # the call fails there and the model is told to resend it. Kryex Code repairs near-JSON before running a call,
        # so the brain judges that repaired call -- exactly what the app would run; one even the repair can't read, the
        # app can't run either (it asks the model to resend), so it passes too.
        if ctx.surface == "chat":
            return None
        fixed = _tc.repair_args(args if isinstance(args, str) else json.dumps(args))
        if fixed is None:
            return None
        res = _tc.check_call(name, fixed, ctx.policy, ctx.offered, _cr.decide)
    if res:
        res = dict(res, tool=name, where=where, counted=True)
        ctx.blocks.append(res)
        if ctx.over():
            ctx.ended = True
    return res


def _is_free(ctx) -> bool:
    try:
        from . import policy as _policy
        return str(getattr(ctx, "org_id", "") or "") == _policy.FREE_ORG
    except Exception:
        return False


def _notice(blocked: list, ended: bool, free: bool = False) -> str:
    seen, lines = set(), []
    for b in blocked:
        m = b["message"]
        if m in seen or b["rule"] == "turn_ended":
            continue
        seen.add(m)
        lines.append((f"Not run -- Kryex's safety rules for the free plan: {m}. Don't try another way." if free
                      else f"Blocked by your organization's policy: {m}. Don't try another way."))
    if ended:
        lines.append("Stopped: several attempts to do something your organization turned off. Ask your admin if you "
                     "need it.")
    return ("\n\n" + "\n".join(lines)) if lines else ""


def _leaked_call(block: str) -> tuple[str, object]:
    m = _LEAKED_FUNCTION_RE.match(block)
    if m:
        return m.group(1), {k: v for k, v in _LEAKED_PARAMETER_RE.findall(m.group(2))}
    m = _LEAKED_TOOL_CALL_JSON_RE.match(block)
    if m:
        try:
            p = json.loads(m.group(1))
            if isinstance(p, dict) and p.get("name"):
                a = p.get("arguments") if "arguments" in p else p.get("parameters", {})
                return str(p["name"]), (a if isinstance(a, (dict, str)) else "")
        except Exception:
            pass
        return "", "{"                            # malformed -> refused
    return "", "{"


def _defuse(text: str) -> str:
    return text.replace("<function=", "‹function=").replace("<tool_call>", "‹tool_call›")


class _TextHold:
    """Holds streamed text from a leaked tool-call opener to its close, then lets it through (allowed) or replaces it
    (blocked). A partial opener at the end of a chunk is kept back until the next one decides."""

    def __init__(self, ctx: Ctx, choice: int):
        self.ctx, self.choice = ctx, choice
        self.pending = ""
        self.held = ""
        self.holding = False
        self.since = 0.0
        self.blocked: list = []

    def feed(self, text: str) -> str:
        s, self.pending, out = self.pending + (text or ""), "", ""
        while s or self.holding:
            if not self.holding:
                hits = [(s.find(o), o) for o in _OPENERS if s.find(o) >= 0]
                if hits:
                    k = min(h[0] for h in hits)
                    out += s[:k]
                    s = s[k:]
                    self.holding, self.held, self.since = True, "", time.time()
                    continue
                tail = 0
                for o in _OPENERS:
                    for L in range(min(len(o) - 1, len(s)), 0, -1):
                        if s.endswith(o[:L]):
                            tail = max(tail, L)
                            break
                if tail:
                    out += s[:-tail]
                    self.pending = s[-tail:]
                else:
                    out += s
                return out
            self.held += s
            s = ""
            m = _LEAKED_FUNCTION_RE.match(self.held) or _LEAKED_TOOL_CALL_JSON_RE.match(self.held)
            if m:
                block, rest = self.held[:m.end()], self.held[m.end():]
                self.holding, self.held = False, ""
                name, args = _leaked_call(block)
                res = _check(self.ctx, name, args, "text")
                if res:
                    self.blocked.append(res)
                    out += f"[{res['message']} -- not run]"
                else:
                    out += block
                s = rest
                continue
            if len(self.held) > HOLD_MAX_CHARS or time.time() - self.since > HOLD_MAX_S:
                out += _defuse(self.held)
                self.holding, self.held = False, ""
            return out
        return out

    def flush(self) -> str:
        out = self.pending + (_defuse(self.held) if self.holding else "")
        self.pending, self.held, self.holding = "", "", False
        return out


def _gate_calls(ctx: Ctx, calls: list) -> tuple[list, list]:
    """calls: [{"id", "name", "arguments"}] -> (allowed, blocked)."""
    allowed, blocked = [], []
    for c in calls:
        res = _check(ctx, c.get("name") or "", c.get("arguments") or "", "tool_call")
        if res:
            blocked.append(res)
        else:
            allowed.append(c)
    return allowed, blocked


# ── a whole (non-streamed) answer ──────────────────────────────────────────────────────────────────────────────
def gate_json(data: dict, ctx: Ctx) -> dict:
    if not isinstance(data, dict):
        return data
    all_blocked = []
    for ch in data.get("choices") or []:
        msg = ch.get("message") or {}
        hold = _TextHold(ctx, ch.get("index", 0))
        content = msg.get("content")
        if isinstance(content, str) and content:
            msg["content"] = hold.feed(content) + hold.flush()
        calls = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function") or {}
            calls.append({"id": tc.get("id"), "name": fn.get("name"), "arguments": fn.get("arguments") or ""})
        allowed, blocked = _gate_calls(ctx, calls) if calls else ([], [])
        blocked = hold.blocked + blocked
        all_blocked += blocked
        if calls:
            keep_ids = {id(c) for c in allowed}
            msg["tool_calls"] = [tc for tc, c in zip(msg.get("tool_calls") or [], calls) if id(c) in keep_ids]
            if not msg["tool_calls"]:
                msg.pop("tool_calls", None)
                if ch.get("finish_reason") == "tool_calls":
                    ch["finish_reason"] = "stop"
        note = _notice(blocked, ctx.ended, _is_free(ctx))
        if note:
            msg["content"] = (msg.get("content") or "") + note
        ch["message"] = msg
    if all_blocked:
        data["kryex_blocked"] = [{"tool": b["tool"], "rule": b["rule"]} for b in all_blocked]
    return data


# ── a streamed answer ──────────────────────────────────────────────────────────────────────────────────────────
class _Stream:
    def __init__(self, ctx: Ctx):
        self.ctx = ctx
        self.calls: dict = {}                # choice -> {tool index -> {"id","name","arguments"}}
        self.holds: dict = {}                # choice -> _TextHold
        self.base: dict = {}
        self.finished: set = set()
        self.blocked: list = []

    def _hold(self, choice: int) -> _TextHold:
        if choice not in self.holds:
            self.holds[choice] = _TextHold(self.ctx, choice)
        return self.holds[choice]

    def _ev(self, choice: int, delta: dict, finish=None) -> bytes:
        ev = dict(self.base)
        ev["choices"] = [{"index": choice, "delta": delta, "finish_reason": finish}]
        return b"data: " + json.dumps(ev).encode() + b"\n\n"

    def _finish(self, choice: int, reason) -> list:
        out = []
        hold = self._hold(choice)
        rest = hold.flush()
        if rest:
            out.append(self._ev(choice, {"content": rest}))
        pending = [self.calls.get(choice, {})[i] for i in sorted(self.calls.get(choice, {}))]
        allowed, blocked = _gate_calls(self.ctx, pending) if pending else ([], [])
        blocked = hold.blocked + blocked
        hold.blocked = []
        self.blocked += blocked
        if allowed:
            out.append(self._ev(choice, {"tool_calls": [
                {"index": n, "id": c.get("id") or f"call_{n}", "type": "function",
                 "function": {"name": c.get("name") or "", "arguments": c.get("arguments") or ""}}
                for n, c in enumerate(allowed)]}))
        note = _notice(blocked, self.ctx.ended, _is_free(self.ctx))
        if note:
            out.append(self._ev(choice, {"content": note}))
        if reason == "tool_calls" and not allowed:
            reason = "stop"
        if reason is not None:
            out.append(self._ev(choice, {}, reason))
        self.calls.pop(choice, None)
        self.finished.add(choice)
        return out

    def _flush_all(self) -> list:
        out = []
        for choice in sorted(set(self.calls) | set(self.holds)):
            if choice not in self.finished:
                out += self._finish(choice, "tool_calls" if self.calls.get(choice) else None)
        return out

    def line(self, raw: bytes) -> list:
        s = raw.rstrip(b"\r")
        if not s:
            return []
        if not s.startswith(b"data:"):
            return [s + b"\n\n"]                      # comments / keepalives pass as they are
        payload = s[5:].strip()
        try:
            ev = json.loads(payload)
        except Exception:
            return [s + b"\n\n"]
        if not isinstance(ev, dict) or not isinstance(ev.get("choices"), list) or not ev["choices"]:
            return [b"data: " + json.dumps(ev).encode() + b"\n\n"]
        self.base = {k: v for k, v in ev.items() if k not in ("choices", "usage")}
        out = []
        keep = []
        for ch in ev["choices"]:
            choice = ch.get("index", 0)
            delta = dict(ch.get("delta") or {})
            for n, tc in enumerate(delta.pop("tool_calls", None) or []):
                i = tc.get("index", n)
                st = self.calls.setdefault(choice, {}).setdefault(i, {"id": "", "name": "", "arguments": ""})
                if tc.get("id"):
                    st["id"] = tc["id"]
                fn = tc.get("function") or {}
                if fn.get("name"):
                    st["name"] += fn["name"]
                if fn.get("arguments"):
                    st["arguments"] += fn["arguments"]
            if isinstance(delta.get("content"), str) and delta["content"]:
                delta["content"] = self._hold(choice).feed(delta["content"])
                if not delta["content"]:
                    delta.pop("content")
            reason = ch.get("finish_reason")
            if reason:
                if delta:
                    c2 = dict(ch, delta=delta, finish_reason=None)
                    keep.append(c2)
                out_finish = self._finish(choice, reason)
                if keep:
                    e2 = dict(ev, choices=keep)
                    e2.pop("usage", None)
                    out.append(b"data: " + json.dumps(e2).encode() + b"\n\n")
                    keep = []
                out += out_finish
                if ev.get("usage"):
                    out.append(b"data: " + json.dumps({**self.base, "choices": [], "usage": ev["usage"]}).encode() + b"\n\n")
                continue
            if delta:
                keep.append(dict(ch, delta=delta))
        if keep:
            out.append(b"data: " + json.dumps(dict(ev, choices=keep)).encode() + b"\n\n")
        return out

    def tail(self) -> list:
        out = self._flush_all()
        if self.blocked:
            out.append(b"data: " + json.dumps({"kryex_blocked": [{"tool": b["tool"], "rule": b["rule"]} for b in self.blocked]}).encode() + b"\n\n")
        return out


_GATE_ERROR = ("Kryex couldn't check the rest of this answer against your organization's rules, so it was stopped. "
               "Nothing more from it was passed on. Try again.")


def _error_end() -> list:
    """The stream's end after the check itself failed: a notice, a stop, the terminator -- never what was held."""
    ch = {"object": "chat.completion.chunk",
          "choices": [{"index": 0, "delta": {"content": "\n\n" + _GATE_ERROR}, "finish_reason": "stop"}]}
    return [b"data: " + json.dumps(ch).encode() + b"\n\n", b"data: [DONE]\n\n"]


def safe_json(data) -> dict:
    """A non-streamed answer whose check failed: the text notice only, no tool calls."""
    base = data if isinstance(data, dict) else {}
    return {"id": base.get("id") or "", "object": "chat.completion", "model": base.get("model") or "",
            "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": _GATE_ERROR}}],
            "usage": base.get("usage") or {}}


def gate_stream(chunks, ctx: Ctx):
    """Wraps an OpenAI-format SSE byte stream; yields the checked stream. Records what was blocked at the end."""
    st = _Stream(ctx)
    buf = b""
    done = False
    try:
        for piece in chunks:
            if not piece:
                continue
            buf += piece if isinstance(piece, bytes) else str(piece).encode()
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                if raw.startswith(b"data:") and raw[5:].strip() == b"[DONE]":
                    for b in st.tail():                 # what's still held is decided BEFORE the terminator
                        yield b
                    yield b"data: [DONE]\n\n"
                    done = True
                    continue
                for out in st.line(raw):
                    yield out
        if buf:
            for out in st.line(buf):
                yield out
        if not done:
            for b in st.tail():
                yield b
    except Exception as e:
        log.warning("brain: stream check failed (stream ended, nothing unchecked passed on): %s", e)
        if not done:
            for b in _error_end():
                yield b
    finally:
        record(ctx)


# ── recording ───────────────────────────────────────────────────────────────────────────────────────────────────
def record(ctx: Ctx) -> None:
    """Audit every blocked call, count them, and tell the org's admins about repeated attempts. Never raises."""
    counted = [b for b in ctx.blocks if b.get("counted")]
    if not counted or getattr(ctx, "_recorded", False):
        return
    ctx._recorded = True
    try:
        from .main import db
        from . import policy as _policy
        with db() as con:
            for b in counted:
                _policy.audit_event(con, "agent", ctx.actor, "agent.tool_blocked_server", {
                    "user_id": ctx.user_id, "tool": b["tool"], "capability": b["capability"], "rule": b["rule"],
                    "preview": str(b.get("preview") or "")[:200], "where": b.get("where"), "model": ctx.model,
                    "counter": ctx.key_kind}, org_id=ctx.org_id,
                    session_id=ctx.session_key[2:] if ctx.session_key.startswith("s:") else None)
            k_s = f"blk:{ctx.user_id}:{ctx.session_key}"
            k_h = f"blkh:{ctx.user_id}"
            rows = con.run(f"""insert into kryex.rate_counters (key, bucket, n) values (:ks, {_TEN}, :n), (:kh, {_HOUR}, :n)
                               on conflict (key, bucket) do update set n = kryex.rate_counters.n + excluded.n
                               returning key, n""", ks=k_s, kh=k_h, n=len(counted))
            hour = next((int(n) for k, n in rows if k == k_h), 0)
            if hour >= ADMIN_ALERT_PER_HOUR and hour - len(counted) < ADMIN_ALERT_PER_HOUR:
                _policy.audit_event(con, "system", "brain", "agent.tool_block_repeated",
                                    {"user_id": ctx.user_id, "count_hour": hour, "model": ctx.model}, org_id=ctx.org_id)
                try:
                    from . import notify as _notify
                    for addr in _notify.admins_of(con, ctx.org_id):
                        _notify.send_async("policy_repeated_blocks", addr,
                                           {"person": ctx.actor, "count": hour, "rules": sorted({b["rule"] for b in counted})},
                                           ref=f"{ctx.user_id}:{int(time.time() // 3600)}")
                except Exception as e:
                    log.warning("brain: admin alert skipped: %s", e)
    except Exception as e:
        log.warning("brain: recording blocked calls failed: %s", e)


async def agate_stream(chunks, ctx: Ctx):
    """gate_stream for Starlette's async body iterator (a StreamingResponse wraps a sync generator into one). The
    recording runs on its own thread: database work never blocks the event loop."""
    import threading
    st = _Stream(ctx)
    buf = b""
    done = False
    try:
        async for piece in chunks:
            if not piece:
                continue
            buf += piece if isinstance(piece, bytes) else str(piece).encode()
            while b"\n" in buf:
                raw, buf = buf.split(b"\n", 1)
                if raw.startswith(b"data:") and raw[5:].strip() == b"[DONE]":
                    for b in st.tail():
                        yield b
                    yield b"data: [DONE]\n\n"
                    done = True
                    continue
                for out in st.line(raw):
                    yield out
        if buf:
            for out in st.line(buf):
                yield out
        if not done:
            for b in st.tail():
                yield b
    except Exception as e:
        log.warning("brain: stream check failed (stream ended, nothing unchecked passed on): %s", e)
        if not done:
            for b in _error_end():
                yield b
    finally:
        threading.Thread(target=record, args=(ctx,), daemon=True, name="kryex-brain-record").start()
