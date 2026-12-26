"""Tool calls and their results, exactly as a model must receive them: checked, and repaired, at send time.

Every provider insists that the model's tool calls are answered right after the message that makes them. A request
that breaks the rule is refused whole -- OpenAI: "messages with role 'tool' must be a response to a preceeding message
with 'tool_calls'"; Anthropic: "unexpected `tool_use_id` found in `tool_result` blocks" / "tool_use ids were found
without tool_result blocks immediately after". The request is built from the stored conversation, so every retry is
refused the same way and the conversation is dead (Kryex Chat, 2026-12-04 and 2026-12-09: the long-chat cut in
chat/engine._fit sent a lone tool result as the whole conversation; Retry, and a switch to Claude, failed every time).

repair_openai / repair_anthropic hand back the SAME list when it is already valid (the prompt cache sees the same
bytes), and otherwise a valid copy:
  * each call's result directly after its call -- a "Send now" note, a stop note or a late "chat was closed" answer
    that landed in between goes after the results instead;
  * a call with no result gets one placeholder ([Not run.], the words Chat always used);
  * a result whose call isn't in the conversation becomes a short plain note where it was (never a tool result);
  * a second result for the same call is dropped; a call id used twice is renamed on the wire (pairs stay together);
  * the conversation never starts with the model's turn or a tool result (a short note goes first);
  * Anthropic only: tool results first in their message, no empty text blocks or empty messages (blank ones neither: many
    models write a line break before a tool call); call ids of letters, digits, _ and - (others are respelled).
Nothing stored is rewritten: a conversation saved by older code is repaired on its next request and simply works.
problems_openai / problems_anthropic say what is wrong (the definition of valid the repair is held to; tests use them).
"""
from __future__ import annotations

import json
import logging
import re
from collections import Counter

log = logging.getLogger("kryex.tool_history")

NOT_RUN = "[Not run.]"
ORPHAN_NOTE = "[An earlier tool result (the call it answered is no longer part of this conversation):]\n"
ORPHAN_MAX = 2000
START_NOTE = "[Earlier messages of this conversation are not included here.]"
_ID_BAD = re.compile(r"[^a-zA-Z0-9_-]")     # what Anthropic refuses in a call id ("functions.search:0" from other models)
_SYS = ("system", "developer")


# ── small readers ───────────────────────────────────────────────────────────────────────────────────────────────────
def _is_use(b) -> bool:
    return isinstance(b, dict) and b.get("type") == "tool_use"


def _is_res(b) -> bool:
    return isinstance(b, dict) and b.get("type") == "tool_result"


def _blank(c) -> bool:
    return isinstance(c, str) and not c.strip()


def _empty_text(b) -> bool:
    return isinstance(b, dict) and b.get("type") == "text" and not str(b.get("text") or "").strip()


def _text(c) -> str:
    """A result's content as plain text (a string, or text blocks / parts)."""
    if c is None:
        return ""
    if isinstance(c, str):
        return c
    if isinstance(c, list):
        return "\n".join(str(p.get("text") or "") for p in c if isinstance(p, dict) and p.get("type") in (None, "text"))
    return json.dumps(c, ensure_ascii=False)


def _oa_calls(m: dict) -> list:
    """An OpenAI assistant message's call ids, in order: tool_calls, then Anthropic-shaped tool_use blocks in content
    (the gateway passes those through to an Anthropic upstream as they are)."""
    ids = [str((t or {}).get("id") or "") for t in (m.get("tool_calls") or []) if isinstance(t, dict)]
    c = m.get("content")
    if isinstance(c, list):
        ids += [str(b.get("id") or "") for b in c if _is_use(b)]
    return ids


def _oa_empty_assistant(m: dict) -> bool:
    """No content and no calls: OpenAI refuses it ("expected a string, got null"). An empty string is accepted there
    (the Anthropic side drops what it can't take, below)."""
    c = m.get("content")
    return not _oa_calls(m) and (c is None or c == [])


# ── what is wrong ───────────────────────────────────────────────────────────────────────────────────────────────────
def problems_openai(messages) -> list:
    """What an OpenAI-format request would be refused for ([] = valid)."""
    if not isinstance(messages, list):
        return ["messages is not a list"]
    out, seen, n = [], set(), len(messages)
    first = next((m for m in messages if not (isinstance(m, dict) and m.get("role") in _SYS)), None)
    if first is not None and not (isinstance(first, dict) and first.get("role") == "user"):
        out.append(f"starts with {first.get('role') if isinstance(first, dict) else type(first).__name__}")
    i = 0
    while i < n:
        m = messages[i]
        if not isinstance(m, dict):
            out.append(f"{i}: not a message")
            i += 1
            continue
        role = m.get("role")
        if role == "assistant":
            ids = _oa_calls(m)
            if _oa_empty_assistant(m):
                out.append(f"{i}: empty assistant message")
            for x in ids:
                if not x:
                    out.append(f"{i}: a call without an id")
                elif x in seen:
                    out.append(f"{i}: call id {x} used twice")
                seen.add(x)
            got, j = [], i + 1
            while j < n and isinstance(messages[j], dict) and messages[j].get("role") == "tool":
                got.append(str(messages[j].get("tool_call_id") or ""))
                j += 1
            if not got and j < n and isinstance(messages[j], dict) and messages[j].get("role") == "user" \
                    and isinstance(messages[j].get("content"), list) and any(_is_res(b) for b in messages[j]["content"]):
                # Anthropic's shape in an OpenAI-format list: OpenAI, Gemini and the Responses API only read tool
                # messages (the Anthropic proxy never checks this list: it translates, then repair_anthropic).
                out.append(f"{j}: tool results inside a user message, not as tool messages")
                got = [str(b.get("tool_use_id") or "") for b in messages[j]["content"] if _is_res(b)]
                j += 1
            want = Counter(x for x in ids if x)
            if Counter(got) != want:
                out.append(f"{i}: calls {sorted(want)} answered by {got}")
            i = j
            continue
        if role == "tool":
            out.append(f"{i}: tool result {m.get('tool_call_id')!r} without its call right before it")
        elif role == "user" and isinstance(m.get("content"), list) and any(_is_res(b) for b in m["content"]):
            out.append(f"{i}: tool_result block without its call right before it")
        i += 1
    return out


def problems_anthropic(msgs) -> list:
    """What an Anthropic Messages request (the `messages` list; system is separate) would be refused for."""
    if not isinstance(msgs, list):
        return ["messages is not a list"]
    out, seen, n = [], set(), len(msgs)
    if n and not (isinstance(msgs[0], dict) and msgs[0].get("role") == "user"):
        out.append(f"starts with {msgs[0].get('role') if isinstance(msgs[0], dict) else type(msgs[0]).__name__}")
    for i, m in enumerate(msgs):
        if not isinstance(m, dict) or m.get("role") not in ("user", "assistant"):
            out.append(f"{i}: not a user or assistant message")
            continue
        c = m.get("content")
        if c is None or c == [] or _blank(c):
            out.append(f"{i}: empty {m['role']} message")
            continue
        if isinstance(c, list) and any(_empty_text(b) for b in c):
            out.append(f"{i}: empty text block")
        if m["role"] == "assistant":
            ids = [str(b.get("id") or "") for b in c if _is_use(b)] if isinstance(c, list) else []
            for x in ids:
                if not x:
                    out.append(f"{i}: a call without an id")
                elif x in seen:
                    out.append(f"{i}: call id {x} used twice")
                elif _ID_BAD.search(x):
                    out.append(f"{i}: call id {x} has characters Anthropic refuses")
                seen.add(x)
            if ids:
                nxt = msgs[i + 1] if i + 1 < n else None
                nc = nxt.get("content") if isinstance(nxt, dict) and nxt.get("role") == "user" else None
                if not isinstance(nc, list):
                    out.append(f"{i}: calls {ids} not answered in the next message")
                else:
                    lead = 0
                    while lead < len(nc) and _is_res(nc[lead]):
                        lead += 1
                    if any(_is_res(b) for b in nc[lead:]):
                        out.append(f"{i + 1}: tool results after other content")
                    got = [str(b.get("tool_use_id") or "") for b in nc if _is_res(b)]
                    if Counter(got) != Counter(x for x in ids if x):
                        out.append(f"{i}: calls {ids} answered by {got}")
        elif isinstance(c, list) and any(_is_res(b) for b in c):
            prev = msgs[i - 1] if i > 0 else None
            if not (isinstance(prev, dict) and prev.get("role") == "assistant" and isinstance(prev.get("content"), list)
                    and any(_is_use(b) for b in prev["content"])):
                out.append(f"{i}: tool results without their calls right before them")
    return out


# ── the repair: parse -> pair -> build ──────────────────────────────────────────────────────────────────────────────
# Items: {"k": "sys"|"user"|"asst"|"res", "m": the source message, ...}. A user message that carries tool_result blocks
# splits into one "res" item per block and a "user" item for whatever else it says (`rest`).
def _parse(messages: list, fmt: str) -> list:
    items = []
    for m in messages:
        if not isinstance(m, dict):
            continue
        role, c = m.get("role"), m.get("content")
        if fmt == "openai" and role in _SYS:
            items.append({"k": "sys", "m": m})
        elif fmt == "openai" and role == "tool":
            items.append({"k": "res", "id": str(m.get("tool_call_id") or ""), "m": m})
        elif role == "assistant":
            if fmt == "openai":
                items.append({"k": "asst", "m": m, "ids": _oa_calls(m), "empty": _oa_empty_assistant(m)})
            else:
                blocks = [b for b in c if not _empty_text(b)] if isinstance(c, list) else ("" if _blank(c) else c)
                ids = [str(b.get("id") or "") for b in blocks if _is_use(b)] if isinstance(blocks, list) else []
                items.append({"k": "asst", "m": m, "ids": ids, "blocks": blocks, "empty": not blocks})
        elif role == "user":
            if isinstance(c, list) and any(_is_res(b) for b in c):
                for b in c:
                    if _is_res(b):
                        items.append({"k": "res", "id": str(b.get("tool_use_id") or ""), "b": b, "m": m})
                rest = [b for b in c if not _is_res(b) and not (fmt == "anthropic" and _empty_text(b))]
                if rest:
                    items.append({"k": "user", "m": m, "rest": rest})
            elif fmt == "anthropic":
                rest = [b for b in c if not _empty_text(b)] if isinstance(c, list) else ("" if _blank(c) else c)
                if rest:
                    items.append({"k": "user", "m": m, "rest": rest})
            else:
                items.append({"k": "user", "m": m})
        elif fmt == "openai":
            items.append({"k": "sys", "m": m})        # an unknown role stays where it was (not ours to judge)
    return items


def _pair(items: list, stats: Counter, plain_ids: bool = False) -> list:
    """Each assistant item followed by its results (or placeholders); results left over become notes or are dropped.
    plain_ids: call ids respelled with the characters Anthropic takes."""
    n, consumed, answered, used, out = len(items), set(), set(), set(), []
    for k, it in enumerate(items):
        kind = it["k"]
        if kind == "asst":
            if it["empty"]:
                stats["empty_dropped"] += 1
                continue
            picks = []
            for x, cid in enumerate(it["ids"]):
                p = None
                if cid:
                    for q in range(k + 1, n):         # its result: after it, before another call with the same id
                        o = items[q]
                        if o["k"] == "asst" and cid in o["ids"]:
                            break
                        if o["k"] == "res" and o["id"] == cid and q not in consumed:
                            p = q
                            break
                wire = _ID_BAD.sub("_", cid) if plain_ids else cid
                if not wire or wire in used:
                    wire = f"{wire or 'call'}_kx{k}_{x}"
                if wire != cid:
                    stats["renamed"] += 1
                used.add(wire)
                if p is not None:
                    consumed.add(p)
                    answered.add(cid)
                    if p > k + len(it["ids"]):
                        stats["moved"] += 1
                else:
                    stats["placeholders"] += 1
                picks.append((p, wire))
            # Results already right after their call keep their own order (as they were); moved ones follow the calls.
            in_place = {p for p, _ in picks} == set(range(k + 1, k + 1 + len(picks)))
            order = sorted(picks, key=lambda t: t[0]) if in_place else picks
            out.append(dict(it, wires=[w for _, w in picks],
                            results=[(items[p] if p is not None else None, w) for p, w in order]))
        elif kind == "res":
            if k in consumed:
                continue
            if it["id"] and it["id"] in answered:
                stats["duplicates_dropped"] += 1    # a second answer to a call that already has one
                continue
            text = _text(it["b"].get("content") if "b" in it else it["m"].get("content"))
            stats["orphans_noted"] += 1
            out.append({"k": "note", "text": ORPHAN_NOTE + (text[:ORPHAN_MAX] + ("\n[…]" if len(text) > ORPHAN_MAX else ""))})
        else:
            out.append(it)
    first = next((o for o in out if o["k"] != "sys"), None)
    if first is not None and first["k"] == "asst":
        out.insert(out.index(first), {"k": "note", "text": START_NOTE})
        stats["start_note"] += 1
    return out


def _renamed(blocks_or_calls: list, ids_iter, key: str) -> list:
    out = []
    for b in blocks_or_calls:
        if key == "tool_calls" or _is_use(b):
            w = next(ids_iter)
            out.append(b if str(b.get("id") or "") == w else dict(b, id=w))
        else:
            out.append(b)
    return out


def _build_openai(out: list) -> list:
    msgs = []
    for it in out:
        k = it["k"]
        if k in ("sys", "user"):
            msgs.append(dict(it["m"], content=it["rest"]) if "rest" in it else it["m"])
        elif k == "note":
            msgs.append({"role": "user", "content": it["text"]})
        else:
            m, wires = it["m"], iter(it["wires"])
            tc = [t for t in (m.get("tool_calls") or []) if isinstance(t, dict)]
            new = dict(m)
            if tc:
                new["tool_calls"] = _renamed(tc, wires, "tool_calls")
            if isinstance(m.get("content"), list) and any(_is_use(b) for b in m["content"]):
                new["content"] = _renamed(m["content"], wires, "content")
            msgs.append(new)
            for res, w in it["results"]:
                if res is None:
                    msgs.append({"role": "tool", "tool_call_id": w, "content": NOT_RUN})
                elif "b" in res:
                    msgs.append({"role": "tool", "tool_call_id": w, "content": _text(res["b"].get("content"))})
                else:
                    msgs.append(res["m"] if str(res["m"].get("tool_call_id") or "") == w else dict(res["m"], tool_call_id=w))
    return msgs


def _build_anthropic(out: list) -> list:
    msgs: list = []

    def to_user(blocks):
        if not blocks:
            return
        if msgs and msgs[-1]["role"] == "user":                  # after the results of the call before, or merged
            prev = msgs[-1]["content"]
            prev = prev if isinstance(prev, list) else [{"type": "text", "text": prev}]
            msgs[-1] = dict(msgs[-1], content=prev + blocks)
        else:
            msgs.append({"role": "user", "content": blocks})
    for it in out:
        k = it["k"]
        if k == "user":
            r = it["rest"]
            to_user(r if isinstance(r, list) else [{"type": "text", "text": r}])
        elif k == "note":
            to_user([{"type": "text", "text": it["text"]}])
        elif k == "asst":
            m, blocks = it["m"], it["blocks"]
            if isinstance(blocks, list):
                blocks = _renamed(blocks, iter(it["wires"]), "content")
            content = blocks if isinstance(blocks, list) else [{"type": "text", "text": blocks}]
            if msgs and msgs[-1]["role"] == "assistant":             # the one before made no calls: one turn
                msgs[-1] = dict(msgs[-1], content=list(msgs[-1]["content"]) + content)
            else:
                msgs.append(dict(m, content=content))
            if it["results"]:
                res_blocks = []
                for res, w in it["results"]:
                    if res is None:
                        res_blocks.append({"type": "tool_result", "tool_use_id": w, "content": NOT_RUN, "is_error": True})
                    else:
                        b = res["b"]
                        res_blocks.append(b if str(b.get("tool_use_id") or "") == w else dict(b, tool_use_id=w))
                msgs.append({"role": "user", "content": res_blocks})
    return msgs


def _report(where: str, fmt: str, before: list, stats: Counter) -> None:
    try:
        log.warning("tool history repaired before sending (%s, %s): %s; was: %s", where or "-", fmt,
                    dict((k, v) for k, v in stats.items() if v), "; ".join(before[:4])[:400])
    except Exception:
        pass


def repair_openai(messages, where: str = ""):
    """An OpenAI-format message list that every provider accepts (the same list when it already is one)."""
    if not isinstance(messages, list):
        return messages
    bad = problems_openai(messages)
    if not bad:
        return messages
    stats: Counter = Counter()
    fixed = _build_openai(_pair(_parse(messages, "openai"), stats))
    _report(where, "openai", bad, stats)
    return fixed


def repair_anthropic(msgs, where: str = ""):
    """An Anthropic Messages list that the API accepts (the same list when it already is one)."""
    if not isinstance(msgs, list):
        return msgs
    bad = problems_anthropic(msgs)
    if not bad:
        return msgs
    stats: Counter = Counter()
    fixed = _build_anthropic(_pair(_parse(msgs, "anthropic"), stats, plain_ids=True))
    _report(where, "anthropic", bad, stats)
    return fixed


def repair_body(body, where: str = ""):
    """A Chat Completions body with its messages repaired (the same dict when nothing needed changing)."""
    if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
        return body
    fixed = repair_openai(body["messages"], where)
    return body if fixed is body["messages"] else dict(body, messages=fixed)
