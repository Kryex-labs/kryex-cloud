"""One chat turn in the cloud: the person's message -> the model -> the tools it asks for -> the model ... -> its answer.

It speaks Kryex Code's own language, so the app's Chat draws a cloud chat exactly as it draws one on a machine:
  * the live reply is the desktop's /code/chat event stream: session, thinking_block_start / thinking_delta /
    thinking_block_end, text_chunk, tool_call, tool_result, artifact_start / artifact_delta / artifact_render, usage,
    notice, steer_applied, error / quota_exceeded, done;
  * the conversation is stored as the desktop stores it (content blocks: text, image, tool_use, tool_result; _id,
    _ts, _model, _thinking, _steer, _nudge, display-only notes for errors / Stop), with turn_meta and attachments, so
    /code/sessions/load returns what the app already replays.

Every model step goes through the gateway's own `_chat_completions(request, body, user)` (or the person's own key,
ownkey.py), so model access, the free plan's rules, quotas, the organization's rules (app/brain.py), effort levels and
the Claude -> free-model fallback apply exactly as for Kryex Code. Nothing is re-implemented or bypassed here.
One turn per chat at a time across every instance (index.take_lease); Stop and "Send now" messages reach the running
turn through the database, whichever instance runs it. No step limit: a turn ends when the model answers, the person
stops it, or the SAME tool calls repeat (runaway).
"""
from __future__ import annotations

import base64
import copy
import json
import logging
import os
import re
import asyncio
import time
import uuid

from fastapi import HTTPException
from fastapi.responses import JSONResponse
from starlette.concurrency import run_in_threadpool

from . import artifacts as _arts
from . import connect as _connect
from . import index as _index
from . import memory as _memory
from . import ownkey as _ownkey
from . import prices as _prices
from . import skills as _skills
from . import store as _store
from . import tools as _tools
from .. import effort_caps as _effort_caps
from .. import tool_history as _tool_history
from . import failures as _failures

log = logging.getLogger("kryex.chat")

SYSTEM = (
    "You are Kryex, a helpful, honest assistant made by Kryex Labs, talking with a person in Kryex Chat.\n"
    "- Answer clearly and directly. Use markdown when it helps (headings, lists, tables, code blocks).\n"
    "- Don't introduce yourself, say your name or list what you can do unless the person asks who you are or what "
    "you can do. Reply to what they actually said: a greeting gets a short, natural greeting back.\n"
    "- For anything recent, specific or checkable, use web_research and cite the sources you used. Never invent "
    "sources. To read a link the person gives, call web_research with that url.\n"
    "- For a report, dashboard, one-page tool or a document to keep or share, make an artifact (create_artifact) and "
    "change it with edit_artifact. For a code file, script or data file they will want to keep or download, save it "
    "with write_file instead of pasting all of it. Keep short snippets in your answer.\n"
    "- When the person asks for a Word document, an Excel sheet, a PowerPoint deck or a PDF (or a file to download, "
    "print or send), make it with create_document.\n"
    "- Files the person attached are named in their message; images and PDFs are shown to you directly, read the "
    "others with read_file.\n"
    "- Here you can't run code, open a terminal, browse interactively or change files on a computer. If the person "
    "needs that, suggest Kryex Code (the Code tab), which works in a real project.\n"
    "- Never offer to open a browser or a local address (localhost, 127.0.0.1): nothing runs here. To show a page, "
    "make an artifact; to run their project, point them to the Code tab.\n"
    "- Write maths, physics and chemistry formulas in LaTeX so they show as formulas: $...$ inline, $$...$$ on its own "
    "line, \\ce{...} for chemical formulas and reactions (for example $\\ce{2H2 + O2 -> 2H2O}$). Not inside code "
    "blocks unless they asked for the source.\n"
)
STEER_NOTE = ("[The person sent the message below while you were working on their request. Read it now: if it changes "
              "what they want, adjust; if it is a question, answer it; otherwise carry on. Mention briefly that you saw it.]")
EMPTY_NOTE = ("The model didn't answer this one (it may have declined). Try rephrasing it, or pick another model.")
# A reply that was all thinking and no answer (2026-12-10): asked once more with the thinking turned down, then this.
THOUGHT_ONLY_NOTE = "The model spent its whole reply thinking, so I asked again with less thinking."
THOUGHT_ONLY_FAILED = "The model used all of its room to think and never replied. Try again, or pick another model."
FALLBACK_NOTE = "The model you picked couldn't answer just now, so another Kryex model answered."
# A reply that reached the longest one answer can be, or that the provider dropped half way (gateway: kryex_cut).
LENGTH_NOTE = "This reply reached the longest a single answer can be. Say \"continue\" and I'll go on from here."
DROPPED_NOTE = "The connection to the model broke and this reply was cut off. Say \"continue\" and I'll go on from here."
# What the model reads when its tool call never arrived whole (Kryex Code's own words): never run with half its arguments.
CUT_CALL = ("[Output cut off] Your reply was cut off while you were writing this {name} call, so the call was incomplete and "
            "nothing was saved or changed. Do not send the same large content again in one call: make a short first version, "
            "then add the rest in several smaller pieces.")
BAD_CALL = ("[Malformed arguments] The arguments for {name} were not valid JSON, so nothing was run. Send the call again "
            "with complete, valid arguments.")
MAX_CUT_STEPS = 3             # steps in a row cut off in the middle of a call, then the turn ends in words
CUT_STOP = ("I kept being cut off while writing this, so I stopped. Ask me for a smaller piece at a time, for example one "
            "section per message.")
MAX_SAME_STEPS = 5            # the same calls, word for word, in a row, then the turn ends in words
LOOP_STOP = ("I stopped because I was repeating the same step and getting nowhere. Tell me what to do differently, or ask in "
             "another way.")
PACE_WAITS = 3                # how often a turn waits out the free plan's pace (requests a minute) before it says so
# Retry (the error card's button): the desktop's own note, added only after a finished reply (see turn()).
RETRY_NOTE = ("[[KRYEX_RETRY]] The previous attempt stopped with an error before it finished. Continue from exactly "
              "where you stopped: don't repeat steps that are already done, and check the current state first if unsure.")
IMAGE_MAX = 8 * 1024 * 1024
# An approval card waits this long for the person, then the action isn't run. Kept under Cloud Run's request time
# limit (the service's --timeout, 300 s by default) so a waiting turn is never cut off mid-way.
APPROVAL_WAIT_S = int(os.environ.get("KRYEX_CHAT_APPROVAL_WAIT_S", "240") or 240)
APPROVAL_POLL_S = 1.0
# Once a chat has read from the person's connectors (their email, files, calendar ...), opening a link they didn't
# give is asked first: a planted instruction in an email or page could otherwise hide their data in a link's address.
LINK_REASON = ("Kryex has read from your connected accounts in this chat, and you didn't give it this link. Check the "
               "address before it opens: a page or email could try to send your information somewhere.")
LINK_DENIED = ("[User didn't allow opening this link. Do not open it, and do not try to reach it another way (another "
               "link, a search). Carry on without it, and tell the person briefly if it mattered.]")
LINK_NO_ANSWER = ("[The person didn't answer in time, so this link wasn't opened. Carry on without it, or ask them "
                  "whether to open it.]")


def link_given(conv: dict, url: str) -> bool:
    """The person wrote (or pasted) this link themselves in one of their own messages."""
    u = str(url or "").strip().rstrip("/.,;)").lower()
    if not u:
        return False
    for m in conv.get("messages") or []:
        if m.get("role") != "user" or m.get("_nudge") or m.get("_retry_marker"):
            continue
        texts = [str(b.get("text") or "") for b in (m.get("content") or []) if isinstance(b, dict) and b.get("type") == "text"]
        texts.append(str(m.get("_task") or ""))
        if any(u in t.lower() for t in texts):
            return True
    return False
ATTACH_TEXT_MAX = 60_000


def _ev(d: dict) -> bytes:
    return ("data: " + json.dumps(d, ensure_ascii=False) + "\n\n").encode("utf-8")


CRASH_NOTE = ("Something went wrong on Kryex's side while answering. What you sent is saved; press Retry or send it "
              "again. If it keeps happening, report it from the menu.")


def trace(severity: str, message: str, **fields) -> None:
    """One structured log line (Cloud Run reads JSON on stdout: severity, message, the fields). Never message text,
    files or keys: ids, counts, names, timings and error types only. Never raises."""
    try:
        import sys
        sys.stdout.write(json.dumps({"severity": severity, "message": message, "component": "chat", **fields},
                                    ensure_ascii=False, default=str)[:20000] + "\n")
        sys.stdout.flush()
    except Exception:
        pass


def _with_db(fn):
    from ..main import db
    with db() as con:
        return fn(con)


def new_id(prefix: str = "m") -> str:
    return prefix + uuid.uuid4().hex[:16]


def _text_of(blocks) -> str:
    if isinstance(blocks, str):
        return blocks
    return "\n".join(str(b.get("text") or "") for b in (blocks or []) if isinstance(b, dict) and b.get("type") == "text")


def session_id_for(cid: str) -> str:
    return "chat-" + cid


def resolve_model(user: dict, mid: str) -> str:
    """The app's model id -> the gateway's model key. The app names a Kryex model "kryex-<name>" (kryex_account.py's
    synced entries: "kryex-" + key.split("/", 1)[-1] with "/" -> "-"); keys, own-key ids (own:/byo:) pass through.
    A Kryex model that was switched off since the chat picked it still gets its own key, so the gateway knows which one
    it was and another model answers (gateway._turned_off_stand_in)."""
    mid = str(mid or "").strip()
    if not mid or _ownkey.is_own(mid) or "/" in mid or not mid.startswith("kryex-"):
        return mid
    try:
        from .. import gateway as _gw
        for m in ((_gw.list_models(user) or {}).get("data") or []):
            key = str((m or {}).get("id") or "")
            if key and "kryex-" + key.split("/", 1)[-1].replace("/", "-") == mid:
                return key
        return _gw.turned_off_key(mid) or mid
    except Exception as e:
        log.info("chat: couldn't map model %s (%s)", mid, type(e).__name__)
    return mid


# ── what the model receives ─────────────────────────────────────────────────────────────────────────────────────────
def _image_part(uid: str, cid: str, src: dict) -> dict | None:
    raw = _store.get_obj(uid, cid, f"f/{src.get('file_id')}")
    if raw is None:
        return None
    return {"type": "image_url", "image_url": {"url": f"data:{src.get('media_type') or 'image/png'};base64,"
                                                      f"{base64.b64encode(raw).decode('ascii')}"}}


def _build(uid: str, conv: dict, caps: dict | None = None, cache: dict | None = None) -> list:
    """The stored conversation as an OpenAI-format message list (the gateway's input). Display-only notes are left out.
    caps {stored message index: L}: that message's attached files' text, PDFs and tool results shortened to about L
    characters each (_shorten); None = everything whole (what is sent whenever it fits). cache: files read from storage
    once per request, however often the list is built."""
    cid = conv["id"]
    files = conv.get("files") or {}
    cache = {} if cache is None else cache
    caps = caps or {}
    names = _tool_names(conv) if caps else {}
    out: list = []
    for i, m in enumerate(conv.get("messages") or []):
        if not isinstance(m, dict) or m.get("_display_only"):
            continue
        blocks = m.get("content") if isinstance(m.get("content"), list) else [{"type": "text", "text": str(m.get("content") or "")}]
        if m.get("role") == "assistant":
            calls = [{"id": b.get("id"), "type": "function",
                      "function": {"name": b.get("name") or "", "arguments": json.dumps(b.get("input") or {}, ensure_ascii=False)}}
                     for b in blocks if b.get("type") == "tool_use"]
            w = {"role": "assistant", "content": _text_of(blocks) or None}
            if calls:
                w["tool_calls"] = calls
            if w["content"] or calls:
                out.append(w)
            continue
        cap = caps.get(i)
        for b in blocks:
            if b.get("type") == "tool_result":
                c = b.get("content")
                c = c if isinstance(c, str) else _text_of(c)
                if cap is not None and len(c) > cap:
                    c = _shorten(c, cap, f"{names.get(b.get('tool_use_id')) or 'tool'} result")
                out.append({"role": "tool", "tool_call_id": b.get("tool_use_id"), "content": c})
        text = m.get("_task") or _text_of(blocks)
        if m.get("_extra"):
            extra = m["_extra"] if cap is None else _shorten_extra(m["_extra"], cap)
            text = (text + "\n\n" + extra).strip()
        left_out = []                                   # PDFs not sent again (an older message of a long chat)
        if cap is not None and cap < _PDF_SIZE:
            left_out = [str((files[fid] or {}).get("name") or "attached") for fid in m.get("_pdf") or [] if fid in files]
            if left_out:
                text = (text + "\n\n" + "\n".join(f"[PDF {n} is not included here to keep the request within its size; "
                                                  f"ask the person to attach it again if it matters.]" for n in left_out)).strip()
        if m.get("_memhint"):
            text = (text + "\n\n" + m["_memhint"]).strip()
        parts = [{"type": "text", "text": text}] if text else []
        for b in blocks:
            if b.get("type") == "image" and (b.get("source") or {}).get("type") == "kx_file":
                key = ("img", (b.get("source") or {}).get("file_id"))
                if key not in cache:
                    cache[key] = _image_part(uid, cid, b["source"])
                if cache[key]:
                    parts.append(cache[key])
        for fid in ([] if left_out else m.get("_pdf") or []):
            f = files.get(fid)
            key = ("pdf", fid)
            if key not in cache:
                raw = _store.get_obj(uid, cid, f"f/{fid}") if f else None
                cache[key] = (None if raw is None else
                              {"type": "file", "file": {"filename": f["name"],
                               "file_data": "data:application/pdf;base64," + base64.b64encode(raw).decode("ascii")}})
            if cache[key]:
                parts.append(cache[key])
        if not parts:
            continue
        msg = {"role": "user", "content": parts if any(p["type"] != "text" for p in parts) else text}
        if out and out[-1]["role"] == "user":                 # one user turn (a steer note + its message, etc.)
            prev = out[-1]["content"]
            prev = prev if isinstance(prev, list) else [{"type": "text", "text": prev}]
            cur = msg["content"] if isinstance(msg["content"], list) else [{"type": "text", "text": msg["content"]}]
            out[-1]["content"] = prev + cur
        else:
            out.append(msg)
    return out


def _wire(uid: str, conv: dict, budget: int | None = None) -> list:
    """What the model receives: the conversation (_build), every tool call answered right after it, within `budget`
    characters (the answering model's own window less the system prompt, the tools and room for its answer:
    message_budget; CONTEXT_MAX_CHARS when the window isn't known).

    Every call answered right after it, before the cut (so a call and its result are one piece to keep or leave out) and
    again after it: an open call ([Not run.]), a result that landed after a note (a chat brought over from a machine, a
    late "chat was closed" answer) moved back to its call, a result whose call is gone made a note. Repaired here on the
    way out, never in storage: a conversation saved by older code works on its next message.

    A conversation bigger than the budget is made smaller in this order, each step only when the one before isn't
    enough (2026-12-10: the 12-09 chat lost all 11 of its files to a fixed 400,000-character cut):
      1. older attached files' text, PDFs and tool results shortened to a head and tail excerpt with a one-line note
         ("[file X shortened: N of M characters kept]"), all to the same length, as long as fits;
      2. whole older messages left out, oldest first (_fit), the older ones still sent as short as they go;
      3. only then the person's latest message and this answer's steps: their files and results shortened the same way;
      4. last, the oldest steps of this answer (_fit).
    A conversation that fits is sent exactly as stored: byte for byte the same request (the prompt cache keeps it)."""
    B = CONTEXT_MAX_CHARS if budget is None else max(int(budget), 1)
    cache: dict = {}
    out = _tool_history.repair_openai(_build(uid, conv, None, cache), "chat")
    pins = set(conv.get("pinned_ids") or [])
    pinned = [_text_of(m.get("content")) for m in conv.get("messages") or [] if m.get("_id") in pins]
    notes = str(conv.get("working_notes") or "")
    total = sum(_size(m) for m in out)
    if total > B:
        out = _shrink(uid, conv, out, total, B, pinned, notes, cache)
    out = _fit(out, pinned, notes, B)
    return _tool_history.repair_openai(out, "chat fit")


# ── shortening before leaving out ──────────────────────────────────────────────────────────────────────────────────
_PIECE_FLOOR = 1_200        # characters an attached file or a tool result keeps at the least before messages are left out
_PDF_SIZE = 2_000           # what _size counts for a PDF (or image) part; a PDF gives way once text pieces are this short
_NOTE_COST = 160            # what the note and the "[…]" mark add to one shortened piece (at most)
_PDF_NOTE_COST = 160
_GAP = "\n[…]\n"
# Where one attachment in _extra ends and the next begins (build_user_message's headers, and the working-notes block a
# turn adds), so each attached file is shortened on its own and nothing else is.
_SECTION_RE = re.compile(r"(?m)^\[(?:(Attached(?: [A-Za-z ]+)?|Pasted): ([^\n]*)\]$|The person edited your working notes)")


def _tool_names(conv: dict) -> dict:
    return {b.get("id"): b.get("name") for m in conv.get("messages") or []
            if isinstance(m, dict) and m.get("role") == "assistant"
            for b in (m.get("content") if isinstance(m.get("content"), list) else []) if b.get("type") == "tool_use"}


def _excerpt(text: str, n: int) -> str:
    """About n characters of text: its start and its end (where a file's or a result's main facts usually are), cut at
    a line end where one is near."""
    tail_n = n // 3
    head, tail = text[:n - tail_n], (text[-tail_n:] if tail_n else "")
    j = head.rfind("\n", int(len(head) * 0.9))
    if j > 0:
        head = head[:j]
    k = tail.find("\n", 0, int(len(tail) * 0.1))
    if k >= 0:
        tail = tail[k + 1:]
    return head + _GAP + tail if tail else head


def _shorten(text: str, n: int, what: str) -> str:
    ex = _excerpt(text, n)
    kept = len(ex) - (len(_GAP) if _GAP in ex else 0)
    return f"[{what} shortened: {kept} of {len(text)} characters kept]\n{ex}"


def _sections(extra: str) -> list:
    """_extra in pieces [(head, body, tail, name)] that join back to it exactly (head + body + tail); `name` is set only
    for the body of an attached file or pasted text (what may be shortened)."""
    marks = list(_SECTION_RE.finditer(extra))
    if not marks:
        return [(extra, "", "", "")]
    out = [(extra[:marks[0].start()], "", "", "")] if marks[0].start() else []
    for k, mk in enumerate(marks):
        seg = extra[mk.start():marks[k + 1].start() if k + 1 < len(marks) else len(extra)]
        nl = seg.find("\n")
        if not mk.group(1) or mk.group(1) in ("Attached", "Attached PDF") or nl < 0:
            out.append((seg, "", "", ""))           # a one-line note (a PDF, a file that couldn't be read), the notes block
            continue
        body = seg[nl + 1:].rstrip("\n")
        out.append((seg[:nl + 1], body, seg[nl + 1 + len(body):], mk.group(2).rsplit("/", 1)[-1] or "attached"))
    return out


def _shorten_extra(extra: str, n: int) -> str:
    return "".join(h + (_shorten(b, n, f"file {name}") if name and len(b) > n else b) + t
                   for h, b, t, name in _sections(extra))


def _pieces(conv: dict) -> dict:
    """{stored message index: [(characters, is_pdf)]}: what _build can shorten in each of the person's messages."""
    files = conv.get("files") or {}
    out: dict = {}
    for i, m in enumerate(conv.get("messages") or []):
        if not isinstance(m, dict) or m.get("_display_only") or m.get("role") == "assistant":
            continue
        ps = []
        for b in m.get("content") if isinstance(m.get("content"), list) else []:
            if b.get("type") == "tool_result":
                c = b.get("content")
                ps.append((len(c if isinstance(c, str) else _text_of(c)), False))
        if m.get("_extra"):
            ps += [(len(b), False) for _h, b, _t, name in _sections(m["_extra"]) if name]
        ps += [(_PDF_SIZE, True) for fid in m.get("_pdf") or [] if fid in files]
        if ps:
            out[i] = ps
    return out


def _cost(ps: list, cap: int | None) -> int:
    if cap is None:
        return sum(s for s, _pdf in ps)
    return sum((s if cap >= _PDF_SIZE else _PDF_NOTE_COST) if pdf else (s if s <= cap else cap + _NOTE_COST)
               for s, pdf in ps)


def _largest_cap(ps: list, room: int) -> int | None:
    """The longest length every piece may keep with all of them within `room` (None: not even _PIECE_FLOOR fits)."""
    lo = _PIECE_FLOOR
    hi = max([s for s, pdf in ps if not pdf] + [_PDF_SIZE, lo])
    if not ps or _cost(ps, lo) > room:
        return None
    while lo < hi:
        mid = (lo + hi + 1) // 2
        if _cost(ps, mid) <= room:
            lo = mid
        else:
            hi = mid - 1
    return lo


def _latest_person(messages: list) -> int | None:
    """The stored index of the person's latest message (not one that only carries tool results)."""
    for i in range(len(messages) - 1, -1, -1):
        m = messages[i]
        if not isinstance(m, dict) or m.get("_display_only") or m.get("role") == "assistant":
            continue
        blocks = m.get("content") if isinstance(m.get("content"), list) else [{"type": "text", "text": str(m.get("content") or "")}]
        if m.get("_task") or m.get("_extra") or m.get("_pdf") or any(
                b.get("type") == "image" or (b.get("type") == "text" and str(b.get("text") or "").strip()) for b in blocks):
            return i
    return None


def _cut_note_size(pinned: list | None, notes: str) -> int:
    return len(_CUT_NOTE) + 200 + sum(min(len(t), 4000) + 5 for t in (pinned or []) if t) + len(notes or "")


def _shrink(uid: str, conv: dict, out: list, total: int, budget: int, pinned: list, notes: str, cache: dict) -> list:
    """Steps 1-3 of _wire's order (leaving out whole messages, and step 4, are _fit's). Returns the list to fit."""
    pieces = _pieces(conv)
    cur = _latest_person(conv.get("messages") or [])
    older = [i for i in pieces if cur is None or i < cur]
    now = [i for i in pieces if cur is not None and i >= cur]
    old_ps = [p for i in older for p in pieces[i]]
    now_ps = [p for i in now for p in pieces[i]]
    rest = total - _cost(old_ps, None) - _cost(now_ps, None)
    if old_ps:
        cap = _largest_cap(old_ps, budget - rest - _cost(now_ps, None))
        if cap is not None:                                        # 1. older pieces shortened, nothing left out
            return _tool_history.repair_openai(_build(uid, conv, {i: cap for i in older}, cache), "chat shortened")
    caps = {i: _PIECE_FLOOR for i in older}                        # 2. as short as they go; _fit leaves out the oldest
    built = _tool_history.repair_openai(_build(uid, conv, caps, cache), "chat shortened") if caps else out
    if not now_ps:
        return built
    units = _units(built)
    c = next((k for k in range(len(units) - 1, -1, -1) if units[k][0].get("role") == "user"), None)
    if c is None:
        return built
    now_size = sum(_size(m) for u in units[c:] for m in u)
    room = budget - _cut_note_size(pinned, notes)
    if now_size <= room:
        return built
    cap = _largest_cap(now_ps, room - (now_size - _cost(now_ps, None)))   # 3. the latest message and this answer's steps
    caps.update({i: cap if cap is not None else _PIECE_FLOOR for i in now})
    return _tool_history.repair_openai(_build(uid, conv, caps, cache), "chat shortened")


# What one request's messages carry at most when the answering model's context window isn't known (message_budget
# uses the model's own window whenever Kryex knows it).
CONTEXT_MAX_CHARS = 400_000
_CUT_NOTE = ("[Earlier messages of this conversation are not included here because it is very long. If something "
             "from early on matters, ask the person.]")
_ANSWER_ROOM = 16_000        # tokens kept for the model's answer (more at High effort and up: effort_caps' output floors)
_ESTIMATE_SLACK = 0.05       # of the window: what the characters / 4 estimate may be off by
_BUDGET_MIN = 8_000          # characters: a tiny window still gets the person's message
# A provider that says the prompt is too long anyway (the estimate was off, or a free stand-in with a smaller window
# answered): the same step again with the conversation fitted into this much of the budget, then less, for the rest of
# the turn -- instead of a failure card the person can't get past.
_TOO_LONG_SCALE, _TOO_LONG_TRIES = 0.7, 4


def context_limits(user: dict, model_key: str, own_spec: dict | None = None) -> dict:
    """{context_window, max_output_tokens} of the model answering this turn, as Kryex knows them (the gateway's model
    rows and the providers' lists; own keys: the provider's list). {} = unknown. Never raises."""
    try:
        if own_spec:
            return _ownkey.model_limits(str(own_spec.get("provider") or ""), str(own_spec.get("model") or ""))
        from .. import gateway as _gw
        return _gw.model_limits_for(user, model_key)
    except Exception as e:
        log.info("chat: model limits unknown (%s)", type(e).__name__)
        return {}


def message_budget(limits: dict | None, system_chars: int = 0, tools_chars: int = 0, effort: str = "",
                   scale: float = 1.0) -> int:
    """Characters the conversation may take in one request: the model's context window (tokens, at the app's own
    characters / 4) less room for its answer, a little slack for the estimate, the system prompt and the tools. No cap
    below the model's own limit; CONTEXT_MAX_CHARS only when the window isn't known (as before 2026-12-10)."""
    cw = int((limits or {}).get("context_window") or 0)
    if cw <= 0:
        return max(int(CONTEXT_MAX_CHARS * scale), 1)
    answer = max(_ANSWER_ROOM, _effort_caps._OUTPUT_FLOOR.get(_effort_caps.normalize_level(effort), 0))
    mo = int((limits or {}).get("max_output_tokens") or 0)
    if mo > 0:
        answer = min(answer, mo)
    answer = min(answer, cw // 4)
    chars = (cw - answer - int(cw * _ESTIMATE_SLACK)) * 4 - int(system_chars) - int(tools_chars)
    return max(int(chars * scale), _BUDGET_MIN)


def _too_long(e=None, resp=None) -> bool:
    """A provider (or the free plan's own check) refusing the request because the prompt is bigger than the model's
    window."""
    try:
        if e is not None:
            status, said = _failures.exc_upstream(e)
        else:
            body = _json_body(resp) if isinstance(resp, JSONResponse) else {}
            status, said = int(getattr(resp, "status_code", 0) or 0), str(body.get("message") or body.get("detail") or "")
        return _failures.kind_of(status, said) == "context_too_long" or (int(status) == 413)
    except Exception:
        return False


def _size(m: dict) -> int:
    c = m.get("content")
    if isinstance(c, list):
        n = sum(len(str(p.get("text") or "")) + (2000 if p.get("type") != "text" else 0) for p in c)
    else:
        n = len(str(c or ""))
    return n + sum(len(str((t.get("function") or {}).get("arguments") or "")) for t in m.get("tool_calls") or [])


_STEPS_NOTE = ("[Some earlier steps of this answer are left out here to keep the request within its size; the newest "
               "steps follow. If something from the left-out steps matters, run that tool again.]")


def _units(out: list) -> list:
    """The wire in the pieces that are kept or left out whole: one of the person's messages, or one reply of the model
    together with the results of its tool calls (a call and its result are never separated)."""
    units: list = []
    for m in out:
        if m.get("role") == "tool" and units:
            units[-1].append(m)
        else:
            units.append([m])
    return units


def _fit(out: list, pinned: list | None = None, notes: str = "", budget: int | None = None) -> list:
    """Keep a very long conversation within `budget` characters (CONTEXT_MAX_CHARS when not given), cutting only between
    whole pieces (_units), with a note
    that the start was left out -- and what the person pinned and the working notes, always (the desktop carries both
    over its compression the same way).

    What is kept, in order: the person's latest message (always: what they asked, with what they attached), the newest
    steps of the answer to it (the newest always), then older turns, newest first, starting at a person's message.
    When even the steps of this answer don't all fit, the older ones are left out with a note after the person's
    message. Before 2026-12-09 the cut walked back from the newest message and then dropped everything that wasn't the
    person's: a first message with 11 attached files plus one read_file result was over the limit, nothing older was
    the person's, and the request became a lone tool result -- refused by every provider, on every retry, for good."""
    limit = CONTEXT_MAX_CHARS if budget is None else budget
    total = sum(_size(m) for m in out)
    if total <= limit:
        return out
    units = _units(out)
    size = [sum(_size(m) for m in u) for u in units]
    last = len(units) - 1
    cur = next((i for i in range(last, -1, -1) if units[i][0].get("role") == "user"), None)
    budget = limit
    if cur is None:
        # Nothing of the person's at all (an odd chat brought over from a machine): the newest replies that fit.
        a = last
        budget -= size[a]
        while a > 0 and size[a - 1] <= budget:
            a -= 1
            budget -= size[a]
        keep = [{"role": "user", "content": []}] + [m for u in units[a:] for m in u]
        start_cut, steps_cut = True, False
    else:
        budget -= size[cur]
        b = last + 1                                   # the first kept step of this answer
        for i in range(last, cur, -1):
            if b == last + 1 or size[i] <= budget:
                budget -= size[i]
                b = i
            else:
                break
        steps_cut = b > cur + 1
        a = cur                                        # the first kept piece before the person's latest message
        if not steps_cut:
            for i in range(cur - 1, -1, -1):
                if size[i] > budget:
                    break
                budget -= size[i]
                a = i
            while a < cur and units[a][0].get("role") != "user":
                a += 1
        start_cut = a > 0
        keep = [m for u in units[a:cur + 1] for m in u]
        if steps_cut:
            keep.append({"role": "user", "content": _STEPS_NOTE})
        keep += [m for u in units[b:] for m in u]
    if not start_cut:
        return keep
    first = keep[0]
    kept = json.dumps(keep, ensure_ascii=False)
    lost_pins = [t for t in (pinned or []) if t and t[:200] not in kept]
    note = {"type": "text", "text": _CUT_NOTE + ("\n[Messages the person pinned, from the part left out:]\n"
                                                 + "\n---\n".join(t[:4000] for t in lost_pins) if lost_pins else "")
            + (f"\n[Your working notes for this conversation (kept word for word):]\n{notes}" if notes.strip() else "")}
    c = first["content"]
    keep[0] = {**first, "content": [note] + (c if isinstance(c, list) else [{"type": "text", "text": str(c or "")}] if c else [])}
    return keep


# ── who the person is, and the rules they work under (the desktop's own sections and words) ─────────────────────────
ORG_INSTRUCTIONS_MAX = 8000          # kryex_org_content._INSTRUCTIONS_PROMPT_MAX
GLOBAL_INSTRUCTIONS_MAX = 8000       # code_agent._PROJECT_INSTRUCTIONS_MAX_CHARS
PROFILE_INSTRUCTIONS_MAX = 4000      # kryex_account.user_profile_prompt
_REPLY_STYLE = {"concise": "Keep replies short and direct: the answer first, no preamble, no recap; detail only when asked.",
                "detailed": "Give thorough replies: explain the reasoning, the trade-offs and the next steps."}


def person_sections(con, uid: str, global_text: str = "") -> str:
    """The organization's instructions (set by its admin), the person's standing instructions from their computer
    (the desktop's Settings > Memory, sent with the turn) and Settings > Account's "about you" -- in that order and in the
    desktop's own words (kryex_org_content.instructions_prompt, code_agent._global_instructions_prompt,
    kryex_account.user_profile_prompt), so a chat behaves the same wherever it runs. Read once per turn."""
    r = con.run("""select p.org_id, p.full_name, p.display_name, p.work_role, p.instructions,
                          coalesce(p.settings->'profile'->>'reply_style', '')
                     from kryex.profiles p where p.user_id = cast(:u as uuid)""", u=uid)
    org_id, name, call, work, instr, style = (r[0] if r else (None, "", "", "", "", ""))
    out = ""
    if org_id:
        o = con.run("select content from kryex.org_instructions where org_id = cast(:o as uuid)", o=str(org_id))
        text = ((o[0][0] if o else "") or "").strip()
        if text:
            out += ("\n\n## Your organization's instructions\n"
                    "Set by your organization's admin for everyone using Kryex there. Follow them, within your other rules. "
                    "If the user's own instructions conflict with these, these come first.\n\n" + text[:ORG_INSTRUCTIONS_MAX])
    g = str(global_text or "")
    if not g.strip():
        # The web sends none: the person's own, kept in their profile (Settings > Memory on the web, account_rpc).
        from . import account_rpc as _account_rpc
        g = _account_rpc.stored_global_instructions(con, uid)
    if g.strip():
        if len(g) > GLOBAL_INSTRUCTIONS_MAX:
            g = g[:GLOBAL_INSTRUCTIONS_MAX] + "\n\n[...truncated, the real file is longer than this]"
        out += "\n\n## Global instructions (every repo)\nThe user's own standing conventions — follow them everywhere:\n" + g
    name, call, work, instr = [(x or "").strip() for x in (name, call, work, instr)]
    if work.startswith("Other: "):
        work = work[len("Other: "):].strip()          # their own words, not the word "Other"
    elif work == "Other":
        work = ""
    style_line = _REPLY_STYLE.get((style or "").strip(), "")
    if name or call or work or instr or style_line:
        lines = ["\n\n## About the user"]
        if name:
            lines.append(f"- Name: {name}")
        if call:
            lines.append(f"- Call them: {call}")
        if work:
            lines.append(f"- Their work: {work}")
        if style_line:
            lines.append(f"- How they want replies: {style_line}")
        if instr:
            lines.append("\nTheir instructions for Kryex (follow them, within your other rules):\n" + instr[:PROFILE_INSTRUCTIONS_MAX])
        out += "\n".join(lines)
    return out


def _system(uid: str, cid: str, ui_language: str, about: str = "", has_connectors: bool = False) -> str:
    s = SYSTEM + (_connect.SYSTEM_NOTE if has_connectors else "") \
        + f"\nToday is {time.strftime('%A, %d %B %Y', time.gmtime())} (UTC).\n"
    if about:
        s += about.lstrip("\n") + "\n"
    if ui_language and ui_language != "en-US":
        s += f"The person reads Kryex in {ui_language}: answer in that language unless they write in another one.\n"
    note = _arts.summary(uid, cid)
    if note:
        s += "\n" + note + "\n"
    return s


# ── the person's message ────────────────────────────────────────────────────────────────────────────────────────────
def _data_url(d) -> tuple[str, bytes] | None:
    m = re.match(r"^data:([\w/+.-]+);base64,(.+)$", str(d or ""), re.S)
    if not m:
        return None
    try:
        return m.group(1), base64.b64decode(m.group(2), validate=False)
    except Exception:
        return None


def build_user_message(uid: str, conv: dict, p: dict) -> dict:
    """The desktop's /code/chat payload -> the stored user message (what was typed is what's shown; attached text goes
    to the model in _extra, never into the bubble)."""
    cid = conv["id"]
    task = str(p.get("task") or "")
    display = str(p.get("display_text") or task)
    mid = new_id("m")
    blocks = [{"type": "text", "text": display}] if display else []
    msg = {"role": "user", "_id": mid, "_ts": time.time(), "content": blocks}
    if task and task != display:
        msg["_task"] = task
    extra, pdfs = [], []
    for im in (p.get("images") or [])[:20]:
        got = _data_url((im or {}).get("data"))
        if not got or len(got[1]) > IMAGE_MAX or not got[0].startswith("image/"):
            continue
        mime, raw = got
        fid = new_id("f")
        _store.put_obj(uid, cid, f"f/{fid}", raw, mime)
        conv.setdefault("files", {})[fid] = {"id": fid, "name": str((im or {}).get("name") or "image")[:200],
                                              "mime": mime, "size": len(raw), "kind": "image"}
        blocks.append({"type": "image", "source": {"type": "kx_file", "file_id": fid, "media_type": mime}})
    for a in (p.get("attached_files") or [])[:30]:
        f = _tools.find_upload(conv, (a or {}).get("path"))
        if not f:
            extra.append(f"[Attached: {(a or {}).get('name') or 'a file'} — it couldn't be attached; say so if it matters.]")
            continue
        if f.get("kind") == "image":
            blocks.append({"type": "image", "source": {"type": "kx_file", "file_id": f["id"], "media_type": f.get("mime") or "image/png"}})
        elif f.get("kind") == "pdf":
            pdfs.append(f["id"])
            extra.append(f"[Attached PDF: {_tools.upload_name(f)}]")
        elif f.get("kind") == "doc":
            from . import docs as _docs
            raw = _store.get_obj(uid, cid, f"f/{f['id']}")
            try:
                text = _docs.extract(raw or b"", f["name"])
                cut = len(text) > ATTACH_TEXT_MAX
                extra.append(f"[Attached {_docs.KINDS.get(_docs.ext_of(f['name']), 'document')}: {_tools.upload_name(f)}]\n"
                             f"{text[:ATTACH_TEXT_MAX]}" + ("\n[…cut here; read the rest with read_file]" if cut else ""))
            except _docs.DocError as e:
                extra.append(f"[Attached: {f['name']} — it couldn't be read ({e}); say so if it matters.]")
        else:
            raw = _store.get_obj(uid, cid, f"f/{f['id']}")
            text = raw.decode("utf-8", errors="replace") if raw is not None else ""
            cut = len(text) > ATTACH_TEXT_MAX
            extra.append(f"[Attached file: {_tools.upload_name(f)}]\n{text[:ATTACH_TEXT_MAX]}"
                         + ("\n[…cut here; read the rest with read_file]" if cut else ""))
    for sn in (p.get("attached_snippets") or [])[:20]:
        extra.append(f"[Pasted: {str((sn or {}).get('name') or 'snippet')[:120]}]\n{str((sn or {}).get('text') or '')[:ATTACH_TEXT_MAX]}")
    if extra:
        msg["_extra"] = "\n\n".join(extra)
    if pdfs:
        msg["_pdf"] = pdfs
    meta = [dict((k, v) for k, v in (x or {}).items() if k in ("kind", "name", "path", "size", "lines", "mime", "fileCount", "text"))
            for x in (p.get("attachments_meta") or [])[:40]]
    if meta:
        conv.setdefault("attachments", []).append({"msg_id": mid, "items": meta})
    return msg


# ── errors, in the desktop's words ──────────────────────────────────────────────────────────────────────────────────
def _json_body(resp) -> dict:
    try:
        return json.loads(bytes(resp.body).decode("utf-8"))
    except Exception:
        return {}


def error_event(e=None, resp=None, model_id: str = "") -> dict:
    """An HTTPException or a non-200 gateway answer -> an `error` or `quota_exceeded` event."""
    if resp is not None:
        body = _json_body(resp) if isinstance(resp, JSONResponse) else {}
        status = getattr(resp, "status_code", 500)
        msg = str(body.get("message") or body.get("detail") or "The model didn't answer.")[:800]
        if status == 429:
            return {"type": "quota_exceeded", "message": msg, "model_id": model_id, "quota": body}
        return {"type": "error", "message": msg, "detail": f"HTTP {status}"}
    d = getattr(e, "detail", "")
    status = getattr(e, "status_code", 500)
    if isinstance(d, dict):
        if d.get("reason") == "network_accounts" or (status == 429 and d.get("code") == "rate_limited"):
            # Too many accounts on one network, or too fast: not a usage limit, and nothing here goes on by itself.
            msg = str(d.get("message") or "").replace("; Kryex Code continues on its own.", ".")
            return {"type": "error", "message": msg[:800] or "Too many requests at once. Wait a minute and send it again.",
                    "detail": "pace"}
        if status == 429:
            return {"type": "quota_exceeded", "message": str(d.get("message") or "This model's limit is reached for now.")[:800],
                    "model_id": model_id, "quota": d}
        # A free person has no admin: under the plain code the page swaps these words for "your admin can grant it".
        code = "model_not_available" if d.get("free_person") else d.get("code")
        return {"type": "error", "message": str(d.get("message") or json.dumps(d))[:800], "detail": code or f"HTTP {status}"}
    return {"type": "error", "message": str(d)[:800] or "Something went wrong.", "detail": f"HTTP {status}"}


def _pace_wait(e) -> int:
    """Seconds until the free plan's pace (requests a minute, app/free_guard.py) lets the next step through, or 0: not that
    refusal, or longer than a minute."""
    d = getattr(e, "detail", None)
    if getattr(e, "status_code", 0) != 429 or not isinstance(d, dict) or d.get("code") != "rate_limited":
        return 0
    try:
        n = int(d.get("retry_after") or 0)
    except (TypeError, ValueError):
        return 0
    return n if 0 < n <= 61 else 0


def _down_event(model_key: str, refused: bool = False) -> dict | None:
    """One of Kryex's own models couldn't answer and nothing could stand in: said in words. The provider's raw answer (it
    is in the log) read to the person as if THEIR access had changed, with a Request access button that can't help. None
    for an organization's own model: there the provider's words tell its admin what to fix. refused: the model won't take
    this conversation as it is, so sending it again can't help and a new chat can."""
    from .. import gateway as _gw
    if not _gw.is_kryex_model(model_key):
        return None
    name = _failures.short_name(_gw.model_name(model_key) or "This model")
    if refused:
        return {"type": "error", "detail": "kryex_chat_refused",
                "message": f"{name} couldn't take something in this chat, so there's no answer to this message. Start a new "
                           "chat and send it there. Nothing came off your free usage."}
    return {"type": "error", "detail": "kryex_model_down",
            "message": f"{name} can't answer right now. That's on Kryex's side, not yours, and nothing was lost. Try again "
                       f"in a few minutes, or use your own key or OpenRouter to keep going."}


def _off_switch(user: dict, model_key: str, from_app: str) -> dict | None:
    """The switch (_kryex_switch_info's dict) for a chat saved on one of Kryex's own models that has been switched off:
    the turn runs on the model that takes its place, the person is told in one line, and the chat stays there. None when
    the model is fine, isn't Kryex's own, or nothing can take its place. Never raises."""
    try:
        from .. import gateway as _gw
        to = _gw.turned_off_switch(user, model_key)
        return _kryex_switch_info(user, f"{model_key} -> {to}", from_app) if to else None
    except Exception:
        return None


def _kryex_switch_info(user: dict, header: str, from_app: str) -> dict | None:
    """The fallback dict (the own-key stand-in's shape, app/chat/ownkey._switch_fields) for a Kryex model that answered
    for another Kryex model (gateway.FALLBACK_HEADER "<from> -> <to>": the one asked for couldn't answer, or was switched
    off), or None when the header can't be read. Never raises."""
    try:
        from .. import gateway as _gw
        from . import failures as _failures
        src, _, dst = str(header or "").partition(" -> ")
        src, dst = src.strip(), dst.strip()
        if not dst:
            return None
        names = {}
        for m in ((_gw.list_models(user) or {}).get("data") or []):
            if isinstance(m, dict) and m.get("id"):
                names[str(m["id"])] = str(m.get("display_name") or m["id"])
        gone = src not in names                                # not in their list any more: switched off, not failing
        f_short = _failures.short_name(names.get(src) or (_gw.model_name(src) if gone else "") or src)
        t_short = _failures.short_name(names.get(dst) or dst)
        why = f"{f_short} isn't available any more" if gone else f"{f_short} couldn't answer just now"
        return {"reason": "model_gone" if gone else "kryex_model", "from": src, "from_label": f_short,
                "to": dst, "to_label": t_short,
                "to_id": dst, "to_app_id": _failures.app_model_id(dst), "from_id": from_app or _failures.app_model_id(src),
                "kryex": True, "picked": True, "switch": True, "credit_url": None,
                "because": why, "hint": "", "message": f"{why}, so {t_short} answered instead."}
    except Exception:
        return None


def _answered(fb) -> dict:
    """The model that really answered when a free stand-in did (the app shows it under the reply, not the one picked)."""
    if not isinstance(fb, dict) or not fb.get("to"):
        return {}
    return {"answered_by": str(fb.get("to_id") or fb.get("to"))[:300], "answered_label": str(fb.get("to_label") or fb["to"])[:120]}


def failure_event(failure: dict) -> dict:
    """An own-key model that couldn't answer: a `soft_message` carrying the failure card (app/chat/failures.py). The app
    draws the card; an older app shows the same words as a plain reply, never "I hit an error"."""
    msg = f"{failure.get('title') or 'The model could not answer'}. {failure.get('message') or ''}".strip()
    return {"type": "soft_message", "message": msg[:900], "failure": failure}


def _display_note(kind: str, text: str, **extra) -> dict:
    return {"role": "assistant", "_display_only": True, "_display_kind": kind, "_id": new_id("d"), "_ts": time.time(),
            "content": [{"type": "text", "text": text}], **extra}


# ── one turn ────────────────────────────────────────────────────────────────────────────────────────────────────────
async def turn(request, user: dict, cid: str, p: dict, own_key: dict | None = None):
    """The /code/chat event stream of one turn (an async generator of SSE bytes). `p` is the app's own /code/chat
    payload. own_key: a key kept on the person's computer, for this turn only (never stored, never logged)."""
    from .. import gateway as _gw
    uid = user["sub"]
    app_model = str(p.get("model_id") or p.get("default_model") or "").strip()      # the app's own id (kryex-...)
    model_key = await run_in_threadpool(resolve_model, user, app_model)              # the gateway's key
    started = time.time()
    if not model_key:
        yield _ev({"type": "error", "message": "Pick a model first.", "detail": "no_model"})
        yield _ev({"type": "done", "aborted": True, "conv_id": cid})
        return
    off = None                                                 # this chat's Kryex model was switched off: who takes over
    if not _ownkey.is_own(model_key):
        off = await run_in_threadpool(_off_switch, user, model_key, app_model)
        if off:
            model_key = str(off["to"])
    own_spec = None
    if _ownkey.is_own(model_key):
        try:
            own_spec = await run_in_threadpool(_with_db, lambda con: _ownkey.resolve(con, user, model_key, own_key))
        except HTTPException as e:
            failure = await run_in_threadpool(_gw._own_failure_card, e, model_key, user)
            yield _ev(failure_event(failure) if failure else error_event(e, model_id=app_model))
            yield _ev({"type": "done", "aborted": True, "conv_id": cid})
            return
    if not await run_in_threadpool(_with_db, lambda con: _index.take_lease(con, uid, cid)):
        yield _ev({"type": "error", "message": "This chat is still answering. Wait for it, or press Stop.", "detail": "busy"})
        yield _ev({"type": "done", "aborted": True, "conv_id": cid})
        return
    yield _ev({"type": "session", "session_id": session_id_for(cid), "conv_id": cid})
    effort = str(p.get("effort") or "").strip()
    stopped = False
    steer_applied: list = []
    out_tokens = 0
    in_tokens = 0
    cache_read = cache_write = 0                              # prompt tokens served from / written to the cache
    money = {"billed": None, "calc": None, "llm": 0, "costed": 0, "calc_calls": 0}   # own key: what this reply cost
    live = {"conv": None, "partial": "", "saved": False}     # what a closed tab leaves behind is saved in `finally`
    cost_spec = own_spec                                     # whose bill the cost line is (the key the turn began on)
    rec = {"uid": uid, "cid": cid, "model": model_key, "app_model": app_model, "steps": 0, "tools": {}, "approvals": 0,
           "outcome": "ok", "error": "", "resume": bool(p.get("resume")), "files": len(p.get("attached_files") or []),
           "images": len(p.get("images") or []), "own_key": bool(own_spec),
           **({"prompt_caching": _ownkey.caching(own_spec.get("provider"), own_spec.get("model"))} if own_spec else {})}
    try:
        conv = await run_in_threadpool(_store.load_conv, uid, cid)
        conv["id"] = cid
        live["conv"] = conv
        first_turn = not any(m.get("role") == "user" and not m.get("_nudge") for m in conv["messages"])
        resume = p.get("resume") is True and not first_turn
        if resume:
            # Retry: carry on from exactly where the failed attempt stopped, like Kryex Code. The transcript records a
            # "Retried from where it stopped" line; nothing the person typed is added. When the history already ends
            # where the work stopped (their message, a tool result, or a tool call left unanswered) the next model call
            # IS the one that failed; only after a finished reply is a short hidden note added.
            conv["messages"].append(_display_note("retry", "Retried from where it stopped"))
            last = next((m for m in reversed(conv["messages"]) if not m.get("_display_only")), None)
            last_call = bool(last and last.get("role") == "assistant"
                             and any(b.get("type") == "tool_use" for b in (last.get("content") or [])))
            if last is not None and (last.get("role") == "user" or last_call):
                umsg = {"_id": (last or {}).get("_id") or new_id("m"), "content": []}
            else:
                umsg = {"role": "user", "_id": new_id("m"), "_ts": time.time(), "_retry_marker": True,
                        "content": [{"type": "text", "text": RETRY_NOTE}]}
                conv["messages"].append(umsg)
        else:
            umsg = await run_in_threadpool(build_user_message, uid, conv, p)
            if conv.pop("notes_edited", None):
                # The person edited the working notes in the Memory pane: told once, with this message (the desktop's
                # _take_person_edited_notes words), never shown in the bubble.
                notes = str(conv.get("working_notes") or "").strip()
                told = ("[The person edited your working notes. These are the notes now (they replace yours; follow "
                        "them):\n" + (notes or "(the person cleared them)") + "]")
                umsg["_extra"] = ((umsg.get("_extra") or "") + "\n\n" + told).strip()
            conv["messages"].append(umsg)
        conv["model_id"], conv["model_key"] = app_model, model_key
        await run_in_threadpool(_store.save_conv, uid, cid, conv)
        try:      # read once: the same instructions for every step of this turn (the prompt stays cacheable)
            about = await run_in_threadpool(_with_db, lambda con: person_sections(con, uid, str(p.get("global_instructions") or "")))
        except Exception as e:
            log.warning("chat: instructions unavailable (%s)", type(e).__name__)
            about = ""
        try:      # what Kryex remembers about the person across chats (app/chat/memory.py), read once for this turn
            mem_state = await run_in_threadpool(_with_db, lambda con: _memory.state(con, uid))
        except Exception:
            mem_state = {}
        about = (about or "") + _memory.prompt_section(mem_state)
        try:      # the skills that exist (organization, theirs, Kryex's own), named so a model thinks of them
            about += await run_in_threadpool(_with_db, lambda con: _skills.prompt_section(con, uid))
        except Exception as e:
            log.warning("chat: skills index unavailable (%s)", type(e).__name__)
        if mem_state.get("entries"):
            yield _ev({"type": "status", "text": "Checking memory"})   # the app shows it until the model answers
        user_text = _text_of(umsg.get("content")) if umsg.get("content") else ""
        mem_hint = _memory.turn_hint(user_text, mem_state)
        if mem_hint:
            umsg["_memhint"] = mem_hint                                # this turn only: dropped before the chat is kept
        turn_from = len(conv["messages"])
        mem_saved = False
        try:      # the person's connectors, read once for this turn (Gmail, Drive ... and MCP servers they added)
            conns = await run_in_threadpool(_connect.connections, user)
        except Exception:
            conns = {"granted": [], "no_access": []}
        conn_defs = _connect.tool_defs(conns)       # the connectors note only when there are connectors
        turn_tools = (_tools.TOOL_DEFS + _skills.TOOL_DEFS + ([_memory.MEMORY_TOOL] if mem_state.get("generate") else [])
                      + ([_memory.SEARCH_TOOL] if mem_state.get("search_chats") else []) + conn_defs)
        turn_names = {t["function"]["name"] for t in turn_tools}

        async def ask(tool_id: str, tname: str, targs: dict, reason: str, out: dict):
            """The app's own approval card; waits for the person's answer (or Stop, or the time limit). Fills `out`
            with answer (None when unanswered) and stopped."""
            aid = "ap_" + uuid.uuid4().hex[:16]
            rec["approvals"] += 1
            await run_in_threadpool(_with_db, lambda con: _index.open_approval(con, uid, cid, aid))
            yield _ev({"type": "approval_required", "approval_id": aid, "tool_id": tool_id, "tool_name": tname,
                       "args": targs, "diff": "", "reason": reason})
            answer, halted, waited_from, renewed = None, False, time.time(), time.time()
            while answer is None:
                answer = await run_in_threadpool(_with_db, lambda con: _index.take_approval(con, uid, cid, aid))
                if answer is not None:
                    break
                if await run_in_threadpool(_with_db, lambda con: _index.stop_requested(con, uid, cid)):
                    halted = True
                    break
                if time.time() - waited_from > APPROVAL_WAIT_S:
                    break
                if time.time() - renewed > 20:
                    renewed = time.time()
                    await run_in_threadpool(_with_db, lambda con: _index.renew_lease(con, uid, cid))
                    yield b": waiting for the person\n\n"     # keeps the stream open (not an event)
                await asyncio.sleep(APPROVAL_POLL_S)
            if answer is None:
                await run_in_threadpool(_with_db, lambda con: _index.close_approval(con, uid, cid, aid))
            out.update(answer=answer, stopped=halted)
            yield _ev({"type": "approval_result", "approval_id": aid, "tool_id": tool_id,
                       "approved": bool(answer and answer["approved"])})
        last_sig, repeats = None, 0
        # What the conversation may take in each request: the answering model's own window (message_budget).
        limits = await run_in_threadpool(context_limits, user, model_key, own_spec)
        tools_chars = len(json.dumps(turn_tools, ensure_ascii=False))
        fit_scale, too_long_tries = 1.0, 0
        fallback_said = False                                  # the "answered by a free model" line, once per turn
        turn_fallback = None                                   # the free stand-in that answered (shown under the reply)
        switched = None                                        # the stand-in this chat moved to (kept after the turn)
        thought_only_retried = dropped_retried = False         # one ask-again with less thinking per turn, one as it was
        turn_credit = None                                     # Kryex's free credit after this turn (app/free_credit.py)
        if off:
            fallback_said, switched, turn_fallback = True, off, off
            yield _ev({"type": "notice", "message": off["message"], "fallback": off})
        # Made once: the same words in front of every step, so the provider reads the conversation from its cache. Made anew
        # per step it named the page just saved, and each page made the whole chat be paid for again.
        sys_text = await run_in_threadpool(_system, uid, cid, str(p.get("ui_language") or ""), about, bool(conn_defs))
        cut_steps = pace_waits = 0
        while True:
            if await run_in_threadpool(_with_db, lambda con: _index.stop_requested(con, uid, cid)):
                stopped = True
                break
            # "Send now": messages the person sent while this turn ran are read before the next model call.
            steers = await run_in_threadpool(_with_db, lambda con: _index.take_steers(con, uid, cid))
            comments = [s for s in steers if str(s.get("id") or "").startswith("ac_")]
            steers = [s for s in steers if not str(s.get("id") or "").startswith("ac_")]
            if comments:      # "Ask Kryex to change this" on an artifact: read now, never shown as a message
                conv["messages"].append({"role": "user", "_nudge": True, "_ts": time.time(),
                                         "content": [{"type": "text", "text": "\n\n".join(c["text"] for c in comments)}]})
                yield _ev({"type": "artifact_comments_applied"})
            for s in steers:
                conv["messages"].append({"role": "user", "_nudge": True, "_ts": time.time(),
                                         "content": [{"type": "text", "text": STEER_NOTE}]})
                conv["messages"].append({"role": "user", "_steer": True, "_id": s["id"], "_ts": time.time(),
                                         "content": [{"type": "text", "text": s["text"]}]})
                steer_applied.append(s["id"])
                yield _ev({"type": "steer_applied", "id": s["id"], "text": s["text"], "msg_id": s["id"]})
            budget = message_budget(limits, len(sys_text), tools_chars, effort, fit_scale)
            body = {"model": model_key, "stream": True, "stream_options": {"include_usage": True},
                    "messages": [{"role": "system", "content": sys_text}] + _wire(uid, conv, budget),
                    "tools": turn_tools, "kryex_surface": "chat", "kryex_from_chat": True, "kryex_session": cid,
                    "kryex_thinking": "show"}
            if effort:
                body["reasoning_effort"] = effort
            rec["steps"] += 1
            try:
                if own_spec:
                    spec_now = own_spec
                    resp = await run_in_threadpool(lambda: _ownkey.complete(request, body, user, spec_now, fallback=True))
                else:
                    resp = await run_in_threadpool(_gw._chat_completions, request, body, user)
            except HTTPException as e:
                if too_long_tries < _TOO_LONG_TRIES and _too_long(e):
                    # Bigger than the model takes after all: the same step, fitted into less (_wire shortens older
                    # files first). Not a failure the person sees unless even the smallest fit is refused.
                    too_long_tries += 1
                    fit_scale *= _TOO_LONG_SCALE
                    log.warning("chat: prompt too long for %s, fitting into %d%% (try %d)", model_key,
                                int(fit_scale * 100), too_long_tries)
                    continue
                wait = 0 if own_spec or pace_waits >= PACE_WAITS else _pace_wait(e)
                if wait:
                    pace_waits += 1
                    yield _ev({"type": "status", "text": "Going at the free plan's pace"})
                    until = time.time() + wait
                    while time.time() < until and not await run_in_threadpool(
                            _with_db, lambda con: _index.stop_requested(con, uid, cid)):
                        await asyncio.sleep(min(3.0, max(0.1, until - time.time())))
                        yield b": waiting\n\n"                   # keeps the stream open (not an event)
                    continue                                     # Stop is read at the top of the loop
                # The model that actually failed (a free stand-in later in the turn, after a switch, names itself).
                failed_id = (f"own:{own_spec['key_id']}:{own_spec['model']}" if own_spec and own_spec.get("key_id")
                             else model_key)
                failure = (await run_in_threadpool(_gw._own_failure_card, e, failed_id, user, own_spec.get("provider") or "")
                           if own_spec else None)
                if failure:
                    # The person's own key couldn't answer: the failure card (what happened in plain words, a free
                    # model to switch to, add credit, retry). Older apps show the same words as a plain reply.
                    ev = failure_event(failure)
                    rec.update(outcome="own_key_failed", error=f"{failure.get('kind')}: {failure.get('said') or ''}"[:200])
                    conv["messages"].append(_display_note("soft_message", ev["message"], _failure=failure))
                    yield _ev(ev)
                    break
                ev = error_event(e, model_id=app_model)
                rec.update(outcome=ev["type"], error=f"HTTP {e.status_code}: {str(ev.get('message') or '')[:160]}")
                # The provider's side, or (a 503 in plain words) Kryex's own stored key can't be read; or it refused the chat.
                refused = _gw._upstream_code(e) in (400, 413, 422)
                if not own_spec and (refused or _gw._provider_side(e) or str(e.detail).startswith("Upstream error 404")
                                     or (e.status_code == 503 and isinstance(e.detail, str))):
                    ev = await run_in_threadpool(_down_event, model_key, refused) or ev
                conv["messages"].append(_display_note(ev["type"], ev["message"], _model_id=app_model,
                                                      **({"_quota": ev.get("quota")} if ev["type"] == "quota_exceeded" else {})))
                yield _ev(ev)
                break
            if isinstance(resp, JSONResponse) or getattr(resp, "status_code", 200) != 200 or not hasattr(resp, "body_iterator"):
                if too_long_tries < _TOO_LONG_TRIES and getattr(resp, "status_code", 200) != 200 and _too_long(resp=resp):
                    too_long_tries += 1
                    fit_scale *= _TOO_LONG_SCALE
                    log.warning("chat: prompt too long for %s, fitting into %d%% (try %d)", model_key,
                                int(fit_scale * 100), too_long_tries)
                    continue
                ev = error_event(resp=resp, model_id=app_model)
                rec.update(outcome=ev["type"], error=f"HTTP {getattr(resp, 'status_code', '?')}: {str(ev.get('message') or '')[:160]}")
                conv["messages"].append(_display_note(ev["type"], ev["message"], _model_id=app_model,
                                                      **({"_quota": ev.get("quota")} if ev["type"] == "quota_exceeded" else {})))
                yield _ev(ev)
                break
            hdr_fb = str((getattr(resp, "headers", {}) or {}).get("x-kryex-fallback") or "")
            if hdr_fb:
                # One Kryex model couldn't take the call and another Kryex model answered (gateway._free_fallback):
                # the rest of the turn and the chat go to the one that answered, like an own-key stand-in.
                fb = await run_in_threadpool(_kryex_switch_info, user, hdr_fb, app_model)
                if fb and not switched:
                    model_key, switched, turn_fallback = str(fb["to"]), fb, fb
                    if not fallback_said:
                        fallback_said = True
                        yield _ev({"type": "notice", "message": fb["message"], "fallback": fb})
                elif not fb:
                    yield _ev({"type": "notice", "message": FALLBACK_NOTE})
            content, calls, buf, last_check = "", {}, "", time.time()
            step_fallback = None                               # a free stand-in answered this step (kryex_fallback)
            step_usage = None                                  # this model call's usage, as the provider last gave it
            finish, dropped = "", False                        # "length": cut off; dropped: by the provider, not its length
            think, think_t0, thinking = None, 0.0, []
            art_started: set = set()
            async for chunk in resp.body_iterator:
                buf += chunk.decode("utf-8", "replace") if isinstance(chunk, (bytes, bytearray)) else str(chunk)
                while "\n" in buf:
                    line, buf = buf.split("\n", 1)
                    line = line.strip()
                    if not line.startswith("data:"):
                        continue
                    data = line[5:].strip()
                    if not data or data == "[DONE]":
                        continue
                    try:
                        j = json.loads(data)
                    except Exception:
                        continue
                    if isinstance(j.get("kryex_quota"), dict):
                        if isinstance(j["kryex_quota"].get("credit"), dict):
                            turn_credit = j["kryex_quota"]["credit"]       # the latest step's: after its cost
                        continue
                    if isinstance(j.get("kryex_fallback"), dict):
                        fb = j["kryex_fallback"]
                        step_fallback = turn_fallback = fb
                        if own_spec and fb.get("to"):
                            # The rest of this turn goes straight to the stand-in (no second refusal per step), and the
                            # chat stays on it after the turn (the app moves its picker: fb["switch"]).
                            if fb.get("kryex"):
                                # One of Kryex's own free models (the person's daily free usage): through the gateway
                                # under its own key -- never OpenRouter on the person's key under a Kryex model's name.
                                own_spec, model_key = None, str(fb["to"])
                            else:
                                own_spec = dict(own_spec, model=str(fb["to"]), model_key=f"own:openrouter:{fb['to']}")
                            switched = fb
                        if not fallback_said:
                            fallback_said = True
                            yield _ev({"type": "notice", "message": str(fb.get("message") or "")[:400], "fallback": fb})
                        continue
                    if j.get("error"):
                        err = j["error"]
                        yield _ev({"type": "notice", "message": (err.get("message") if isinstance(err, dict) else str(err))[:800]})
                        continue
                    if isinstance(j.get("usage"), dict) and j["usage"]:
                        # Counted when the step is over: some providers repeat the running total in every chunk.
                        step_usage = {**(step_usage or {}), **j["usage"]}
                    dropped = dropped or j.get("kryex_cut") == "provider"
                    for ch in j.get("choices") or []:
                        d = ch.get("delta") or {}
                        finish = str(ch.get("finish_reason") or finish)
                        rc = d.get("reasoning_content") or d.get("reasoning")
                        if isinstance(rc, str) and rc:
                            if think is None:
                                think, think_t0 = "", time.time()
                                yield _ev({"type": "thinking_block_start"})
                            think += rc
                            yield _ev({"type": "thinking_delta", "text": rc})
                        if d.get("content"):
                            if think is not None:
                                ms = int((time.time() - think_t0) * 1000)
                                thinking.append({"text": think, "ms": ms}); think = None
                                yield _ev({"type": "thinking_block_end", "ms": ms})
                            content += d["content"]
                            live["partial"] = content
                            yield _ev({"type": "text_chunk", "text": d["content"]})
                        for tc in d.get("tool_calls") or []:
                            i = tc.get("index", 0)
                            slot = calls.setdefault(i, {"id": "", "name": "", "args": ""})
                            if tc.get("id"):
                                slot["id"] = tc["id"]
                            fn = tc.get("function") or {}
                            if fn.get("name"):
                                slot["name"] += fn["name"]
                            if slot["name"] == "create_artifact" and slot["id"] and i not in art_started:
                                art_started.add(i)
                                if think is not None:
                                    ms = int((time.time() - think_t0) * 1000)
                                    thinking.append({"text": think, "ms": ms}); think = None
                                    yield _ev({"type": "thinking_block_end", "ms": ms})
                                yield _ev({"type": "artifact_start", "tool_id": slot["id"]})
                                if slot["args"]:
                                    yield _ev({"type": "artifact_delta", "tool_id": slot["id"], "piece": slot["args"]})
                            if fn.get("arguments"):
                                slot["args"] += fn["arguments"]
                                if i in art_started:
                                    yield _ev({"type": "artifact_delta", "tool_id": slot["id"], "piece": fn["arguments"]})
                if time.time() - last_check > 3:
                    last_check = time.time()
                    if await run_in_threadpool(_with_db, lambda con: _index.stop_requested(con, uid, cid)):
                        stopped = True
                        break
            if step_usage:
                out_tokens += int(step_usage.get("completion_tokens") or 0)
                ptd = step_usage.get("prompt_tokens_details")
                ptd = ptd if isinstance(ptd, dict) else {}
                cache_read += int(ptd.get("cached_tokens") or 0)
                cache_write += int(ptd.get("cache_write_tokens") or 0)
                if step_usage.get("prompt_tokens"):
                    in_tokens = int(step_usage["prompt_tokens"])
                    yield _ev({"type": "usage", "input_tokens": in_tokens})
            if own_spec:
                _count_cost(money, own_spec, step_usage)
            if think is not None:
                ms = int((time.time() - think_t0) * 1000)
                thinking.append({"text": think, "ms": ms})
                yield _ev({"type": "thinking_block_end", "ms": ms})
            # Stop pressed while the model was still writing: nothing it planned is run.
            if not stopped and calls and await run_in_threadpool(_with_db, lambda con: _index.stop_requested(con, uid, cid)):
                stopped = True
            tcs = []
            for _, c in sorted(calls.items()):
                if not c["name"]:
                    continue
                args, bad = None, ""
                raw = c["args"].strip()
                if finish != "length" and raw in ("", "null", "[]", '""'):
                    raw = "{}"                                 # how some models write "no arguments"
                try:
                    args = json.loads(raw)
                except Exception:
                    pass
                if not isinstance(args, dict):
                    args, bad = {}, (CUT_CALL if finish == "length" else BAD_CALL).format(name=c["name"])
                tcs.append({"id": c["id"] or ("toolu_" + uuid.uuid4().hex[:20]), "name": c["name"], "input": args, "bad": bad})
            blocks = ([{"type": "text", "text": content}] if content else []) + \
                     [{"type": "tool_use", "id": t["id"], "name": t["name"], "input": t["input"]} for t in tcs]
            live["partial"] = ""
            if not blocks and not stopped and thinking and dropped and not dropped_retried:
                dropped_retried = True                         # the provider broke off while it still thought: just again
                continue
            if not blocks and not stopped and thinking and not dropped and not thought_only_retried:
                # The model spent the whole reply thinking and never answered (no text, no tool call): ask once more
                # with its thinking turned down -- the gateway moves "off" to the lowest level this model really has
                # (effort_caps.pick) -- and say so in one quiet line, before any "didn't answer".
                thought_only_retried = True
                effort = "off"
                rec["thought_only_retry"] = True
                yield _ev({"type": "notice", "message": THOUGHT_ONLY_NOTE, "effort_lowered": True})
                continue
            if not blocks and not stopped and dropped:
                # The provider failed before it wrote a word (the gateway had already asked it again).
                rec.update(outcome="error", error="the provider's stream failed before the reply began")
                e = HTTPException(502, "The model's provider broke off before the reply began. Try again.")
                e.kryex_status, e.kryex_said = 503, "The provider broke off before the reply began."
                failure = (await run_in_threadpool(_gw._own_failure_card, e, f"own:{own_spec['key_id']}:{own_spec['model']}",
                                                   user, own_spec.get("provider") or "")
                           if own_spec and own_spec.get("key_id") else None)
                ev = (failure_event(failure) if failure else
                      (None if own_spec else await run_in_threadpool(_down_event, model_key)) or error_event(e, model_id=app_model))
                conv["messages"].append(_display_note(ev["type"], ev["message"],
                                                      **({"_failure": failure} if failure else {"_model_id": app_model})))
                yield _ev(ev)
                break
            if not blocks and not stopped:
                # Nothing came back at all (the model declined, or answered empty): say so, never a blank reply.
                note = THOUGHT_ONLY_FAILED if thinking else EMPTY_NOTE
                conv["messages"].append(_display_note("soft_message", note))
                rec["outcome"] = "empty_answer"
                yield _ev({"type": "notice", "message": note})
                break
            if blocks:
                amsg = {"role": "assistant", "_id": new_id("m"), "_ts": time.time(), "_model": app_model, "content": blocks}
                if step_fallback:
                    amsg["_fallback"] = step_fallback
                if thinking:
                    amsg["_thinking"] = thinking
                conv["messages"].append(amsg)
            if stopped:
                if tcs:   # proposed but never run: still answered, so the conversation stays valid
                    conv["messages"].append({"role": "user", "_ts": time.time(), "content": [
                        {"type": "tool_result", "tool_use_id": t["id"], "content": "[Stopped by the person.]", "is_error": True}
                        for t in tcs]})
                break
            if not tcs:
                # A "Send now" message arrived while the answer was being written: the turn carries on and reads it
                # (like Kryex Code), instead of ending and leaving it unread.
                if await run_in_threadpool(_with_db, lambda con: _index.steer_pending(con, uid, cid)):
                    continue
                if finish == "length":
                    note = DROPPED_NOTE if dropped else LENGTH_NOTE
                    conv["messages"].append(_display_note("soft_message", note))
                    rec["cut_off"] = "provider" if dropped else "length"
                    yield _ev({"type": "notice", "message": note})
                break
            cut_steps = cut_steps + 1 if finish == "length" and any(t["bad"] for t in tcs) else 0
            sig = json.dumps([(t["name"], t["input"], t["bad"]) for t in tcs], sort_keys=True, ensure_ascii=False)
            repeats = repeats + 1 if sig == last_sig else 0
            last_sig = sig
            results = []
            for t in tcs:
                name, args = t["name"], t["input"]
                rec["tools"][name] = rec["tools"].get(name, 0) + 1
                if stopped:          # Stop was pressed while an earlier call of this step waited: nothing more runs
                    res, is_err, extra_ev = "[Stopped by the person.]", True, None
                elif t["bad"]:
                    res, is_err, extra_ev = t["bad"], True, None
                    yield _ev({"type": "tool_call", "id": t["id"], "name": name, "args": {}, "repo_root": ""})
                    yield _ev({"type": "tool_result", "tool_id": t["id"], "result": res, "is_error": True})
                elif repeats >= 2:
                    res, is_err, extra_ev = ("[Not run: this is the third identical call in a row. Stop repeating it; "
                                             "answer with what you have, or try something different.]"), True, None
                elif await run_in_threadpool(_with_db, lambda con: _index.steer_pending(con, uid, cid)):
                    res, is_err, extra_ev = ("[Not run: the person sent a new message while you were working. Read it "
                                             "first, then decide whether this is still needed.]"), True, None
                elif name not in turn_names:
                    res, is_err, extra_ev = f"[Unknown tool] {name} isn't available in Chat.", True, None
                elif name in _connect.NAMES:
                    yield _ev({"type": "tool_call", "id": t["id"], "name": name, "args": args, "repo_root": ""})
                    extra_ev = None
                    if name == _connect.LIST:
                        res, is_err = _connect.format_list(conns, str(args.get("search") or "")), False
                    else:
                        allowed, feedback, answer = True, "", None
                        if _connect.needs_ok(conns, args):
                            # The person allows it first: the app's own approval card; the turn waits for the answer.
                            got: dict = {}
                            async for chunk in ask(t["id"], name, args, str(args.get("reason") or ""), got):
                                yield chunk
                            answer, stopped = got.get("answer"), stopped or bool(got.get("stopped"))
                            allowed = bool(answer and answer["approved"])
                            feedback = (answer or {}).get("feedback", "")
                        if stopped:
                            res, is_err = "[Stopped by the person.]", True
                        elif not allowed:
                            res, is_err = (_connect.denied_text(feedback) if answer else _connect.NO_ANSWER), True
                        else:
                            try:
                                res, is_err = await run_in_threadpool(_connect.call, user, conns, args, session_id_for(cid))
                                if not is_err:
                                    conv["private_read"] = True       # links it didn't get from the person now ask first
                            except Exception as e:
                                trace("WARNING", "chat connector call failed", uid=uid, cid=cid, error=type(e).__name__,
                                      connection=str(args.get("connection") or "")[:80], tool=str(args.get("tool") or "")[:80])
                                res, is_err = f"[{name}] something went wrong ({type(e).__name__}).", True
                    yield _ev({"type": "tool_result", "tool_id": t["id"], "result": res, "is_error": bool(is_err)})
                else:
                    yield _ev({"type": "tool_call", "id": t["id"], "name": name, "args": args, "repo_root": ""})
                    blocked = None
                    url = str(args.get("url") or "").strip() if name == "web_research" else ""
                    if url and conv.get("private_read") and not link_given(conv, url):
                        got = {}
                        async for chunk in ask(t["id"], name, args, LINK_REASON, got):
                            yield chunk
                        if got.get("stopped"):
                            stopped, blocked = True, "[Stopped by the person.]"
                        elif not got.get("answer"):
                            blocked = LINK_NO_ANSWER
                        elif not got["answer"]["approved"]:
                            fb = got["answer"].get("feedback") or ""
                            blocked = LINK_DENIED if not fb else LINK_DENIED[:-1] + f" Their instruction: {fb}]"
                    if blocked:
                        res, is_err, extra_ev = blocked, True, None
                    else:
                        try:
                            res, is_err, extra_ev = await run_in_threadpool(_tools.run, uid, conv, name, args, t["id"])
                        except Exception as e:
                            trace("WARNING", "chat tool failed", uid=uid, cid=cid, tool=name, error=f"{type(e).__name__}: {str(e)[:200]}")
                            res, is_err, extra_ev = f"[{name}] something went wrong ({type(e).__name__}).", True, None
                    if extra_ev:
                        yield _ev(extra_ev)
                    if name == "memory" and not is_err:
                        mem_saved = True
                    yield _ev({"type": "tool_result", "tool_id": t["id"], "result": res, "is_error": bool(is_err)})
                results.append({"type": "tool_result", "tool_use_id": t["id"], "content": str(res), "is_error": bool(is_err)})
            conv["messages"].append({"role": "user", "_ts": time.time(), "content": results})
            await run_in_threadpool(_store.save_conv, uid, cid, conv)
            await run_in_threadpool(_with_db, lambda con: _index.renew_lease(con, uid, cid))
            if not stopped and (cut_steps >= MAX_CUT_STEPS or repeats + 1 >= MAX_SAME_STEPS):
                # Going round in circles, each round paid for: said in words, and the person decides.
                note = CUT_STOP if cut_steps >= MAX_CUT_STEPS else LOOP_STOP
                conv["messages"].append(_display_note("soft_message", note))
                rec["outcome"] = "cut_off_stopped" if cut_steps >= MAX_CUT_STEPS else "loop_stopped"
                yield _ev({"type": "notice", "message": note})
                break
        if (not stopped and rec["outcome"] == "ok" and not mem_saved and user_text and mem_state.get("generate")
                and "memory" in turn_names and not _memory.refused(user_text)):
            said = " ".join(_text_of(m.get("content")) for m in conv["messages"][turn_from:]
                            if m.get("role") == "assistant" and not m.get("_display_only"))
            asked, claimed = _memory.ask_kind(user_text) == "remember", bool(said) and _memory.claims_saved(said)
            if said and (asked or claimed):
                # The model was asked (or said it would remember) but saved nothing: one small call with just this
                # message and the notebook -- the same path as Settings > Memory's "Tell Kryex what to change".
                tid = "mem_" + uuid.uuid4().hex[:16]
                rec["tools"]["memory_backstop"] = 1
                yield _ev({"type": "tool_call", "id": tid, "name": "memory", "args": {"text": "Saving to memory"}, "repo_root": ""})
                res, ok, titles = "[memory] Couldn't save that to memory -- add it in Settings > Memory.", False, []
                try:
                    st_now = await run_in_threadpool(_with_db, lambda con: _memory.state(con, uid))
                    reply, answered = await side_call_ex(request, user, model_key, _memory.INSTRUCT_SYSTEM,
                                                         _memory.backstop_prompt(st_now, user_text, claimed), 1500, own_spec)
                    if answered and str(reply or "").strip():
                        out = await run_in_threadpool(_with_db, lambda con: _memory.apply_instruct(
                            con, uid, reply, src="asked" if asked else "auto"))
                        if out.get("ok") and out.get("changed"):
                            titles = out.get("titles") or []
                            ok = True
                            res = "[memory] Saved" + (f": {', '.join(titles)}" if titles else "") + "."
                except Exception as e:
                    trace("WARNING", "chat memory backstop failed", uid=uid, cid=cid, error=type(e).__name__)
                yield _ev({"type": "tool_result", "tool_id": tid, "result": res, "is_error": not ok})
                if ok:
                    mem_saved = True
                    conv["messages"].append(_display_note("memory_saved", res, _mem_titles=titles[:5]))
        umsg.pop("_memhint", None)
        if switched and switched.get("to_app_id"):
            # The chat stays on the model that answered: reopening it, the picker and the next turn all name it (the
            # person switches back with one click; the app sends the model it shows with every turn).
            conv["model_id"] = str(switched["to_app_id"])
            conv["model_key"] = model_key = (str(switched["to"]) if switched.get("kryex")
                                             else str(switched.get("to_id") or switched["to"]))
        last_answer = next((m.get("_id") for m in reversed(conv["messages"])
                            if m.get("role") == "assistant" and not m.get("_display_only")), "")
        if stopped:
            conv["messages"].append(_display_note("stopped", ""))
        conv.setdefault("turn_meta", []).append({"msg_id": last_answer or umsg["_id"], "ts": time.time(),
                                                 "duration_ms": int((time.time() - started) * 1000), "model_id": app_model,
                                                 "output_tokens": out_tokens, "input_tokens": in_tokens,
                                                 **_cost_fields(money, cost_spec), **_answered(turn_fallback),
                                                 **({"aborted": True} if stopped else {})})
        await run_in_threadpool(_store.save_conv, uid, cid, conv)
        live["saved"] = True
        n_msgs = sum(1 for m in conv["messages"] if m.get("role") == "user" and not m.get("_nudge")
                     and not m.get("_steer") and not m.get("_retry_marker")
                     and any(b.get("type") != "tool_result" for b in (m.get("content") or [])))
        provisional = words_title(_text_of(umsg.get("content"))) if first_turn else ""
        await run_in_threadpool(_with_db, lambda con: _index.update(
            con, uid, cid, message_count=n_msgs, model_key=model_key, touch=True,
            **({"title": provisional, "title_source": "provisional"} if provisional else {})))
        if mem_state.get("search_chats"):
            # Search and reference chats: this turn's words (theirs, and Kryex's final answer) become findable later.
            ans_text = _text_of(next((m.get("content") for m in reversed(conv["messages"]) if m.get("_id") == last_answer), []))

            def _index_turn(con):
                t = ((_index.get(con, uid, cid) or {}).get("title") or provisional or "")
                _memory.index_message(con, uid, cid, umsg["_id"], "user", _text_of(umsg.get("content")), t)
                if last_answer and ans_text:
                    _memory.index_message(con, uid, cid, last_answer, "assistant", ans_text, t)
            try:
                await run_in_threadpool(_with_db, _index_turn)
            except Exception:
                pass
        yield _ev({"type": "done", "aborted": stopped, "conv_id": cid, "model_id": app_model, "msg_id": last_answer,
                   "output_tokens": out_tokens, "steer_applied": steer_applied, "retries": [],
                   **_cost_fields(money, cost_spec), **_answered(turn_fallback),
                   **({"credit": turn_credit} if turn_credit else {})})
        if stopped and rec["outcome"] == "ok":
            rec["outcome"] = "stopped"
    except Exception as e:
        # Never a reply that just stops: the person is told, the full error is logged for us.
        import traceback
        rec.update(outcome="crash", error=f"{type(e).__name__}: {str(e)[:200]}")
        trace("ERROR", "chat turn crashed", uid=uid, cid=cid, error=rec["error"], traceback=traceback.format_exc()[-6000:])
        try:
            if live["conv"] is not None:
                live["conv"]["messages"].append(_display_note("error", CRASH_NOTE, _model_id=app_model))
        except Exception:
            pass
        yield _ev({"type": "error", "message": CRASH_NOTE, "detail": "server_error"})
        yield _ev({"type": "done", "aborted": True, "conv_id": cid, "model_id": app_model})
    finally:
        rec.update(ms=int((time.time() - started) * 1000), in_tokens=in_tokens, out_tokens=out_tokens,
                   cache_read_tokens=cache_read, cache_write_tokens=cache_write,
                   **{k: v for k, v in _cost_fields(money, cost_spec).items() if k in ("cost_usd", "calc_cost_usd", "uncosted_calls")},
                   closed_early=not live["saved"] and rec["outcome"] != "crash")
        trace("WARNING" if rec["outcome"] not in ("ok", "stopped") else "INFO", "chat turn", **rec)
        # Synchronous on purpose: this also runs when the person closed the tab (the request was cancelled), where
        # awaiting isn't reliable. The answer so far is kept, and the chat is released at once (not after the lease).
        try:
            c = live["conv"]
            for m in (c or {}).get("messages") or []:
                if isinstance(m, dict):
                    m.pop("_memhint", None)
            if c is not None and not live["saved"]:
                if live["partial"]:
                    c["messages"].append({"role": "assistant", "_id": new_id("m"), "_ts": time.time(), "_model": app_model,
                                          "_partial": True, "content": [{"type": "text", "text": live["partial"]}]})
                _close_open_calls(c, "[Stopped: the chat was closed.]")
                _store.save_conv(uid, cid, c)
        except Exception:
            pass
        try:
            _with_db(lambda con: _index.release_lease(con, uid, cid))
        except Exception:
            pass


def _close_open_calls(conv: dict, text: str) -> None:
    called = [b.get("id") for m in conv.get("messages") or [] if m.get("role") == "assistant"
              for b in (m.get("content") or []) if isinstance(b, dict) and b.get("type") == "tool_use"]
    answered = {b.get("tool_use_id") for m in conv.get("messages") or [] if m.get("role") == "user"
                for b in (m.get("content") or []) if isinstance(b, dict) and b.get("type") == "tool_result"}
    missing = [t for t in called if t not in answered]
    if missing:
        conv["messages"].append({"role": "user", "_ts": time.time(), "content": [
            {"type": "tool_result", "tool_use_id": t, "content": text, "is_error": True} for t in missing]})


# ── side calls: a title, a suggested next message ───────────────────────────────────────────────────────────────────
# ── what a reply with the person's own key cost (app/chat/prices.py) ───────────────────────────────────────────────
def _count_cost(money: dict, own_spec: dict, usage) -> None:
    """One model call: OpenRouter's billed cost when it sent one, else the list-price calculation, else unpriced."""
    money["llm"] += 1
    b = _prices.billed(usage) if usage else None
    if b is not None:
        money["billed"] = (money["billed"] or 0.0) + b
        money["costed"] += 1
        return
    c = _prices.calculated(own_spec.get("provider"), own_spec.get("model"), usage,
                           base_url=own_spec.get("base_url") or "") if usage else None
    if c is not None:
        money["calc"] = (money["calc"] or 0.0) + c
        money["calc_calls"] += 1


def _cost_fields(money: dict, own_spec) -> dict:
    """The cost line's fields in the desktop's own names (stream.js applyTurnCost): cost_usd = billed by OpenRouter,
    calc_cost_usd = worked out from the list price ("≈"), the calls counted, and how many had no price. Only for a
    reply with the person's own key; Kryex's models show none (what Kryex pays isn't the person's bill)."""
    if not own_spec or not money.get("llm"):
        return {}
    out = {"llm_calls": money["llm"], "costed_calls": money["costed"], "calc_calls": money["calc_calls"],
           "uncosted_calls": max(0, money["llm"] - money["costed"] - money["calc_calls"])}
    if money["billed"] is not None:
        out["cost_usd"] = round(money["billed"], 10)
    if money["calc"] is not None:
        out["calc_cost_usd"] = round(money["calc"], 10)
        out["calc_source"] = "list_price"
    return out


def words_title(text: str) -> str:
    w = " ".join(str(text or "").split()[:8])
    return (w[:60] + "…") if len(w) > 60 else w


# An own-key background call (a title) gets room to think: a reasoning model spends its thinking out of the same
# allowance, and on a small one (24) it ran out before writing a word. A model that doesn't reason stops after the few
# words it was asked for, so the larger allowance costs nothing there. OpenAI's API takes max_completion_tokens (its
# reasoning models refuse max_tokens).
OWN_SIDE_MAX_TOKENS = 1024


async def side_call_ex(request, user, model_key: str, system: str, prompt: str, max_tokens: int,
                       own_spec=None) -> tuple[str, bool]:
    """(the answer's text, whether the model answered at all). A non-streaming answer comes back as a JSONResponse from
    the gateway but as a plain dict from the own-key proxies (gateway._proxy_openai / _anthropic / _gemini): both are
    read (the dict used to be dropped, so every own-key title came back empty)."""
    from .. import gateway as _gw
    body = {"model": model_key, "kryex_call": "side", "stream": False, "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system}, {"role": "user", "content": prompt}]}
    try:
        if own_spec:
            body["max_tokens"] = max(max_tokens, OWN_SIDE_MAX_TOKENS)
            if own_spec.get("provider") == "openai":
                body["max_completion_tokens"] = body.pop("max_tokens")
            # A paid model with no credit: the title / memory note still gets written, by a free model (silently --
            # the reply itself already said which model answered).
            resp = await run_in_threadpool(lambda: _ownkey.complete(request, body, user, own_spec, fallback=True))
        else:
            resp = await run_in_threadpool(_gw._chat_completions, request, body, user)
        if isinstance(resp, JSONResponse):
            if resp.status_code != 200:
                return "", False
            j = _json_body(resp)
        elif isinstance(resp, dict):
            j = resp
        else:
            return "", False
        if not isinstance(j, dict) or not isinstance(j.get("choices"), list):
            return "", False
        return str(((j.get("choices") or [{}])[0].get("message") or {}).get("content") or "").strip(), True
    except Exception:
        return "", False


async def side_call(request, user, model_key: str, system: str, prompt: str, max_tokens: int, own_spec=None) -> str:
    return (await side_call_ex(request, user, model_key, system, prompt, max_tokens, own_spec))[0]


def transcript(conv: dict, after_msg_id: str = "", limit: int = 6000) -> str:
    msgs = conv.get("messages") or []
    if after_msg_id:
        cut = next((i for i, m in enumerate(msgs) if m.get("_id") == after_msg_id), None)
        msgs = msgs[cut + 1:] if cut is not None else msgs
    lines = []
    for m in msgs:
        if m.get("_display_only") or m.get("_nudge") or m.get("_retry_marker"):
            continue
        t = _text_of(m.get("content"))
        if t.strip():
            lines.append(("Person: " if m.get("role") == "user" else "Assistant: ") + t.strip())
    return "\n\n".join(lines)[-limit:]


# ── what the app reads back ─────────────────────────────────────────────────────────────────────────────────────────
def load_view(uid: str, conv: dict, row: dict) -> dict:
    """/code/sessions/load's answer, in the desktop's shape. Images come back inline (the app draws their thumbnails
    from the message's image blocks); what only the model reads (_extra, _task, _pdf) stays out."""
    cid = conv["id"]
    msgs = []
    for m in conv.get("messages") or []:
        m = copy.deepcopy(m)
        for k in ("_extra", "_task", "_pdf", "_memhint"):
            m.pop(k, None)
        blocks = m.get("content") if isinstance(m.get("content"), list) else None
        if blocks:
            for b in blocks:
                src = b.get("source") if b.get("type") == "image" else None
                if src and src.get("type") == "kx_file":
                    raw = _store.get_obj(uid, cid, f"f/{src.get('file_id')}")
                    b["source"] = ({"type": "base64", "media_type": src.get("media_type") or "image/png",
                                    "data": base64.b64encode(raw).decode("ascii")} if raw is not None and len(raw) <= IMAGE_MAX
                                   else {"type": "base64", "media_type": "image/png", "data": ""})
        msgs.append(m)
    return {"id": cid, "conv_id": cid, "title": row.get("title") or "", "timestamp": row.get("timestamp") or 0,
            "repo_path": "", "group_repo_path": "", "model_id": conv.get("model_id") or row.get("model") or "",
            "messages": msgs, "turn_meta": conv.get("turn_meta") or [], "attachments": conv.get("attachments") or [],
            "forked_from": conv.get("forked_from") or row.get("forked_from") or None,
            "title_source": row.get("title_source") or "", "pinned": bool(row.get("pinned")),
            "archived": bool(row.get("archived")), "cloud_chat": True}


def fork_messages(conv: dict, msg_id: str) -> list:
    """The messages up to and including msg_id ("__latest__" = the whole conversation), with the cut message's tool
    results kept, so the fork is a valid conversation on its own."""
    msgs = conv.get("messages") or []
    if msg_id and msg_id != "__latest__":
        cut = next((i for i, m in enumerate(msgs) if m.get("_id") == msg_id), None)
        if cut is None:
            raise ValueError("That message isn't in this conversation.")
        end = cut + 1
        while end < len(msgs) and msgs[end].get("role") == "user" and all(
                b.get("type") == "tool_result" for b in (msgs[end].get("content") or [{"type": "x"}])):
            end += 1
        msgs = msgs[:end]
    return copy.deepcopy(msgs)
