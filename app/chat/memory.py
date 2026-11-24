"""What Kryex remembers about the person across chats -- Kryex Chat's memory.

Like Claude's memory: the model keeps lasting facts and preferences on its own (their role and work, ongoing projects,
how they like answers, people and names they mention again), always when the person says "remember this" (and forgets
on "forget that"), never chit-chat, one-off tasks or secrets. One list per person, shared by every chat on every device;
Settings > Memory > "Remember things about you" lists it to edit or delete, and switches it off. An organization can
turn it off for everyone (org settings kryex_code.chat_memory = false).

Kept in profiles.settings.chat_memory as {"on": bool, "items": [{"id", "text", "at", "src"}]}: at most MAX_ITEMS items
of at most MAX_TEXT characters (the oldest auto-saved ones go first when full; what the person asked for stays).
"""
from __future__ import annotations

import json
import os
import re
import secrets
import time

# Off until the full design ships (categories, search past chats, 'tell Kryex what to change'): KRYEX_CHAT_MEMORY=on.
ENABLED = os.environ.get("KRYEX_CHAT_MEMORY", "off").strip().lower() == "on"
MAX_ITEMS = 150
MAX_TEXT = 500
PROMPT_MAX = 12_000          # what the model is shown (newest first when more)

# Never kept, whatever the model or the person says: things that look like keys, tokens, passwords or card numbers.
_SECRET = re.compile(
    r"(sk-[A-Za-z0-9_-]{12,}|sk_live_[A-Za-z0-9]{8,}|ghp_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|xox[abpr]-[A-Za-z0-9-]{10,}|"
    r"AKIA[0-9A-Z]{16}|AIza[0-9A-Za-z_-]{30,}|-----BEGIN [A-Z ]*PRIVATE KEY-----|eyJ[A-Za-z0-9_-]{20,}\.[A-Za-z0-9_-]{10,}|"
    r"\b(?:\d[ -]?){13,19}\b|(?i:\b(?:password|passwd|passcode|pin|otp|secret key|api key)\b\s*(?:is|:|=)\s*\S+))")


def _db():
    from ..main import db
    return db()


def _load(con, uid: str) -> dict:
    r = con.run("select coalesce(settings->'chat_memory', '{}'::jsonb) from kryex.profiles where user_id = cast(:u as uuid)",
                u=uid)
    raw = r[0][0] if r else {}
    if isinstance(raw, str):
        try:
            raw = json.loads(raw or "{}")
        except Exception:
            raw = {}
    raw = raw if isinstance(raw, dict) else {}
    items = [i for i in (raw.get("items") or []) if isinstance(i, dict) and i.get("id") and isinstance(i.get("text"), str)]
    return {"on": raw.get("on", True) is not False, "items": items}


def _save(con, uid: str, mem: dict) -> None:
    con.run("""update kryex.profiles
                  set settings = jsonb_set(coalesce(settings, '{}'::jsonb), '{chat_memory}', cast(:m as jsonb))
                where user_id = cast(:u as uuid)""", m=json.dumps({"on": bool(mem.get("on", True)),
                                                                   "items": mem.get("items") or []}), u=uid)


def org_allows(con, uid: str) -> bool:
    try:
        r = con.run("""select o.settings->'kryex_code'->>'chat_memory'
                         from kryex.profiles p left join kryex.orgs o on o.id = p.org_id
                        where p.user_id = cast(:u as uuid)""", u=uid)
        return not (r and str(r[0][0] or "").lower() == "false")
    except Exception:
        return True


def state(con, uid: str) -> dict:
    """{on (the person's switch), allowed (the organization's), active (both), items (newest first)}."""
    mem = _load(con, uid)
    allowed = org_allows(con, uid)
    if not ENABLED:
        return {"on": False, "allowed": False, "active": False, "items": [], "enabled": False}
    return {"on": mem["on"], "allowed": allowed, "active": mem["on"] and allowed, "enabled": True,
            "items": sorted(mem["items"], key=lambda i: -float(i.get("at") or 0))}


def _clean(text) -> str:
    t = re.sub(r"\s+", " ", str(text or "")).strip()
    return t[:MAX_TEXT]


def refused(text: str) -> str:
    """Why this can't be kept, or ""."""
    if not text:
        return "Nothing to remember."
    if _SECRET.search(text):
        return "That looks like a password, key or card number: Kryex never keeps those in memory."
    return ""


def remember(con, uid: str, text, src: str = "auto") -> dict:
    """-> {ok, item} | {ok: False, error}. The same text twice is kept once (its time refreshed)."""
    t = _clean(text)
    why = refused(t)
    if why:
        return {"ok": False, "error": why}
    mem = _load(con, uid)
    for i in mem["items"]:
        if i["text"].lower() == t.lower():
            i["at"] = time.time()
            _save(con, uid, mem)
            return {"ok": True, "item": i, "existed": True}
    item = {"id": "m_" + secrets.token_hex(4), "text": t, "at": round(time.time(), 3), "src": src}
    mem["items"].append(item)
    if len(mem["items"]) > MAX_ITEMS:
        # Full: the oldest the model saved on its own goes first; what the person asked for or wrote stays longest.
        mem["items"].sort(key=lambda i: (i.get("src") == "auto", -float(i.get("at") or 0)))
        mem["items"] = mem["items"][:MAX_ITEMS]
    _save(con, uid, mem)
    return {"ok": True, "item": item}


def update(con, uid: str, mid: str, text, src: str = "auto") -> dict:
    t = _clean(text)
    why = refused(t)
    if why:
        return {"ok": False, "error": why}
    mem = _load(con, uid)
    for i in mem["items"]:
        if i["id"] == mid:
            i.update(text=t, at=round(time.time(), 3), src=src if src != "auto" else i.get("src", "auto"))
            _save(con, uid, mem)
            return {"ok": True, "item": i}
    return {"ok": False, "error": f"No memory '{mid}'."}


def forget(con, uid: str, mid: str) -> dict:
    mem = _load(con, uid)
    keep = [i for i in mem["items"] if i["id"] != mid]
    if len(keep) == len(mem["items"]):
        return {"ok": False, "error": f"No memory '{mid}'."}
    mem["items"] = keep
    _save(con, uid, mem)
    return {"ok": True}


def clear(con, uid: str) -> dict:
    mem = _load(con, uid)
    mem["items"] = []
    _save(con, uid, mem)
    return {"ok": True}


def set_on(con, uid: str, on: bool) -> dict:
    mem = _load(con, uid)
    mem["on"] = bool(on)
    _save(con, uid, mem)
    return {"ok": True, "on": mem["on"]}


# ── what the model is told and can do ───────────────────────────────────────────────────────────────────────────────
RULES = (
    "You keep a memory of this person across all their chats with the `memory` tool:\n"
    "- Save what will still matter in later chats: their role and work, ongoing projects and goals, preferences about "
    "how you answer (length, tone, language, format), tools and stack they use, people and names they mention again, "
    "corrections to something you remembered.\n"
    "- When they say \"remember ...\" (or similar), always save it. When they say \"forget ...\", remove it.\n"
    "- Never save chit-chat, one-off tasks or questions, things only true today, guesses about them, or secrets "
    "(passwords, keys, codes, card or ID numbers), health or other sensitive details unless they explicitly ask.\n"
    "- One short fact per item, in third person (\"Prefers short answers with bullet points\"). Update an item instead "
    "of adding a near-duplicate; remove one that's no longer true.\n"
    "- Save quietly in the same turn; mention it in a few words only when they asked you to remember something.\n"
)


def prompt_section(st: dict) -> str:
    """The block for the system prompt: the rules and what's remembered (with ids for update/forget). "" when off."""
    if not st or not st.get("active"):
        return ""
    lines, used = [], 0
    for i in st.get("items") or []:
        ln = f"- [{i['id']}] {i['text']}"
        if used + len(ln) > PROMPT_MAX:
            break
        lines.append(ln)
        used += len(ln) + 1
    known = ("What you remember about them (from earlier chats; use it when relevant, don't recite it):\n"
             + "\n".join(lines)) if lines else "You don't remember anything about them yet."
    return "\n\n## Your memory of this person\n" + RULES + "\n" + known


TOOL = {"type": "function", "function": {
    "name": "memory",
    "description": ("Your memory of this person across all their chats. action=remember saves one short lasting fact or "
                    "preference (text); action=update replaces item `id` with new text; action=forget removes item `id`. "
                    "Follow the memory rules in your instructions: never secrets, chit-chat or one-off tasks."),
    "parameters": {"type": "object", "properties": {
        "action": {"type": "string", "enum": ["remember", "update", "forget"]},
        "text": {"type": "string", "description": "The fact, one short sentence in third person (remember / update)"},
        "id": {"type": "string", "description": "The item's id, like m_1a2b3c4d (update / forget)"}},
        "required": ["action"]}}}


def run_tool(uid: str, args: dict, asked: bool = False) -> tuple[str, bool]:
    """The memory tool -> (result text for the model, is_error)."""
    a = str((args or {}).get("action") or "").strip().lower()
    src = "asked" if asked else "auto"
    with _db() as con:
        if not (org_allows(con, uid) and _load(con, uid)["on"]):
            return "[memory] Memory is off for this person; nothing was saved.", True
        if a == "remember":
            r = remember(con, uid, args.get("text"), src)
            if not r["ok"]:
                return f"[memory] Not saved: {r['error']}", True
            return f"[memory] Saved {r['item']['id']}: {r['item']['text']}", False
        if a == "update":
            r = update(con, uid, str(args.get("id") or ""), args.get("text"), src)
            return (f"[memory] Updated {r['item']['id']}: {r['item']['text']}", False) if r["ok"] else (f"[memory] {r['error']}", True)
        if a == "forget":
            r = forget(con, uid, str(args.get("id") or ""))
            return ("[memory] Forgotten.", False) if r["ok"] else (f"[memory] {r['error']}", True)
    return "[memory] action must be remember, update or forget.", True
