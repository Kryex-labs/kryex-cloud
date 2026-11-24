"""Skills in Kryex Chat -- the same idea, names and tool shapes as Kryex Code's skills (code_agent.py), from the cloud:

    organization   the org admin's skills (org_agent.org_agent_context), read-only, win a name clash
    yours          the person's own (kryex.user_skills, migration 095): "remember this as a skill", or Settings > Skills
    built in       Kryex's own document skills for Chat (kryex-docx / -xlsx / -pptx / -pdf): how to make excellent
                   files with create_document, which lays them out in Kryex's house style (makedocs.py). Kryex's own
                   text; never another product's skills.

The model finds them with search_skills / list_skills and follows one with load_skill; save_skill keeps a new one.
A short index of what exists rides in the instructions (prompt_section), so smaller models think of them too.
Settings > Skills (code/skills/list|save|delete|toggle) answers in Kryex Code's own shapes (scope org | global | kryex).
"""
from __future__ import annotations

import json
import logging
import re
import secrets
import time

log = logging.getLogger("kryex.chat.skills")

MAX_NAME = 80
MAX_TRIGGER = 200
MAX_CONTENT = 6000          # the person's own (Kryex Code's limit too)
MAX_SKILLS = 100            # per person
INDEX_MAX = 25              # skills named in the instructions' index


def _db():
    from ..main import db
    return db()


# ── Kryex's own document skills for Chat ────────────────────────────────────────────────────────────────────────────
_COMMON = (
    "Kryex does the layout (fonts, colours, spacing, cover, tables, footer); you supply excellent content and the right "
    "structure. Use only facts from this conversation or what the person gave you -- never invent numbers, names or "
    "quotes; where something is unknown, say so in the text instead of guessing. Write in the person's language. "
    "If they mention a brand colour, pass it as `accent` (a hex code). After making the file, tell them in one or two "
    "sentences what's in it -- don't paste its content back."
)

DOCX = f"""Write a Word document (.docx) that reads like a professional's work, with create_document.

{_COMMON}

Structure
- `title`: specific, not generic ("Q3 hiring plan for the Pune office", not "Report"). `subtitle`: who it's for and the date or version.
- Open with the point: a short "Summary" (## heading) of 2-4 sentences or 3-5 bullets with the conclusion and the ask. Busy readers stop there.
- Then sections with ## headings in a logical order (context, findings, options, recommendation, next steps). ### for sub-sections. Never skip levels.
- Paragraphs of 2-4 sentences. One idea per paragraph. Bold only the key phrase of a paragraph, never whole sentences.
- Bullets for parallel items (3-7 per list); numbered lists for steps or ranked items. Indent a bullet by two spaces for a sub-point.
- Tables for anything compared across the same attributes (options, prices, timelines, owners). Header row first; keep cells short; put units in the header ("Cost (₹)").
- A callout (> ...) for the single most important recommendation, risk or decision -- at most one or two per document.
- --- between major parts if it helps; [pagebreak] before an appendix or a new chapter.
- End with "Next steps": owner, action and date for each.

By kind
- Letter / email-style: no cover headings -- `title` is the subject; paragraphs only; a clear ask in the last paragraph; sign-off with the person's name if known.
- CV / resume: `title` = name, `subtitle` = role and contact line; ## Experience (newest first: role · company · dates, then 2-4 achievement bullets starting with a verb and a number where real), ## Education, ## Skills. One to two pages.
- Proposal: ## Summary, ## The problem, ## Proposed approach, ## Timeline (table), ## Cost (table with a total), ## Why us, ## Next steps.
- Meeting notes: ## Decisions, ## Action items (table: owner, action, due), ## Discussion.

Check before calling create_document: headings form a sensible outline; every table has a header row; no placeholder text ("[Company]", "TBD") unless the person asked for a template."""

PDF = f"""Make a PDF (.pdf) with create_document -- for something to print, sign or send that shouldn't be edited
(a report, invoice, certificate, one-pager, itinerary).

{_COMMON}

The PDF takes the same markdown as a Word document and the same house style (cover block, headings, styled tables,
callouts, footer with page numbers). Follow the Word skill's structure (load kryex-docx for the full guidance); in
short: a specific `title` and a `subtitle` with audience and date; a summary first; ## sections; short paragraphs;
tables for comparisons; one callout for the key point; [pagebreak] before an appendix.

By kind
- Invoice: `title` "Invoice INV-<number>", `subtitle` with the date and due date; a table of line items (Item, Qty, Rate, Amount) with a final **Total** row; payment details under ## Payment; the seller and buyer under ## From / ## To.
- One-pager: keep it to one page -- a 2-sentence summary, 3-5 bullets, one small table, a clear next step.
- Itinerary / plan: a table per day or phase (Time, What, Where, Notes).

If the person may want to edit it afterwards, offer the Word version too."""

XLSX = f"""Build an Excel workbook (.xlsx) people can use straight away, with create_document `sheets`.

{_COMMON}

Each sheet: {{name, rows, columns?, totals?, chart?, title?, note?}}.
- One table per sheet, starting with a header row of short, clear column names with units ("Amount (₹)", "Growth %"). One row per record; no blank rows or merged-looking layouts.
- Give numbers as numbers. Amounts like "₹1,20,000" or "$1,200.50", percentages like "12.5%" and dates like "2026-11-25" are understood and stored as real values with their formats; text that only looks numeric (IDs, phone numbers, "007") stays text.
- `columns`: one entry per column in order, e.g. [{{}}, {{"format": "currency", "currency": "₹"}}, {{"format": "percent"}}] -- formats: currency, number, integer, percent, date, text; optional width.
- Formulas keep the sheet live: =SUM(C2:C9), =C2*D2, =B2/B$10. Row 1 is the header, so data starts at row 2 (row 5 when the sheet has a `title`: title row 1, note row 2, header row 4). Prefer formulas over hard-coded results so changes recalculate.
- `totals: true` adds a Total row (SUM of each number column) -- use it for budgets, invoices, expense lists.
- `chart`: {{"type": "bar"|"column"|"line"|"pie", "title": "...", "x": 0, "y": [2]}} -- x is the label column, y the value columns (by index). Line for trends over time, bar/column to compare items, pie only for parts of one whole (5 slices at most).
- `title` / `note`: a heading and one line of context above the table, for a sheet meant to be read (a budget, a report); leave them out for raw data meant for filtering.
- Several sheets when the data has different shapes: e.g. "Summary" (key totals with formulas pointing at the detail sheets: ='Expenses'!D20) and "Detail".

Check: every column has a header; the same kind of value in each column; totals and formulas point at the right rows."""

PPTX = f"""Build a PowerPoint deck (.pptx) that presents well, with create_document `slides`.

{_COMMON}

- `title` + `subtitle` make the title slide (subtitle: audience and date).
- One idea per slide; the slide title states the takeaway ("Costs fell 27% after caching"), not a topic ("Costs").
- Layouts (`layout`):
  - bullets (default): 3-5 bullets of at most ~12 words each; start a bullet with two spaces for a sub-point. Or `text` for a short paragraph.
  - section: a divider before each major part -- `title` and an optional `subtitle`.
  - stat: up to 4 big numbers -- `stats`: [{{"value": "38%", "label": "growth in active people"}}] and an optional `text` caption. Use it whenever a slide is really about a few numbers.
  - two_column: comparisons, before/after, pros/cons -- `left_title`, `left`, `right_title`, `right`.
  - quote: a customer or expert voice -- `quote` and `by`.
  - table: up to ~8 rows of compact data -- `rows`, the first is the header.
- Put what the speaker should say in `notes`, not on the slide.
- A typical shape: title, the situation (bullets or stat), sections with 2-4 slides each, a summary, next steps or the ask. 6-12 slides for most talks.

Check: no slide has more than 6 bullets; titles are sentences that carry the message; numbers on slides match the conversation."""

BUILTIN = [
    {"name": "kryex-docx", "trigger": "writing a Word document (.docx): report, proposal, letter, CV, plan, notes, policy",
     "content": DOCX},
    {"name": "kryex-xlsx", "trigger": "making an Excel spreadsheet (.xlsx): budget, tracker, table of data, model, invoice list",
     "content": XLSX},
    {"name": "kryex-pptx", "trigger": "making a PowerPoint presentation (.pptx): deck, slides, pitch, review",
     "content": PPTX},
    {"name": "kryex-pdf", "trigger": "making a PDF (.pdf): printable report, invoice, certificate, one-pager, itinerary",
     "content": PDF},
]


def builtin_records() -> list:
    return [{"id": f"kryex:{b['name']}", "name": b["name"], "trigger": b["trigger"], "content": b["content"],
             "scope": "kryex", "enabled": True, "read_only": True} for b in BUILTIN]


# ── the person's organization's ─────────────────────────────────────────────────────────────────────────────────────
def org_records(con, uid: str) -> list:
    try:
        r = con.run("select coalesce(org_id::text, '') from kryex.profiles where user_id = cast(:u as uuid)", u=uid)
        oid = r[0][0] if r else ""
        if not oid:
            return []
        from .. import org_agent as _oa
        ctx = _oa.org_agent_context(con, oid, uid)
        return [{"id": s["id"], "name": s["name"], "trigger": s.get("description") or "", "content": s.get("content") or "",
                 "scope": "org", "enabled": True, "read_only": True, "version": s.get("version"),
                 "updated_at": s.get("updated_at")} for s in ctx.get("org_skills") or []]
    except Exception as e:
        log.warning("chat skills: organization skills unavailable (%s)", type(e).__name__)
        return []


# ── the person's own ────────────────────────────────────────────────────────────────────────────────────────────────
def _own_row(r) -> dict:
    sid, name, trigger, content, enabled, uses, created, updated, last = r
    return {"id": sid, "name": name, "trigger": trigger or "", "content": content, "scope": "global",
            "enabled": bool(enabled), "count": int(uses or 0),
            "created_at": created.timestamp() if created else 0, "updated_at": updated.timestamp() if updated else 0,
            "last_used_at": last.timestamp() if last else 0}


_COLS = "id, name, trigger, content, enabled, uses, created_at, updated_at, last_used_at"


def own_records(con, uid: str) -> list:
    try:
        rows = con.run(f"select {_COLS} from kryex.user_skills where user_id = cast(:u as uuid) order by updated_at desc",
                       u=uid)
    except Exception as e:
        log.warning("chat skills: own skills unavailable (%s)", type(e).__name__)
        return []
    return [_own_row(r) for r in rows]


def all_skills(con, uid: str, include_disabled: bool = False) -> list:
    """Organization first (wins a clash), then the person's own, then Kryex's built-in ones."""
    org = org_records(con, uid)
    taken = {s["name"].lower() for s in org}
    own = [s for s in own_records(con, uid) if s["name"].lower() not in taken]
    taken |= {s["name"].lower() for s in own}
    out = org + own + [b for b in builtin_records() if b["name"].lower() not in taken]
    return out if include_disabled else [s for s in out if s.get("enabled", True)]


def save(con, uid: str, name: str, trigger: str, content: str, enabled=None, sid: str = "") -> dict:
    """Create, or update (by id, else by name, case-insensitive). -> {ok, skill, created} | {ok: False, error}."""
    from . import memory as _memory
    name = re.sub(r"\s+", " ", str(name or "")).strip()[:MAX_NAME]
    trigger = re.sub(r"\s+", " ", str(trigger or "")).strip()[:MAX_TRIGGER]
    content = str(content or "").strip()
    if not name or not content:
        return {"ok": False, "error": "A skill needs a name and its instructions."}
    if len(content) > MAX_CONTENT:
        return {"ok": False, "error": f"The instructions are {len(content):,} characters; keep them under {MAX_CONTENT:,}."}
    if _memory.refused(name, trigger, content):
        return {"ok": False, "error": "That looks like a password, key or card number: Kryex never keeps those in a skill."}
    if any(s["name"].lower() == name.lower() for s in org_records(con, uid)):
        return {"ok": False, "error": f"'{name}' is one of your organization's skills (set by its admin). Save yours "
                                      "under a different name."}
    if any(b["name"].lower() == name.lower() for b in BUILTIN):
        return {"ok": False, "error": f"'{name}' is one of Kryex's built-in skills. Save yours under a different name."}
    found = None
    if sid:
        r = con.run(f"select {_COLS} from kryex.user_skills where user_id = cast(:u as uuid) and id = :i", u=uid, i=sid)
        if not r:
            return {"ok": False, "error": "No skill with that id."}
        found = r[0]
    else:
        r = con.run(f"select {_COLS} from kryex.user_skills where user_id = cast(:u as uuid) and lower(name) = lower(:n)",
                    u=uid, n=name)
        found = r[0] if r else None
    if found:
        clash = con.run("""select 1 from kryex.user_skills where user_id = cast(:u as uuid) and lower(name) = lower(:n)
                             and id <> :i""", u=uid, n=name, i=found[0])
        if clash:
            return {"ok": False, "error": f"You already have a skill named '{name}'."}
        r = con.run(f"""update kryex.user_skills
                           set name = :n, trigger = :t, content = :c, enabled = coalesce(:e, enabled), updated_at = now()
                         where id = :i and user_id = cast(:u as uuid)
                     returning {_COLS}""", n=name, t=trigger, c=content, e=enabled, i=found[0], u=uid)
        return {"ok": True, "skill": _own_row(r[0]), "created": False}
    n = con.run("select count(*) from kryex.user_skills where user_id = cast(:u as uuid)", u=uid)[0][0]
    if n >= MAX_SKILLS:
        return {"ok": False, "error": f"You have {MAX_SKILLS} skills already: delete one first."}
    r = con.run(f"""insert into kryex.user_skills (id, user_id, name, trigger, content, enabled)
                    values (:i, cast(:u as uuid), :n, :t, :c, coalesce(:e, true))
                 returning {_COLS}""", i="s_" + secrets.token_hex(6), u=uid, n=name, t=trigger, c=content, e=enabled)
    return {"ok": True, "skill": _own_row(r[0]), "created": True}


def delete(con, uid: str, sid: str) -> bool:
    return bool(con.run("delete from kryex.user_skills where user_id = cast(:u as uuid) and id = :i returning id",
                        u=uid, i=str(sid or "")))


def set_enabled(con, uid: str, sid: str, enabled: bool) -> bool:
    return bool(con.run("""update kryex.user_skills set enabled = :e, updated_at = now()
                            where user_id = cast(:u as uuid) and id = :i returning id""",
                        u=uid, i=str(sid or ""), e=bool(enabled)))


# ── finding one (Kryex Code's search: shared words, else close spellings) ──────────────────────────────────────────
_STOP = {"a", "an", "the", "to", "of", "in", "on", "for", "with", "and", "or", "is", "do", "does", "i", "you", "me",
         "my", "this", "that", "it", "be", "can", "your", "at", "by", "from", "about", "so", "if", "up", "out", "not",
         "some", "thing", "things", "something", "anything", "everything", "stuff", "kind", "sort", "way", "ways",
         "he", "she", "they", "we", "us", "them", "their", "our", "was", "were", "been", "has", "have", "had", "will",
         "would", "could", "should", "may", "might", "must", "also", "just", "very", "more", "most", "much", "many",
         "other", "another", "own", "same", "such", "no", "but", "then", "there", "here", "when", "where", "how",
         "what", "which", "who", "why", "all", "any", "each", "every", "get", "got", "make", "made", "skill", "skills",
         "list", "show", "please"}


def _trigrams(w: str) -> set:
    w = f"  {w} "
    return {w[i:i + 3] for i in range(len(w) - 2)}


def _score(qwords: set, text: str) -> float:
    words = set(re.findall(r"[a-z0-9]+", text.lower()))
    overlap = len(qwords & words)
    if overlap:
        return float(overlap)
    strong = weak = 0
    total = 0.0
    for q in qwords:
        tq = _trigrams(q)
        best = max((len(tq & _trigrams(w)) / len(tq | _trigrams(w)) for w in words), default=0.0)
        if best >= 0.72:
            strong += 1; total += best
        elif best >= 0.50:
            weak += 1; total += best
    return min(total / max(len(qwords), 1), 0.99) if (strong or weak >= 2) else 0.0


def search(con, uid: str, query: str, limit: int = 3) -> list:
    qwords = {w for w in re.findall(r"[a-z0-9]+", str(query or "").lower()) if len(w) >= 3 and w not in _STOP}
    if not qwords:
        return []
    scored = [(_score(qwords, f"{s['name'].replace('-', ' ')} {s['name']} {s.get('trigger', '')}"), s)
              for s in all_skills(con, uid)]
    scored = [x for x in scored if x[0] > 0]
    scored.sort(key=lambda x: -x[0])
    return [s for _, s in scored[:limit]]


def find(con, uid: str, name: str) -> dict | None:
    n = str(name or "").strip().lower()
    return next((s for s in all_skills(con, uid) if s["name"].lower() == n), None)


def _record_use(con, uid: str, skill: dict) -> None:
    try:
        if skill.get("scope") == "global":
            con.run("""update kryex.user_skills set uses = uses + 1, last_used_at = now()
                        where user_id = cast(:u as uuid) and id = :i""", u=uid, i=skill["id"])
        elif skill.get("scope") == "org":
            # the organization sees which of its skills are used (Settings > Skills usage), as from Kryex Code
            con.run("""insert into kryex.org_skill_usage (org_id, skill_id, user_id, how)
                       select s.org_id, s.id, cast(:u as uuid), 'loaded' from kryex.org_skills s
                        where s.id = cast(:s as uuid)
                          and not exists (select 1 from kryex.org_skill_usage x
                                           where x.user_id = cast(:u as uuid) and x.skill_id = s.id and x.how = 'loaded'
                                             and x.used_at > now() - interval '10 minutes')""", u=uid, s=skill["id"])
    except Exception as e:
        log.warning("chat skills: use not recorded (%s)", type(e).__name__)


# ── what the model is told and can do ───────────────────────────────────────────────────────────────────────────────
_SCOPE = {"org": "organization", "kryex": "built into Kryex", "global": "yours"}


def prompt_section(con, uid: str) -> str:
    """A short index of the skills that exist, so a model thinks of them (it still loads one to follow it)."""
    skills = all_skills(con, uid)
    if not skills:
        return ""
    shown = skills[:INDEX_MAX]
    lines = [f"- {s['name']} ({_SCOPE.get(s['scope'], s['scope'])}): {s.get('trigger') or 'no description'}" for s in shown]
    more = len(skills) - len(shown)
    return ("\n\n## Skills\nSaved instructions for kinds of tasks. When a request matches one, call load_skill with its "
            "exact name first and follow it (for Word, Excel, PowerPoint or PDF files, always load the kryex-* skill "
            "before create_document):\n" + "\n".join(lines)
            + (f"\n- ...and {more} more: use search_skills." if more > 0 else "") + "\n")


def _fn(name, description, properties, required):
    return {"type": "function", "function": {"name": name, "description": description,
            "parameters": {"type": "object", "properties": properties, "required": required}}}


TOOL_DEFS = [
    _fn("search_skills",
        "Look up a saved skill by describing the task: your organization's skills, the person's own, and Kryex's "
        "built-in ones (kryex-docx, kryex-xlsx, kryex-pptx, kryex-pdf for making files). Returns matching names with "
        "what each is for; call load_skill with the exact name to use one. Use it proactively when a task sounds like "
        "it may have a skill. Needs a real task -- for 'what skills do I have', call list_skills.",
        {"query": {"type": "string", "description": "What you need to do, in plain words"}}, ["query"]),
    _fn("load_skill",
        "Load one skill's full instructions by its exact name (from the Skills list in your instructions, "
        "search_skills or list_skills, or named by the person) and then follow them.",
        {"name": {"type": "string", "description": "The skill's exact name"}}, ["name"]),
    _fn("list_skills",
        "List every skill available (name, where it's from, what it's for). Use it when the person asks what skills "
        "they have or wants the full picture; takes no query.",
        {}, []),
    _fn("save_skill",
        "Save a reusable skill for the person when they ask you to remember how to do something as a skill (\"save "
        "this as a skill\", \"always do reports this way\"): a short name, one sentence on WHEN it applies, and the "
        "procedure itself written as instructions for your future self. Saving under an existing name of theirs "
        "updates it. Never secrets.",
        {"name": {"type": "string", "description": "Short, specific name, e.g. 'weekly-investor-update'"},
         "trigger": {"type": "string", "description": "One concrete sentence: when this skill applies"},
         "content": {"type": "string", "description": "The procedure / knowledge, as instructions (under 6000 characters)"}},
        ["name", "content"]),
]
NAMES = {t["function"]["name"] for t in TOOL_DEFS}


def run_tool(uid: str, name: str, args: dict) -> tuple[str, bool]:
    """search_skills / load_skill / list_skills / save_skill -> (result text, is_error) -- Kryex Code's own wording."""
    args = args or {}
    with _db() as con:
        if name == "search_skills":
            q = str(args.get("query") or "").strip()
            if not q:
                return "[Bad arguments for search_skills] 'query' is required (non-empty).", True
            hits = search(con, uid, q)
            if not hits:
                return f"[search_skills] No match for {q.lower()!r} among {len(all_skills(con, uid))} skill(s).", False
            return "\n".join([f"[search_skills] Found {len(hits)} match(es) for {q.lower()!r}. Call load_skill with the "
                              "exact name to use one:"]
                             + [f"  - {s['name']}: {s.get('trigger') or '(no trigger description saved)'}" for s in hits]), False
        if name == "load_skill":
            n = str(args.get("name") or "").strip()
            if not n:
                return "[Bad arguments for load_skill] 'name' is required.", True
            s = find(con, uid, n)
            if not s:
                return f"[load_skill] No skill named '{n}' found. Use list_skills to see what exists.", True
            _record_use(con, uid, s)
            return f"[Skill: {s['name']}]\n{s['content']}", False
        if name == "list_skills":
            skills = all_skills(con, uid)
            if not skills:
                return "[list_skills] No skills yet.", False
            lines = [f"[list_skills] {len(skills)} skill(s) available right now:"]
            for s in sorted(skills, key=lambda x: (["org", "global", "kryex"].index(x["scope"]) if x["scope"] in ("org", "global", "kryex") else 9, x["name"].lower())):
                lines.append(f"  - {s['name']} [{_SCOPE.get(s['scope'], s['scope'])}]: "
                             f"{s.get('trigger') or '(no trigger description saved)'}")
            lines.append("Call load_skill with the exact name to see one's full content.")
            return "\n".join(lines), False
        if name == "save_skill":
            r = save(con, uid, args.get("name") or "", args.get("trigger") or "", args.get("content") or "")
            if not r["ok"]:
                return f"[Bad arguments for save_skill] {r['error']}", True
            s = r["skill"]
            return (f"[save_skill] {'Saved new' if r['created'] else 'Updated'} skill '{s['name']}' -- the person can see "
                    "and edit it in Settings > Skills; it's available in every chat."), False
    return f"[Unknown tool] {name}", True


# ── Settings > Skills (Kryex Code's /code/skills/* shapes) ──────────────────────────────────────────────────────────
def settings_list(con, uid: str) -> dict:
    org = org_records(con, uid)
    org_names = {s["name"].lower() for s in org}
    own = [{**s, "shadowed": False, "shadowed_by_org": s["name"].lower() in org_names} for s in own_records(con, uid)]
    taken = org_names | {s["name"].lower() for s in own}
    builtin = [{**b, "shadowed": b["name"].lower() in taken} for b in builtin_records()]
    return {"skills": sorted(org, key=lambda s: s["name"].lower()) + own + builtin}
