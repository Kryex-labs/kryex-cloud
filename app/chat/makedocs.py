"""Making Word, Excel, PowerPoint and PDF files for a chat (the create_document tool) -- no code runs; the model
gives the content and this lays it out:

    .docx / .pdf   from markdown: # headings, paragraphs, **bold** / *italic*, - bullets, 1. numbered items,
                   | tables |, > quotes, --- breaks
    .xlsx          from sheets: [{name, rows: [[...], ...]}] -- the first row is the header (bold), numbers stay numbers
    .pptx          from slides: [{title, bullets: [...], notes}] -- a title slide first when `title` is given
                   (with `subtitle` under it)

Libraries: python-docx, openpyxl, python-pptx, reportlab (requirements.txt). Limits keep one file reasonable.
"""
from __future__ import annotations

import io
import os
import re

MAX_CHARS = 400_000
MAX_ROWS = 20_000
MAX_COLS = 200
MAX_SLIDES = 150
KINDS = {".docx": ("Word document", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
         ".xlsx": ("Excel workbook", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
         ".pptx": ("PowerPoint presentation", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
         ".pdf": ("PDF", "application/pdf")}


class MakeError(Exception):
    pass


def kind_of(path: str) -> str:
    m = re.search(r"(\.[A-Za-z0-9]{1,5})$", str(path or ""))
    return m.group(1).lower() if m else ""


# ── markdown, read simply ───────────────────────────────────────────────────────────────────────────────────────────
def _blocks(md: str) -> list:
    """[(kind, payload)]: ('h', (level, text)) ('p', text) ('ul', [items]) ('ol', [items]) ('table', rows) ('quote', text) ('hr', None)"""
    out, para = [], []
    lines = str(md or "").replace("\r\n", "\n").split("\n")

    def flush():
        if para:
            out.append(("p", " ".join(x.strip() for x in para)))
            para.clear()
    i = 0
    while i < len(lines):
        ln = lines[i]
        s = ln.strip()
        if not s:
            flush(); i += 1; continue
        m = re.match(r"^(#{1,6})\s+(.*)$", s)
        if m:
            flush(); out.append(("h", (len(m.group(1)), m.group(2).strip()))); i += 1; continue
        if re.match(r"^(-{3,}|\*{3,}|_{3,})$", s):
            flush(); out.append(("hr", None)); i += 1; continue
        if s.startswith("|"):
            flush()
            rows = []
            while i < len(lines) and lines[i].strip().startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells if c):
                    rows.append(cells)
                i += 1
            if rows:
                out.append(("table", rows))
            continue
        if re.match(r"^[-*•]\s+", s):
            flush()
            items = []
            while i < len(lines) and re.match(r"^\s*[-*•]\s+", lines[i]):
                items.append(re.sub(r"^\s*[-*•]\s+", "", lines[i]).strip()); i += 1
            out.append(("ul", items)); continue
        if re.match(r"^\d+[.)]\s+", s):
            flush()
            items = []
            while i < len(lines) and re.match(r"^\s*\d+[.)]\s+", lines[i]):
                items.append(re.sub(r"^\s*\d+[.)]\s+", "", lines[i]).strip()); i += 1
            out.append(("ol", items)); continue
        if s.startswith(">"):
            flush(); out.append(("quote", s.lstrip("> ").strip())); i += 1; continue
        para.append(ln); i += 1
    flush()
    return out


def _runs(text: str) -> list:
    """[(text, bold, italic)] from **bold** and *italic*."""
    out = []
    for part in re.split(r"(\*\*[^*]+\*\*|\*[^*]+\*)", str(text or "")):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            out.append((part[2:-2], True, False))
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            out.append((part[1:-1], False, True))
        else:
            out.append((part, False, False))
    return out


def _plain(text: str) -> str:
    return re.sub(r"\*\*([^*]+)\*\*|\*([^*]+)\*", lambda m: m.group(1) or m.group(2), str(text or ""))


# ── Word ────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _docx(title: str, md: str) -> tuple[bytes, str]:
    import docx
    d = docx.Document()
    if title:
        d.add_heading(_plain(title), 0)
    n = 0
    for kind, val in _blocks(md):
        if kind == "h":
            d.add_heading(_plain(val[1]), min(val[0], 4))
        elif kind == "p":
            p = d.add_paragraph()
            for t, b, it in _runs(val):
                r = p.add_run(t); r.bold = b; r.italic = it
        elif kind in ("ul", "ol"):
            for item in val:
                p = d.add_paragraph(style="List Bullet" if kind == "ul" else "List Number")
                for t, b, it in _runs(item):
                    r = p.add_run(t); r.bold = b; r.italic = it
        elif kind == "table":
            cols = max(len(r) for r in val)
            t = d.add_table(rows=len(val), cols=cols)
            t.style = "Table Grid"
            for ri, row in enumerate(val):
                for ci in range(cols):
                    cell = t.cell(ri, ci)
                    cell.text = _plain(row[ci]) if ci < len(row) else ""
                    if ri == 0:
                        for r in cell.paragraphs[0].runs:
                            r.bold = True
        elif kind == "quote":
            p = d.add_paragraph(style="Intense Quote" if "Intense Quote" in [s.name for s in d.styles] else None)
            p.add_run(_plain(val)).italic = True
        elif kind == "hr":
            d.add_page_break()
        n += 1
    b = io.BytesIO()
    d.save(b)
    return b.getvalue(), f"{n} block{'s' if n != 1 else ''}"


# ── PDF ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
# A Unicode font when the machine has one (the image installs fonts-dejavu-core), so ₹, €, accents and Greek/Cyrillic
# print; otherwise reportlab's built-in Helvetica (Latin-1 only).
_FONT_SETS = [("/usr/share/fonts/truetype/dejavu/", "DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans-Oblique.ttf",
               "DejaVuSans-BoldOblique.ttf"),
              ("C:/Windows/Fonts/", "arial.ttf", "arialbd.ttf", "ariali.ttf", "arialbi.ttf")]
_font = None


def _pdf_font() -> str:
    global _font
    if _font is not None:
        return _font
    _font = ""
    try:
        from reportlab.lib.fonts import addMapping
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        for d, regular, bold, italic, both in _FONT_SETS:
            if not os.path.isfile(d + regular):
                continue
            pick = lambda f: d + f if os.path.isfile(d + f) else d + regular          # noqa: E731
            for name, f in (("KxSans", regular), ("KxSans-Bold", bold), ("KxSans-Italic", italic),
                            ("KxSans-BoldItalic", both)):
                pdfmetrics.registerFont(TTFont(name, pick(f)))
            for b, i, name in ((0, 0, "KxSans"), (1, 0, "KxSans-Bold"), (0, 1, "KxSans-Italic"), (1, 1, "KxSans-BoldItalic")):
                addMapping("KxSans", b, i, name)
            _font = "KxSans"
            break
    except Exception:
        _font = ""
    return _font


def _pdf(title: str, md: str) -> tuple[bytes, str]:
    from xml.sax.saxutils import escape
    from reportlab.lib import colors
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.platypus import ListFlowable, ListItem, PageBreak, Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle
    st = getSampleStyleSheet()
    font = _pdf_font()
    if font:
        for s in st.byName.values():
            if hasattr(s, "fontName"):
                s.fontName = font + "-Bold" if "Bold" in str(s.fontName) else font
    width = A4[0] - 112

    def rich(t):
        return "".join((f"<b>{escape(x)}</b>" if b else f"<i>{escape(x)}</i>" if it else escape(x)) for x, b, it in _runs(t))
    story = []
    if title:
        story += [Paragraph(escape(_plain(title)), st["Title"]), Spacer(1, 8)]
    for kind, val in _blocks(md):
        if kind == "h":
            story.append(Paragraph(rich(val[1]), st["Heading%d" % min(max(val[0], 1), 4)]))
        elif kind == "p":
            story.append(Paragraph(rich(val), st["BodyText"]))
        elif kind in ("ul", "ol"):
            story.append(ListFlowable([ListItem(Paragraph(rich(x), st["BodyText"])) for x in val],
                                      bulletType="bullet" if kind == "ul" else "1",
                                      **({"bulletFontName": font} if font else {})))
        elif kind == "table":
            cols = max(len(r) for r in val)
            data = [[Paragraph(rich(r[c]) if c < len(r) else "", st["BodyText"]) for c in range(cols)] for r in val]
            t = Table(data, repeatRows=1, colWidths=[width / cols] * cols)
            t.setStyle(TableStyle([("GRID", (0, 0), (-1, -1), 0.5, colors.grey),
                                   ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#eeeeee")),
                                   ("VALIGN", (0, 0), (-1, -1), "TOP")]))
            story.append(t)
        elif kind == "quote":
            story.append(Paragraph(f"<i>{escape(_plain(val))}</i>", st["BodyText"]))
        elif kind == "hr":
            story.append(PageBreak())
        story.append(Spacer(1, 4))
    b = io.BytesIO()
    doc = SimpleDocTemplate(b, pagesize=A4, title=_plain(title or ""), leftMargin=56, rightMargin=56, topMargin=56, bottomMargin=56)
    doc.build(story or [Paragraph(" ", st["BodyText"])])
    return b.getvalue(), f"{doc.page} page{'s' if doc.page != 1 else ''}"


# ── Excel ───────────────────────────────────────────────────────────────────────────────────────────────────────────
# Formulas (=SUM(B2:B9)) are kept: Excel works them out when the file opens. Ones that reach outside the workbook
# (fetch a web address, run a program, old DDE links) are stored as plain text instead -- the content can come from a
# web page the model read, and a sheet must never send its data anywhere or start anything when opened.
_RISKY_FORMULA = re.compile(r"\b(WEBSERVICE|IMPORT[A-Z]*|RTD|CALL|REGISTER(\.ID)?|EXEC|DDE[A-Z]*|SHELL)\s*\(|\|", re.I)


def _num(v):
    if isinstance(v, (int, float)) or v is None:
        return v
    s = str(v).strip()
    if re.fullmatch(r"-?\d+", s) and len(s) < 16:
        return int(s)
    if re.fullmatch(r"-?\d+\.\d+", s) and len(s) < 20:
        return float(s)
    return s


def _xlsx(title: str, sheets) -> tuple[bytes, str]:
    import openpyxl
    from openpyxl.styles import Font
    from openpyxl.utils import get_column_letter
    if not isinstance(sheets, list) or not sheets:
        raise MakeError("give sheets: [{name, rows: [[...], ...]}]")
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    total = 0
    used = set()
    for i, sh in enumerate(sheets[:50]):
        name = re.sub(r"[\[\]:*?/\\]", " ", str((sh or {}).get("name") or f"Sheet{i + 1}"))[:31] or f"Sheet{i + 1}"
        while name in used:
            name = (name[:28] + f" {i + 1}")[:31]
        used.add(name)
        ws = wb.create_sheet(name)
        rows = (sh or {}).get("rows") or []
        if not isinstance(rows, list):
            raise MakeError("rows must be a list of rows")
        widths = {}
        for r, row in enumerate(rows[:MAX_ROWS]):
            if not isinstance(row, list):
                row = [row]
            for c, v in enumerate(row[:MAX_COLS]):
                val = _num(v)
                if isinstance(val, (dict, list)):
                    val = str(val)
                cell = ws.cell(row=r + 1, column=c + 1, value=val)
                if isinstance(val, str) and val.startswith("=") and _RISKY_FORMULA.search(val):
                    cell.data_type = "s"                   # shown as the text it is, never worked out
                if r == 0:
                    cell.font = Font(bold=True)
                widths[c] = max(widths.get(c, 0), min(60, len(str(v if v is not None else ""))))
        for c, w in widths.items():
            ws.column_dimensions[get_column_letter(c + 1)].width = max(8, w + 2)
        if rows:
            ws.freeze_panes = "A2"
        total += len(rows)
    b = io.BytesIO()
    wb.save(b)
    return b.getvalue(), f"{len(used)} sheet{'s' if len(used) != 1 else ''}, {total} rows"


# ── PowerPoint ──────────────────────────────────────────────────────────────────────────────────────────────────────
def _pptx(title: str, slides, subtitle: str = "") -> tuple[bytes, str]:
    from pptx import Presentation
    if not isinstance(slides, list) or not slides:
        raise MakeError("give slides: [{title, bullets: [...], notes}]")
    pr = Presentation()

    def drop(shape):                                       # an empty placeholder would show "Click to add text"
        el = shape._element
        el.getparent().remove(el)
    if title:
        s = pr.slides.add_slide(pr.slide_layouts[0])
        s.shapes.title.text = _plain(title)
        sub = str(subtitle or "").strip()[:300]
        if sub:
            s.placeholders[1].text = _plain(sub)
        else:
            drop(s.placeholders[1])
    for sl in slides[:MAX_SLIDES]:
        sl = sl if isinstance(sl, dict) else {"title": str(sl)}
        s = pr.slides.add_slide(pr.slide_layouts[1])
        s.shapes.title.text = _plain(sl.get("title") or "")
        raw = sl.get("bullets") or []
        bullets = [str(b) for b in (raw if isinstance(raw, list) else [raw]) if str(b).strip()]
        if not bullets:
            drop(s.placeholders[1])
        else:
            body = s.placeholders[1].text_frame
            body.text = _plain(bullets[0])
            for b in bullets[1:]:
                body.add_paragraph().text = _plain(b)
        if str(sl.get("notes") or "").strip():
            s.notes_slide.notes_text_frame.text = _plain(sl["notes"])
    b = io.BytesIO()
    pr.save(b)
    n = len(pr.slides)
    return b.getvalue(), f"{n} slide{'s' if n != 1 else ''}"


def make(path: str, args: dict) -> tuple[bytes, str, str, str]:
    """-> (bytes, mime, what it is, a short size note). Raises MakeError with a sentence for the model."""
    ext = kind_of(path)
    if ext not in KINDS:
        raise MakeError("the file name must end in .docx, .xlsx, .pptx or .pdf")
    title = str(args.get("title") or "")[:300]
    content = str(args.get("content") or "")
    if len(content) > MAX_CHARS:
        raise MakeError(f"the content is {len(content):,} characters; the limit is {MAX_CHARS:,}. Split it")
    if ext in (".docx", ".pdf") and not content.strip():
        raise MakeError("give the document's content (markdown)")
    try:
        if ext == ".docx":
            data, note = _docx(title, content)
        elif ext == ".pdf":
            data, note = _pdf(title, content)
        elif ext == ".xlsx":
            data, note = _xlsx(title, args.get("sheets"))
        else:
            data, note = _pptx(title, args.get("slides"), str(args.get("subtitle") or ""))
    except MakeError:
        raise
    except Exception as e:
        raise MakeError(f"couldn't lay out that file ({type(e).__name__}); check the content's shape")
    what, mime = KINDS[ext]
    return data, mime, what, note
