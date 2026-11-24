"""Making Word, Excel, PowerPoint and PDF files for a chat (the create_document tool) -- no code runs; the model
gives the content and this lays it out in Kryex's house style (one design system for all four: an ink text colour,
an accent -- Kryex blue unless the person's brand colour is given -- quiet greys, generous spacing):

    .docx / .pdf   from markdown: # headings, paragraphs, **bold** / *italic* / `code` / [links](https://...),
                   - bullets (indent for a sub-point), 1. numbered items, | tables |, > quotes (callouts), ``` code
                   blocks ```, --- a divider, [pagebreak] a new page. A cover block (title, subtitle, accent rule) and
                   a footer with the title and page numbers.
    .xlsx          from sheets: [{name, rows, columns?, totals?, chart?, title?, note?}] -- the first row is the
                   header (styled), numbers stay numbers (₹ $ € £ amounts, 12% percentages, 1,234 thousands and
                   2026-11-25 dates become real values with their format), banded rows, filters, frozen header,
                   optional total row (SUM formulas) and a chart.
    .pptx          16:9 slides drawn in the house style (never "Click to add" placeholders): a title slide when
                   `title` is given, then each slide's layout -- bullets (default), section, two_column, stat, quote,
                   table -- with the deck title and slide number in the footer, and speaker notes.

Libraries: python-docx, openpyxl, python-pptx, reportlab (requirements.txt). Limits keep one file reasonable.
"""
from __future__ import annotations

import io
import os
import re
from datetime import date, datetime

MAX_CHARS = 400_000
MAX_ROWS = 20_000
MAX_COLS = 200
MAX_SLIDES = 150
KINDS = {".docx": ("Word document", "application/vnd.openxmlformats-officedocument.wordprocessingml.document"),
         ".xlsx": ("Excel workbook", "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"),
         ".pptx": ("PowerPoint presentation", "application/vnd.openxmlformats-officedocument.presentationml.presentation"),
         ".pdf": ("PDF", "application/pdf")}

# ── the house style ─────────────────────────────────────────────────────────────────────────────────────────────────
INK = "111827"          # headings, titles
BODY = "1F2937"         # body text
MUTED = "6B7280"        # subtitles, footers, labels
RULE = "E5E7EB"         # table lines, dividers
BAND = "F8FAFC"         # every other table row
SOFT = "F3F4F6"         # code and quote backgrounds
NIGHT = "0F172A"        # the title slide
ACCENT = "2F5BD4"       # Kryex blue
FONT = "Calibri"
MONO = "Consolas"


class MakeError(Exception):
    pass


def kind_of(path: str) -> str:
    m = re.search(r"(\.[A-Za-z0-9]{1,5})$", str(path or ""))
    return m.group(1).lower() if m else ""


def _accent(v) -> str:
    s = str(v or "").strip().lstrip("#")
    return s.upper() if re.fullmatch(r"[0-9A-Fa-f]{6}", s) else ACCENT


def _tint(hex6: str, amount: float) -> str:
    """hex6 mixed toward white by `amount` (0..1)."""
    r, g, b = (int(hex6[i:i + 2], 16) for i in (0, 2, 4))
    return "".join(f"{int(c + (255 - c) * amount):02X}" for c in (r, g, b))


# ── markdown, read simply ───────────────────────────────────────────────────────────────────────────────────────────
_PAGEBREAK = re.compile(r"^(\[pagebreak\]|\\pagebreak|<!--\s*pagebreak\s*-->)$", re.I)


def _blocks(md: str) -> list:
    """[(kind, payload)]: ('h', (level, text)) ('p', text) ('ul'/'ol', [(level, text)]) ('table', rows) ('quote', text)
    ('code', text) ('hr', None) ('pagebreak', None)"""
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
        if s.startswith("```"):
            flush()
            i += 1
            code = []
            while i < len(lines) and not lines[i].strip().startswith("```"):
                code.append(lines[i]); i += 1
            i += 1
            out.append(("code", "\n".join(code)))
            continue
        if _PAGEBREAK.match(s):
            flush(); out.append(("pagebreak", None)); i += 1; continue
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
        for kind, pat in (("ul", r"^(\s*)[-*•]\s+"), ("ol", r"^(\s*)\d+[.)]\s+")):
            if re.match(pat, ln):
                flush()
                items = []
                while i < len(lines) and re.match(r"^\s*([-*•]|\d+[.)])\s+", lines[i]):
                    lead = len(re.match(r"^(\s*)", lines[i]).group(1).replace("\t", "    "))
                    items.append((1 if lead >= 2 else 0, re.sub(r"^\s*([-*•]|\d+[.)])\s+", "", lines[i]).strip()))
                    i += 1
                out.append((kind, items))
                break
        else:
            if s.startswith(">"):
                flush()
                q = []
                while i < len(lines) and lines[i].strip().startswith(">"):
                    q.append(lines[i].strip().lstrip(">").strip()); i += 1
                out.append(("quote", " ".join(x for x in q if x)))
                continue
            para.append(ln); i += 1
            continue
        continue
    flush()
    return out


_INLINE = re.compile(r"(\*\*[^*]+\*\*|\*[^*\s][^*]*\*|`[^`]+`|\[[^\]]+\]\((?:https?://|mailto:)[^)\s]+\))")


def _runs(text: str) -> list:
    """[(text, bold, italic, code, url)] from **bold**, *italic*, `code` and [text](https://...)."""
    out = []
    for part in _INLINE.split(str(text or "")):
        if not part:
            continue
        if part.startswith("**") and part.endswith("**") and len(part) > 4:
            out.append((part[2:-2], True, False, False, ""))
        elif part.startswith("`") and part.endswith("`") and len(part) > 2:
            out.append((part[1:-1], False, False, True, ""))
        elif part.startswith("[") and "](" in part and part.endswith(")"):
            label, url = part[1:-1].split("](", 1)
            out.append((label, False, False, False, url))
        elif part.startswith("*") and part.endswith("*") and len(part) > 2:
            out.append((part[1:-1], False, True, False, ""))
        else:
            out.append((part, False, False, False, ""))
    return out


def _plain(text: str) -> str:
    return "".join(t for t, *_ in _runs(text))


# ── Word ────────────────────────────────────────────────────────────────────────────────────────────────────────────
def _docx(title: str, md: str, subtitle: str = "", accent: str = ACCENT) -> tuple[bytes, str]:
    import docx
    from docx.enum.table import WD_TABLE_ALIGNMENT
    from docx.enum.text import WD_BREAK, WD_TAB_ALIGNMENT
    from docx.opc.constants import RELATIONSHIP_TYPE as RT
    from docx.oxml import OxmlElement
    from docx.oxml.ns import qn
    from docx.shared import Mm, Pt, RGBColor

    d = docx.Document()
    sec = d.sections[0]
    sec.page_width, sec.page_height = Mm(210), Mm(297)
    for side in ("left_margin", "right_margin"):
        setattr(sec, side, Mm(22))
    sec.top_margin, sec.bottom_margin = Mm(22), Mm(20)
    text_w = sec.page_width - sec.left_margin - sec.right_margin
    rgb = lambda h: RGBColor.from_string(h)                                    # noqa: E731

    def style_font(st, size, color, bold=False, italic=False):
        st.font.name = FONT
        st.font.size = Pt(size)
        st.font.bold = bold
        st.font.italic = italic
        st.font.color.rgb = rgb(color)
        rpr = st.element.get_or_add_rPr()
        fonts = rpr.find(qn("w:rFonts"))
        if fonts is None:
            fonts = OxmlElement("w:rFonts"); rpr.insert(0, fonts)
        for a in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
            fonts.set(qn(a), FONT)
        for a in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            if fonts.get(qn(a)) is not None:
                del fonts.attrib[qn(a)]
        col = rpr.find(qn("w:color"))
        if col is not None:
            for a in ("w:themeColor", "w:themeShade", "w:themeTint"):
                if col.get(qn(a)) is not None:
                    del col.attrib[qn(a)]

    normal = d.styles["Normal"]
    style_font(normal, 11, BODY)
    normal.paragraph_format.space_after = Pt(6)
    normal.paragraph_format.line_spacing = 1.2
    for lvl, size, color, before in ((1, 16, INK, 16), (2, 13, accent, 12), (3, 11.5, INK, 10), (4, 11, MUTED, 8)):
        st = d.styles[f"Heading {lvl}"]
        style_font(st, size, color, bold=True)
        st.paragraph_format.space_before = Pt(before)
        st.paragraph_format.space_after = Pt(4)
        st.paragraph_format.keep_with_next = True
    for name in ("List Bullet", "List Number", "List Bullet 2", "List Number 2"):
        if name in [s.name for s in d.styles]:
            style_font(d.styles[name], 11, BODY)
            d.styles[name].paragraph_format.space_after = Pt(3)

    AFTER_PBDR = ("w:shd", "w:tabs", "w:suppressAutoHyphens", "w:kinsoku", "w:wordWrap", "w:overflowPunct",
                  "w:topLinePunct", "w:autoSpaceDE", "w:autoSpaceDN", "w:bidi", "w:adjustRightInd", "w:snapToGrid",
                  "w:spacing", "w:ind", "w:contextualSpacing", "w:mirrorIndents", "w:suppressOverlap", "w:jc",
                  "w:textDirection", "w:textAlignment", "w:textboxTightWrap", "w:outlineLvl", "w:divId", "w:cnfStyle",
                  "w:rPr", "w:sectPr", "w:pPrChange")

    def border(p, edge, color, size_eighths, space=1):
        ppr = p._p.get_or_add_pPr()
        bdr = ppr.find(qn("w:pBdr"))
        if bdr is None:
            bdr = OxmlElement("w:pBdr"); ppr.insert_element_before(bdr, *AFTER_PBDR)
        el = OxmlElement(f"w:{edge}")
        el.set(qn("w:val"), "single"); el.set(qn("w:sz"), str(size_eighths)); el.set(qn("w:space"), str(space))
        el.set(qn("w:color"), color)
        bdr.append(el)

    def shade(el_pr, fill):
        shd = OxmlElement("w:shd")
        shd.set(qn("w:val"), "clear"); shd.set(qn("w:color"), "auto"); shd.set(qn("w:fill"), fill)
        if el_pr.tag == qn("w:pPr"):
            el_pr.insert_element_before(shd, *AFTER_PBDR[1:])
        else:                                              # a cell: after tcW / gridSpan / vMerge / tcBorders
            el_pr.insert_element_before(shd, "w:noWrap", "w:tcMar", "w:textDirection", "w:tcFitText", "w:vAlign",
                                        "w:hideMark")

    def hyperlink(p, text, url, bold=False, italic=False):
        rid = p.part.relate_to(url, RT.HYPERLINK, is_external=True)
        h = OxmlElement("w:hyperlink"); h.set(qn("r:id"), rid)
        r = OxmlElement("w:r"); rpr = OxmlElement("w:rPr")
        if bold:
            rpr.append(OxmlElement("w:b"))
        if italic:
            rpr.append(OxmlElement("w:i"))
        c = OxmlElement("w:color"); c.set(qn("w:val"), accent); rpr.append(c)
        u = OxmlElement("w:u"); u.set(qn("w:val"), "single"); rpr.append(u)
        r.append(rpr)
        t = OxmlElement("w:t"); t.text = text; t.set(qn("xml:space"), "preserve"); r.append(t)
        h.append(r); p._p.append(h)

    def fill_runs(p, text, color=None, size=None, force_bold=False, italic_all=False):
        for t, b, it, code, url in _runs(text):
            if url:
                hyperlink(p, t, url, bold=b or force_bold, italic=it or italic_all)
                continue
            r = p.add_run(t)
            r.bold = b or force_bold or None
            r.italic = it or italic_all or None
            if code:
                r.font.name = MONO
                r.font.size = Pt(10)
            elif size:
                r.font.size = Pt(size)
            if color:
                r.font.color.rgb = rgb(color)

    # cover: title, subtitle, a short accent rule
    if title:
        p = d.add_paragraph()
        p.paragraph_format.space_after = Pt(2)
        r = p.add_run(_plain(title)); r.bold = True; r.font.size = Pt(26); r.font.color.rgb = rgb(INK)
        if subtitle:
            p = d.add_paragraph()
            p.paragraph_format.space_after = Pt(2)
            r = p.add_run(_plain(subtitle)); r.font.size = Pt(13); r.font.color.rgb = rgb(MUTED)
        rule = d.add_paragraph()
        rule.paragraph_format.space_after = Pt(14)
        border(rule, "bottom", accent, 18, 4)
        rule.paragraph_format.right_indent = text_w - Mm(28)

    n = 0
    for kind, val in _blocks(md):
        if kind == "h":
            p = d.add_paragraph(style=f"Heading {min(val[0], 4)}")
            fill_runs(p, val[1])
        elif kind == "p":
            fill_runs(d.add_paragraph(), val)
        elif kind in ("ul", "ol"):
            for lvl, item in val:
                base = "List Bullet" if kind == "ul" else "List Number"
                name = base + (" 2" if lvl else "")
                p = d.add_paragraph(style=name if name in [s.name for s in d.styles] else base)
                fill_runs(p, item)
        elif kind == "table":
            cols = max(len(r) for r in val)
            t = d.add_table(rows=len(val), cols=cols)
            t.alignment = WD_TABLE_ALIGNMENT.LEFT
            tpr = t._tbl.tblPr
            borders = OxmlElement("w:tblBorders")
            for edge in ("top", "left", "bottom", "right", "insideH", "insideV"):
                el = OxmlElement(f"w:{edge}")
                el.set(qn("w:val"), "single" if edge in ("top", "bottom", "insideH") else "nil")
                el.set(qn("w:sz"), "4"); el.set(qn("w:space"), "0"); el.set(qn("w:color"), RULE)
                borders.append(el)
            mar = OxmlElement("w:tblCellMar")
            for edge, w in (("top", 60), ("left", 100), ("bottom", 60), ("right", 100)):
                el = OxmlElement(f"w:{edge}"); el.set(qn("w:w"), str(w)); el.set(qn("w:type"), "dxa"); mar.append(el)
            tpr.insert_element_before(borders, "w:shd", "w:tblLayout", "w:tblCellMar", "w:tblLook", "w:tblCaption",
                                      "w:tblDescription", "w:tblPrChange")
            tpr.insert_element_before(mar, "w:tblLook", "w:tblCaption", "w:tblDescription", "w:tblPrChange")
            for ri, row in enumerate(val):
                for ci in range(cols):
                    cell = t.cell(ri, ci)
                    cell.text = ""
                    para = cell.paragraphs[0]
                    para.paragraph_format.space_after = Pt(0)
                    txt = row[ci] if ci < len(row) else ""
                    if ri == 0:
                        shade(cell._tc.get_or_add_tcPr(), accent)
                        fill_runs(para, txt, color="FFFFFF", size=10.5, force_bold=True)
                    else:
                        if ri % 2 == 0:
                            shade(cell._tc.get_or_add_tcPr(), BAND)
                        fill_runs(para, txt, size=10.5)
            d.add_paragraph().paragraph_format.space_after = Pt(2)
        elif kind == "quote":
            p = d.add_paragraph()
            p.paragraph_format.left_indent = Mm(4)
            p.paragraph_format.space_before = Pt(4)
            p.paragraph_format.space_after = Pt(8)
            border(p, "left", accent, 24, 8)
            shade(p._p.get_or_add_pPr(), SOFT)
            fill_runs(p, val, color="374151", italic_all=True)
        elif kind == "code":
            for li, line in enumerate(val.split("\n") or [""]):
                p = d.add_paragraph()
                p.paragraph_format.space_after = Pt(0 if li < len(val.split("\n")) - 1 else 8)
                p.paragraph_format.line_spacing = 1.0
                shade(p._p.get_or_add_pPr(), SOFT)
                r = p.add_run(line or " "); r.font.name = MONO; r.font.size = Pt(9.5); r.font.color.rgb = rgb(BODY)
        elif kind == "hr":
            p = d.add_paragraph()
            p.paragraph_format.space_after = Pt(8)
            border(p, "bottom", RULE, 6, 1)
        elif kind == "pagebreak":
            d.add_paragraph().add_run().add_break(WD_BREAK.PAGE)
        n += 1

    # footer: the title on the left, the page number on the right
    fp = sec.footer.paragraphs[0]
    fp.style = d.styles["Normal"]
    fp.paragraph_format.space_after = Pt(0)
    fp.paragraph_format.tab_stops.add_tab_stop(text_w, WD_TAB_ALIGNMENT.RIGHT)
    border(fp, "top", RULE, 4, 6)
    r = fp.add_run((_plain(title)[:80] if title else "") + "\t"); r.font.size = Pt(8.5); r.font.color.rgb = rgb(MUTED)
    r = fp.add_run(); r.font.size = Pt(8.5); r.font.color.rgb = rgb(MUTED)
    for tag, text in (("begin", None), ("instr", "PAGE"), ("separate", None), ("text", "1"), ("end", None)):
        if tag == "instr":
            el = OxmlElement("w:instrText"); el.set(qn("xml:space"), "preserve"); el.text = text
        elif tag == "text":
            el = OxmlElement("w:t"); el.text = text
        else:
            el = OxmlElement("w:fldChar"); el.set(qn("w:fldCharType"), tag)
        r._r.append(el)
    if title:
        d.core_properties.title = _plain(title)[:200]
    b = io.BytesIO()
    d.save(b)
    return b.getvalue(), f"{n} block{'s' if n != 1 else ''}"


# ── PDF ─────────────────────────────────────────────────────────────────────────────────────────────────────────────
# A Unicode font when the machine has one (the image installs fonts-dejavu-core), so ₹, €, accents and Greek/Cyrillic
# print; otherwise reportlab's built-in Helvetica (Latin-1 only).
_FONT_SETS = [("/usr/share/fonts/truetype/dejavu/", "DejaVuSans.ttf", "DejaVuSans-Bold.ttf", "DejaVuSans-Oblique.ttf",
               "DejaVuSans-BoldOblique.ttf"),
              ("C:/Windows/Fonts/", "arial.ttf", "arialbd.ttf", "ariali.ttf", "arialbi.ttf")]
_MONO_SETS = [("/usr/share/fonts/truetype/dejavu/", "DejaVuSansMono.ttf"), ("C:/Windows/Fonts/", "consola.ttf")]
_font = None
_mono = None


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


def _pdf_mono() -> str:
    global _mono
    if _mono is not None:
        return _mono
    _mono = "Courier"
    try:
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.ttfonts import TTFont
        for d, f in _MONO_SETS:
            if os.path.isfile(d + f):
                pdfmetrics.registerFont(TTFont("KxMono", d + f))
                _mono = "KxMono"
                break
    except Exception:
        _mono = "Courier"
    return _mono


def _pdf(title: str, md: str, subtitle: str = "", accent: str = ACCENT) -> tuple[bytes, str]:
    from xml.sax.saxutils import escape
    from reportlab.lib import colors
    from reportlab.lib.enums import TA_LEFT
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.platypus import (HRFlowable, KeepTogether, ListFlowable, ListItem, PageBreak, Paragraph, Preformatted,
                                    SimpleDocTemplate, Spacer, Table, TableStyle)
    font = _pdf_font() or "Helvetica"
    bold = font + "-Bold" if font != "Helvetica" else "Helvetica-Bold"
    mono = _pdf_mono()
    C = lambda h: colors.HexColor("#" + h)                                        # noqa: E731
    S = {
        "title": ParagraphStyle("t", fontName=bold, fontSize=24, leading=29, textColor=C(INK), spaceAfter=2),
        "subtitle": ParagraphStyle("s", fontName=font, fontSize=12.5, leading=17, textColor=C(MUTED), spaceAfter=4),
        "h1": ParagraphStyle("h1", fontName=bold, fontSize=15, leading=19, textColor=C(INK), spaceBefore=14, spaceAfter=5),
        "h2": ParagraphStyle("h2", fontName=bold, fontSize=12.5, leading=16, textColor=C(accent), spaceBefore=11, spaceAfter=4),
        "h3": ParagraphStyle("h3", fontName=bold, fontSize=11, leading=14.5, textColor=C(INK), spaceBefore=9, spaceAfter=3),
        "h4": ParagraphStyle("h4", fontName=bold, fontSize=10.5, leading=14, textColor=C(MUTED), spaceBefore=8, spaceAfter=2),
        "body": ParagraphStyle("b", fontName=font, fontSize=10.5, leading=15.5, textColor=C(BODY), spaceAfter=5, alignment=TA_LEFT),
        "cell": ParagraphStyle("c", fontName=font, fontSize=9.5, leading=13, textColor=C(BODY)),
        "head": ParagraphStyle("hd", fontName=bold, fontSize=9.5, leading=13, textColor=colors.white),
        "quote": ParagraphStyle("q", fontName=font, fontSize=10.5, leading=15.5, textColor=C("374151")),
        "code": ParagraphStyle("code", fontName=mono, fontSize=8.8, leading=12, textColor=C(BODY)),
    }

    def rich(t, italic_all=False):
        out = []
        for x, b, it, code, url in _runs(t):
            s = escape(x)
            if code:
                s = f'<font face="{mono}" size="9">{s}</font>'
            if url:
                s = f'<a href="{escape(url)}" color="#{accent}"><u>{s}</u></a>'
            if b:
                s = f"<b>{s}</b>"
            if it or italic_all:
                s = f"<i>{s}</i>"
            out.append(s)
        return "".join(out)
    width = A4[0] - 2 * 62
    story = []
    if title:
        story += [Paragraph(escape(_plain(title)), S["title"])]
        if subtitle:
            story.append(Paragraph(escape(_plain(subtitle)), S["subtitle"]))
        story += [Spacer(1, 6), HRFlowable(width=72, thickness=3, color=C(accent), hAlign="LEFT", spaceAfter=16)]
    n = 0
    for kind, val in _blocks(md):
        if kind == "h":
            story.append(Paragraph(rich(val[1]), S["h%d" % min(max(val[0], 1), 4)]))
        elif kind == "p":
            story.append(Paragraph(rich(val), S["body"]))
        elif kind in ("ul", "ol"):
            entries = []                                   # (paragraph, [sub-point texts])
            for lvl, x in val:
                if lvl and entries:
                    entries[-1][1].append(x)
                else:
                    entries.append((Paragraph(rich(x), S["body"]), []))
            lis = []
            for para, subs in entries:
                if subs:
                    inner = ListFlowable([ListItem(Paragraph(rich(t), S["body"])) for t in subs], bulletType="bullet",
                                         start="–", bulletColor=C(MUTED), bulletFontName=font, leftIndent=14)
                    lis.append(ListItem([para, inner]))
                else:
                    lis.append(ListItem(para))
            opts = {"bulletType": "bullet", "start": "•"} if kind == "ul" else {"bulletType": "1"}
            story.append(ListFlowable(lis, bulletColor=C(accent), bulletFontName=bold if kind == "ol" else font,
                                      leftIndent=16, **opts))
        elif kind == "table":
            cols = max(len(r) for r in val)
            lens = [max(len(_plain(r[c])) if c < len(r) else 0 for r in val) for c in range(cols)]
            weights = [min(max(l, 4), 40) for l in lens]
            col_w = [width * w / sum(weights) for w in weights]
            data = [[Paragraph(rich(r[c]) if c < len(r) else "", S["head"] if ri == 0 else S["cell"]) for c in range(cols)]
                    for ri, r in enumerate(val)]
            t = Table(data, repeatRows=1, colWidths=col_w, hAlign="LEFT")
            ts = [("BACKGROUND", (0, 0), (-1, 0), C(accent)), ("VALIGN", (0, 0), (-1, -1), "TOP"),
                  ("LINEBELOW", (0, 1), (-1, -1), 0.5, C(RULE)), ("TOPPADDING", (0, 0), (-1, -1), 5),
                  ("BOTTOMPADDING", (0, 0), (-1, -1), 5), ("LEFTPADDING", (0, 0), (-1, -1), 7),
                  ("RIGHTPADDING", (0, 0), (-1, -1), 7)]
            ts += [("BACKGROUND", (0, ri), (-1, ri), C(BAND)) for ri in range(2, len(val), 2)]
            t.setStyle(TableStyle(ts))
            story += [t, Spacer(1, 8)]
        elif kind == "quote":
            q = Table([[Paragraph(rich(val, italic_all=True), S["quote"])]], colWidths=[width], hAlign="LEFT")
            q.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), C(SOFT)), ("LINEBEFORE", (0, 0), (0, -1), 3, C(accent)),
                                   ("LEFTPADDING", (0, 0), (-1, -1), 12), ("RIGHTPADDING", (0, 0), (-1, -1), 10),
                                   ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
            story += [Spacer(1, 2), q, Spacer(1, 8)]
        elif kind == "code":
            c = Table([[Preformatted(val or " ", S["code"])]], colWidths=[width], hAlign="LEFT")
            c.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), C(SOFT)), ("LEFTPADDING", (0, 0), (-1, -1), 10),
                                   ("TOPPADDING", (0, 0), (-1, -1), 8), ("BOTTOMPADDING", (0, 0), (-1, -1), 8)]))
            story += [c, Spacer(1, 8)]
        elif kind == "hr":
            story.append(HRFlowable(width="100%", thickness=0.6, color=C(RULE), spaceBefore=6, spaceAfter=10))
        elif kind == "pagebreak":
            story.append(PageBreak())
        n += 1

    foot_title = _plain(title)[:90] if title else ""

    def footer(canvas, doc):
        canvas.saveState()
        canvas.setStrokeColor(C(RULE)); canvas.setLineWidth(0.5)
        canvas.line(62, 40, A4[0] - 62, 40)
        canvas.setFont(font, 8.5); canvas.setFillColor(C(MUTED))
        if foot_title:
            canvas.drawString(62, 28, foot_title)
        canvas.drawRightString(A4[0] - 62, 28, f"{doc.page}")
        canvas.restoreState()
    b = io.BytesIO()
    doc = SimpleDocTemplate(b, pagesize=A4, title=_plain(title or ""), leftMargin=62, rightMargin=62, topMargin=60,
                            bottomMargin=62)
    doc.build(story or [Paragraph(" ", S["body"])], onFirstPage=footer, onLaterPages=footer)
    return b.getvalue(), f"{doc.page} page{'s' if doc.page != 1 else ''}"


# ── Excel ───────────────────────────────────────────────────────────────────────────────────────────────────────────
# Formulas (=SUM(B2:B9)) are kept: Excel works them out when the file opens. Ones that reach outside the workbook
# (fetch a web address, run a program, old DDE links) are stored as plain text instead -- the content can come from a
# web page the model read, and a sheet must never send its data anywhere or start anything when opened.
_RISKY_FORMULA = re.compile(r"\b(WEBSERVICE|IMPORT[A-Z]*|RTD|CALL|REGISTER(\.ID)?|EXEC|DDE[A-Z]*|SHELL)\s*\(|\|", re.I)
_MONEY = re.compile(r"^(?P<neg>-)?(?P<sym>[₹$€£¥])\s?(?P<num>\d{1,3}(?:,\d{2,3})*(?:\.\d+)?|\d+(?:\.\d+)?)$|"
                    r"^(?P<neg2>-)?(?P<num2>\d{1,3}(?:,\d{2,3})*(?:\.\d+)?|\d+(?:\.\d+)?)\s?(?P<sym2>[₹$€£¥])$")
_FORMATS = {"integer": "#,##0", "number": "#,##0.00", "percent": "0.0%", "date": "d mmm yyyy", "text": "@"}


def _money_fmt(sym: str, decimals: bool) -> str:
    return f'"{sym}"#,##0{".00" if decimals else ""};-"{sym}"#,##0{".00" if decimals else ""}'


def _cell(v):
    """(value, number_format or None): numbers stay numbers, and an amount / percentage / date written as text
    becomes the real value with its format."""
    if isinstance(v, bool) or v is None:
        return v, None
    if isinstance(v, (int, float)):
        return v, None
    s = str(v).strip()
    if not s or s.startswith("="):
        return s, None
    if re.fullmatch(r"-?\d+", s) and len(s.lstrip("-")) < 16 and not re.fullmatch(r"-?0\d+", s):
        return int(s), None
    if re.fullmatch(r"-?\d+\.\d+", s) and len(s) < 20:
        return float(s), None
    if re.fullmatch(r"-?\d{1,3}(?:,\d{2,3})+(?:\.\d+)?", s):
        num = s.replace(",", "")
        return (float(num), "#,##0.00") if "." in num else (int(num), "#,##0")
    m = re.fullmatch(r"(-?\d+(?:\.\d+)?)\s?%", s)
    if m:
        dec = len(m.group(1).split(".")[1]) if "." in m.group(1) else 0
        return float(m.group(1)) / 100, "0" + ("." + "0" * min(dec, 3) if dec else "") + "%"
    m = _MONEY.fullmatch(s)
    if m:
        num = (m.group("num") or m.group("num2")).replace(",", "")
        sym = m.group("sym") or m.group("sym2")
        neg = bool(m.group("neg") or m.group("neg2"))
        val = float(num) if "." in num else int(num)
        return (-val if neg else val), _money_fmt(sym, "." in num)
    m = re.fullmatch(r"(\d{4})-(\d{2})-(\d{2})", s)
    if m:
        try:
            return date(int(m.group(1)), int(m.group(2)), int(m.group(3))), _FORMATS["date"]
        except ValueError:
            return s, None
    return s, None


def _xlsx(title: str, sheets, accent: str = ACCENT) -> tuple[bytes, str]:
    import openpyxl
    from openpyxl.chart import BarChart, LineChart, PieChart, Reference
    from openpyxl.styles import Alignment, Border, Font, PatternFill, Side
    from openpyxl.utils import get_column_letter
    if not isinstance(sheets, list) or not sheets:
        raise MakeError("give sheets: [{name, rows: [[...], ...]}]")
    wb = openpyxl.Workbook()
    wb.remove(wb.active)
    total = 0
    used = set()
    head_font = Font(name=FONT, bold=True, color="FFFFFF", size=11)
    head_fill = PatternFill("solid", fgColor=accent)
    band_fill = PatternFill("solid", fgColor=BAND)
    body_font = Font(name=FONT, color=BODY, size=11)
    line = Side(style="thin", color=RULE)
    for i, sh in enumerate(sheets[:50]):
        sh = sh if isinstance(sh, dict) else {}
        name = re.sub(r"[\[\]:*?/\\]", " ", str(sh.get("name") or f"Sheet{i + 1}"))[:31].strip() or f"Sheet{i + 1}"
        while name in used:
            name = (name[:28] + f" {i + 1}")[:31]
        used.add(name)
        ws = wb.create_sheet(name)
        ws.sheet_view.showGridLines = False
        if i == 0:
            ws.sheet_properties.tabColor = accent
        rows = sh.get("rows") or []
        if not isinstance(rows, list):
            raise MakeError("rows must be a list of rows")
        rows = [r if isinstance(r, list) else [r] for r in rows[:MAX_ROWS]]
        top = 1
        if str(sh.get("title") or "").strip():
            ws.cell(row=1, column=1, value=_plain(sh["title"])[:200]).font = Font(name=FONT, bold=True, size=15, color=INK)
            ws.row_dimensions[1].height = 24
            if str(sh.get("note") or "").strip():
                ws.cell(row=2, column=1, value=_plain(sh["note"])[:400]).font = Font(name=FONT, size=10.5, color=MUTED)
            top = 4
        specs = sh.get("columns") if isinstance(sh.get("columns"), list) else []
        ncols = min(max((len(r) for r in rows), default=0), MAX_COLS)
        widths, numeric = {}, {}
        for r, row in enumerate(rows):
            excel_row = top + r
            for c in range(ncols):
                v = row[c] if c < len(row) else None
                val, fmt = _cell(v)
                if isinstance(val, (dict, list)):
                    val = str(val)
                cell = ws.cell(row=excel_row, column=c + 1, value=val)
                if isinstance(val, str) and val.startswith("=") and _RISKY_FORMULA.search(val):
                    cell.data_type = "s"                   # shown as the text it is, never worked out
                spec = specs[c] if c < len(specs) and isinstance(specs[c], dict) else {}
                if r == 0:
                    cell.font, cell.fill = head_font, head_fill
                    cell.alignment = Alignment(vertical="center", wrap_text=True)
                    cell.border = Border(bottom=line)
                else:
                    cell.font = body_font
                    cell.border = Border(bottom=line)
                    if r % 2 == 0:
                        cell.fill = band_fill
                    want = str(spec.get("format") or "").lower()
                    is_formula = isinstance(val, str) and val.startswith("=") and cell.data_type == "f"
                    if want in ("currency", "money") and (isinstance(val, (int, float)) or is_formula):
                        cell.number_format = _money_fmt(str(spec.get("currency") or "₹")[:3], True)
                    elif want in _FORMATS and want != "text" and (isinstance(val, (int, float, date)) or is_formula):
                        cell.number_format = _FORMATS[want]
                    elif fmt:
                        cell.number_format = fmt
                    if isinstance(val, (int, float)) or (isinstance(val, str) and val.startswith("=") and cell.data_type == "f"):
                        numeric[c] = numeric.get(c, 0) + 1
                        cell.alignment = Alignment(horizontal="right")
                    elif isinstance(val, str) and len(val) > 48:
                        cell.alignment = Alignment(wrap_text=True, vertical="top")
                shown = v if v is not None else ""
                widths[c] = max(widths.get(c, 0), min(48, len(str(shown)) + (2 if r == 0 else 0)))
        for c in range(ncols):
            spec = specs[c] if c < len(specs) and isinstance(specs[c], dict) else {}
            w = spec.get("width") if isinstance(spec.get("width"), (int, float)) else None
            ws.column_dimensions[get_column_letter(c + 1)].width = max(9, min(60, (w or widths.get(c, 8) + 3)))
        last = top + len(rows) - 1
        if rows:
            ws.row_dimensions[top].height = 22
            ws.freeze_panes = ws.cell(row=top + 1, column=1)
            if len(rows) > 1 and ncols:
                ws.auto_filter.ref = f"A{top}:{get_column_letter(ncols)}{last}"
        if sh.get("totals") and len(rows) > 1:
            tr = last + 1
            ws.cell(row=tr, column=1, value="Total").font = Font(name=FONT, bold=True, color=INK)
            for c in range(1, ncols):
                if numeric.get(c):
                    col = get_column_letter(c + 1)
                    cell = ws.cell(row=tr, column=c + 1, value=f"=SUM({col}{top + 1}:{col}{last})")
                    cell.font = Font(name=FONT, bold=True, color=INK)
                    cell.number_format = ws.cell(row=last, column=c + 1).number_format
                    cell.alignment = Alignment(horizontal="right")
            for c in range(ncols):
                ws.cell(row=tr, column=c + 1).border = Border(top=Side(style="medium", color=INK))
        ch = sh.get("chart") if isinstance(sh.get("chart"), dict) else None
        if ch and len(rows) > 1 and ncols > 1:
            kind = str(ch.get("type") or "bar").lower()
            x = int(ch.get("x") or 0) if str(ch.get("x") or "0").isdigit() else 0
            ys = [int(y) for y in (ch.get("y") or [c for c in range(ncols) if numeric.get(c) and c != x])
                  if str(y).isdigit() and 0 <= int(y) < ncols and int(y) != x][:6]
            if ys:
                chart = PieChart() if kind == "pie" else LineChart() if kind == "line" else BarChart()
                if kind in ("bar", "column"):
                    chart.type = "bar" if kind == "bar" and ch.get("horizontal") else "col"
                chart.title = _plain(ch.get("title") or "")[:120] or None
                chart.height, chart.width = 8.5, 17
                if kind != "pie":
                    chart.varyColors = False
                    chart.x_axis.delete = False
                    chart.y_axis.delete = False
                    from openpyxl.chart.shapes import GraphicalProperties
                    from openpyxl.drawing.line import LineProperties
                    if chart.y_axis.majorGridlines is not None:
                        chart.y_axis.majorGridlines.spPr = GraphicalProperties(ln=LineProperties(solidFill=RULE))
                cats = Reference(ws, min_col=x + 1, min_row=top + 1, max_row=last)
                for y in (ys[:1] if kind == "pie" else ys):
                    chart.add_data(Reference(ws, min_col=y + 1, min_row=top, max_row=last), titles_from_data=True)
                chart.set_categories(cats)
                palette = [accent, "0EA5E9", "10B981", "F59E0B", "8B5CF6", "EF4444"]
                if kind != "pie":
                    for si, s in enumerate(chart.series):
                        s.graphicalProperties.solidFill = palette[si % len(palette)]
                        s.graphicalProperties.line.solidFill = palette[si % len(palette)]
                if kind != "pie" and len(chart.series) == 1:
                    chart.legend = None
                ws.add_chart(chart, f"A{last + (4 if sh.get('totals') else 3)}")
        ws.page_setup.orientation = "landscape" if ncols > 6 else "portrait"
        ws.page_setup.fitToWidth, ws.page_setup.fitToHeight = 1, 0
        from openpyxl.worksheet.properties import PageSetupProperties
        ws.sheet_properties.pageSetUpPr = PageSetupProperties(fitToPage=True)
        total += len(rows)
    b = io.BytesIO()
    wb.save(b)
    return b.getvalue(), f"{len(used)} sheet{'s' if len(used) != 1 else ''}, {total} rows"


# ── PowerPoint ──────────────────────────────────────────────────────────────────────────────────────────────────────
def _pptx(title: str, slides, subtitle: str = "", accent: str = ACCENT) -> tuple[bytes, str]:
    from pptx import Presentation
    from pptx.dml.color import RGBColor
    from pptx.enum.shapes import MSO_SHAPE
    from pptx.enum.text import MSO_ANCHOR, PP_ALIGN
    from pptx.util import Emu, Inches, Pt
    if not isinstance(slides, list) or not slides:
        raise MakeError("give slides: [{title, bullets: [...], notes}]")
    pr = Presentation()
    pr.slide_width, pr.slide_height = Inches(13.333), Inches(7.5)
    blank = pr.slide_layouts[6]
    deck = _plain(title)[:80] if title else ""
    rgb = lambda h: RGBColor.from_string(h)                                    # noqa: E731

    def bg(slide, color):
        f = slide.background.fill
        f.solid(); f.fore_color.rgb = rgb(color)

    def rect(slide, x, y, w, h, color):
        s = slide.shapes.add_shape(MSO_SHAPE.RECTANGLE, Inches(x), Inches(y), Inches(w), Inches(h))
        s.fill.solid(); s.fill.fore_color.rgb = rgb(color); s.line.fill.background(); s.shadow.inherit = False
        return s

    def box(slide, x, y, w, h, anchor=MSO_ANCHOR.TOP):
        tb = slide.shapes.add_textbox(Inches(x), Inches(y), Inches(w), Inches(h))
        tf = tb.text_frame
        tf.word_wrap = True
        tf.vertical_anchor = anchor
        tf.margin_left = tf.margin_right = Emu(0)
        tf.margin_top = tf.margin_bottom = Emu(0)
        return tf

    def put(tf, text, size, color, bold=False, italic=False, align=PP_ALIGN.LEFT, first=True, space_after=0):
        p = tf.paragraphs[0] if first else tf.add_paragraph()
        p.alignment = align
        if space_after:
            p.space_after = Pt(space_after)
        for t, b, it, code, _url in _runs(text):
            r = p.add_run()
            r.text = t
            r.font.size = Pt(size)
            r.font.bold = bold or b
            r.font.italic = italic or it
            r.font.name = MONO if code else FONT
            r.font.color.rgb = rgb(color)
        return p

    def bullets_into(tf, items, size):
        first = True
        for item in items:
            sub = item.startswith(("  ", "- ", "– ")) if isinstance(item, str) else False
            text = re.sub(r"^\s*[-–]\s+", "", item).strip() if sub else str(item).strip()
            p = tf.paragraphs[0] if first else tf.add_paragraph()
            first = False
            p.space_after = Pt(size * 0.55)
            p.line_spacing = 1.05
            r = p.add_run()
            r.text = ("–  " if sub else "•  ")
            r.font.size = Pt(size - (3 if sub else 0)); r.font.bold = True; r.font.name = FONT
            r.font.color.rgb = rgb(MUTED if sub else accent)
            if sub:
                p.level = 1
            for t, b, it, code, _url in _runs(text):
                rr = p.add_run()
                rr.text = t
                rr.font.size = Pt(size - (3 if sub else 0)); rr.font.bold = b; rr.font.italic = it
                rr.font.name = MONO if code else FONT
                rr.font.color.rgb = rgb(BODY if not sub else "374151")

    def chrome(slide, heading, num):
        """The content slides' frame: title and accent bar (the footer comes last, see footer)."""
        t = _plain(heading or "")
        put(box(slide, 0.7, 0.42, 11.9, 0.95, MSO_ANCHOR.BOTTOM), t, 30 if len(t) <= 55 else 24, INK, bold=True)
        rect(slide, 0.7, 1.47, 0.9, 0.06, accent)

    def footer(slide, num):
        if deck:
            put(box(slide, 0.7, 6.92, 9.0, 0.3), deck, 11, MUTED)
        put(box(slide, 11.6, 6.92, 1.0, 0.3), str(num), 11, MUTED, align=PP_ALIGN.RIGHT)

    def as_list(v):
        return [str(x) for x in (v if isinstance(v, list) else [v] if v else []) if str(x).strip()]

    if title:
        s = pr.slides.add_slide(blank)
        bg(s, NIGHT)
        rect(s, 0.8, 2.55, 1.1, 0.08, accent)
        put(box(s, 0.8, 2.8, 11.6, 1.7, MSO_ANCHOR.TOP), _plain(title), 44 if len(_plain(title)) <= 40 else 36, "FFFFFF", bold=True)
        sub = str(subtitle or "").strip()[:300]
        if sub:
            put(box(s, 0.8, 4.55, 11.6, 1.0), _plain(sub), 20, "CBD5E1")
    for sl in slides[:MAX_SLIDES]:
        sl = sl if isinstance(sl, dict) else {"title": str(sl)}
        layout = str(sl.get("layout") or "").lower().replace("-", "_").replace(" ", "_")
        if not layout:
            layout = ("stat" if sl.get("stats") else "quote" if sl.get("quote") else "table" if sl.get("rows")
                      else "two_column" if (sl.get("left") or sl.get("right")) else "bullets")
        s = pr.slides.add_slide(blank)
        num = len(pr.slides)
        heading = sl.get("title") or ""
        if layout == "section":
            bg(s, accent)
            put(box(s, 0.8, 2.75, 11.6, 1.5, MSO_ANCHOR.BOTTOM), _plain(heading), 40, "FFFFFF", bold=True)
            rect(s, 0.8, 4.4, 1.1, 0.07, "FFFFFF")
            sub = str(sl.get("subtitle") or "").strip()
            if sub:
                put(box(s, 0.8, 4.65, 11.6, 1.0), _plain(sub), 20, _tint(accent, 0.75))
        elif layout == "stat":
            bg(s, "FFFFFF"); chrome(s, heading, num)
            stats = [x for x in (sl.get("stats") or []) if isinstance(x, dict)][:4] or [{"value": "", "label": ""}]
            w = 11.9 / len(stats)
            for k, st in enumerate(stats):
                x = 0.7 + k * w
                put(box(s, x, 2.35, w - 0.3, 1.3, MSO_ANCHOR.BOTTOM), str(st.get("value") or "")[:16], 54, accent, bold=True)
                put(box(s, x, 3.75, w - 0.3, 1.2), str(st.get("label") or "")[:80], 18, MUTED)
            cap = str(sl.get("text") or "").strip()
            if cap:
                put(box(s, 0.7, 5.3, 11.9, 1.2), cap, 18, BODY)
        elif layout == "quote":
            bg(s, "FFFFFF")
            put(box(s, 0.8, 0.9, 2.0, 1.8), "\u201c", 120, accent, bold=True)
            q = _plain(sl.get("quote") or heading)
            put(box(s, 1.6, 2.2, 10.4, 3.2), q, 30 if len(q) <= 160 else 24, INK, italic=True)
            by = str(sl.get("by") or "").strip()
            if by:
                put(box(s, 1.6, 5.55, 10.4, 0.6), "— " + _plain(by), 18, MUTED)
        elif layout == "table":
            bg(s, "FFFFFF"); chrome(s, heading, num)
            rows = [r if isinstance(r, list) else [r] for r in (sl.get("rows") or [])][:14]
            cols = min(max((len(r) for r in rows), default=1), 8)
            if rows:
                h = min(4.9, 0.48 * len(rows))
                tbl = s.shapes.add_table(len(rows), cols, Inches(0.7), Inches(1.85), Inches(11.9), Inches(h)).table
                tbl.first_row = True
                tbl.horz_banding = False
                for ri, row in enumerate(rows):
                    for ci in range(cols):
                        cell = tbl.cell(ri, ci)
                        cell.fill.solid()
                        cell.fill.fore_color.rgb = rgb(accent if ri == 0 else BAND if ri % 2 == 0 else "FFFFFF")
                        cell.margin_left = cell.margin_right = Inches(0.12)
                        tf = cell.text_frame
                        tf.paragraphs[0].text = ""
                        put(tf, str(row[ci]) if ci < len(row) else "", 14, "FFFFFF" if ri == 0 else BODY, bold=(ri == 0))
        elif layout == "two_column":
            bg(s, "FFFFFF"); chrome(s, heading, num)
            for k, side in enumerate(("left", "right")):
                x = 0.7 + k * 6.15
                y = 1.95
                ct = str(sl.get(f"{side}_title") or "").strip()
                if ct:
                    put(box(s, x, y, 5.75, 0.5), ct, 20, accent, bold=True)
                    y += 0.65
                items = as_list(sl.get(side))
                if items:
                    bullets_into(box(s, x, y, 5.75, 6.6 - y), items, 20 if len(items) <= 5 else 17)
        else:
            bg(s, "FFFFFF"); chrome(s, heading, num)
            items = as_list(sl.get("bullets"))
            if items:
                size = 24 if len(items) <= 4 else 21 if len(items) <= 6 else 18
                bullets_into(box(s, 0.7, 1.95, 11.9, 4.75), items, size)
            elif str(sl.get("text") or "").strip():
                put(box(s, 0.7, 1.95, 11.9, 4.75), str(sl["text"]), 22, BODY)
        if layout != "section":
            footer(s, num)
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
    subtitle = str(args.get("subtitle") or "")[:300]
    accent = _accent(args.get("accent"))
    content = str(args.get("content") or "")
    if len(content) > MAX_CHARS:
        raise MakeError(f"the content is {len(content):,} characters; the limit is {MAX_CHARS:,}. Split it")
    if ext in (".docx", ".pdf") and not content.strip():
        raise MakeError("give the document's content (markdown)")
    try:
        if ext == ".docx":
            data, note = _docx(title, content, subtitle, accent)
        elif ext == ".pdf":
            data, note = _pdf(title, content, subtitle, accent)
        elif ext == ".xlsx":
            data, note = _xlsx(title, args.get("sheets"), accent)
        else:
            data, note = _pptx(title, args.get("slides"), subtitle, accent)
    except MakeError:
        raise
    except Exception as e:
        raise MakeError(f"couldn't lay out that file ({type(e).__name__}); check the content's shape")
    what, mime = KINDS[ext]
    return data, mime, what, note
