"""Read-only previews of documents for the file panel (POST /code/files/preview, http_server.py).

A copy of the desktop app's app/backend/doc_preview.py (kryex-desktop), so a cloud chat's files preview exactly as a
local file does; keep the two the same. The cloud calls it through preview_bytes() at the end of this file.

People watch documents in Kryex Code while Kryex edits them, so they never need Word, Excel, PowerPoint or a PDF
reader open. Everything here is offline and uses libraries the app already ships (doc_extract.py uses the same ones):

    pdf        pypdfium2   page sizes first, then each page rendered to a PNG on demand (the panel asks as you scroll)
    docx       mammoth     the document as HTML (headings, lists, tables, images inline)
    xlsx/xlsm  openpyxl    every sheet as cells: values as Excel shows them, bold/italic, colours, alignment, merges,
                           column widths
    pptx       python-pptx every slide as positioned boxes (text with sizes and colours, pictures, tables, fills) plus
                           speaker notes

The panel draws the result itself (prototype/js/fileviewer.js), in the app's light or dark theme, and shows HTML from a
document only inside a sandboxed frame with scripts off. Old binary formats (.doc/.xls/.ppt) aren't readable without
Office; they get a plain explanation instead of their bytes.

Every function returns a dict with ok; failures carry a short user-facing `error`, never a traceback.
"""
from __future__ import annotations

import base64
import datetime as _dt
import io
import os
import threading

MAX_DOC_BYTES = 60_000_000
MAX_SHEET_ROWS = 2_000
MAX_SHEET_COLS = 80
MAX_SLIDES = 300
PDF_SCALE = 1.6                      # ~980 px wide for a letter page: crisp in the panel without being huge
PDF_MAX_PAGES_LISTED = 5_000

PDF_EXTS = {".pdf"}
DOCX_EXTS = {".docx", ".docm", ".dotx"}
XLSX_EXTS = {".xlsx", ".xlsm", ".xltx"}
PPTX_EXTS = {".pptx", ".pptm", ".ppsx", ".potx"}
LEGACY = {".doc": "Word 97-2003", ".xls": "Excel 97-2003", ".ppt": "PowerPoint 97-2003", ".rtf": "Rich Text",
          ".odt": "OpenDocument text", ".ods": "OpenDocument spreadsheet", ".odp": "OpenDocument presentation",
          ".pages": "Apple Pages", ".numbers": "Apple Numbers", ".key": "Apple Keynote"}
PREVIEW_EXTS = PDF_EXTS | DOCX_EXTS | XLSX_EXTS | PPTX_EXTS | set(LEGACY)


def kind_of(path: str) -> str:
    ext = os.path.splitext(path)[1].lower()
    if ext in PDF_EXTS:
        return "pdf"
    if ext in DOCX_EXTS:
        return "docx"
    if ext in XLSX_EXTS:
        return "xlsx"
    if ext in PPTX_EXTS:
        return "pptx"
    if ext in LEGACY:
        return "legacy"
    return ""


def _bad(msg: str, **extra) -> dict:
    return dict({"ok": False, "error": msg}, **extra)


def _locked(exc: Exception) -> bool:
    m = str(exc).lower()
    return "password" in m or "encrypt" in m


def preview(path: str, page=None) -> dict:
    """The preview of one file. `page` (0-based) asks a PDF for one rendered page."""
    if not path or not os.path.isfile(path):
        return _bad("File not found")
    kind = kind_of(path)
    if not kind:
        return _bad("This file type has no preview.", unsupported=True)
    size = os.path.getsize(path)
    if size > MAX_DOC_BYTES:
        return _bad(f"File too large to view ({size} bytes, max {MAX_DOC_BYTES})", too_large=True)
    base = {"ok": True, "kind": kind, "size": size, "mtime": os.path.getmtime(path)}
    try:
        if kind == "pdf":
            return dict(base, **(_pdf_page(path, int(page)) if page is not None else _pdf_info(path)))
        if kind == "docx":
            return dict(base, **_docx(path))
        if kind == "xlsx":
            return dict(base, **_xlsx(path))
        if kind == "pptx":
            return dict(base, **_pptx(path))
        ext = os.path.splitext(path)[1].lower()
        return _bad(f"{LEGACY[ext]} files can't be previewed here. Ask Kryex to convert it "
                    f"({'to .docx' if ext in ('.doc', '.rtf', '.odt', '.pages') else 'to .xlsx' if ext in ('.xls', '.ods', '.numbers') else 'to .pptx'}), "
                    "or open it in its own app.", unsupported=True, kind="legacy")
    except Exception as exc:                     # a damaged or locked file: say so plainly
        if _locked(exc):
            return _bad("This file is password-protected, so it can't be previewed.", locked=True)
        return _bad(f"Couldn't read this file ({type(exc).__name__}). It may be damaged or still being written.")


# ── PDF ──────────────────────────────────────────────────────────────────────
_pdf_lock = threading.Lock()          # pdfium is not thread-safe
_pdf_cache: dict = {}                 # path -> (mtime, PdfDocument); at most two open at once


def _pdf_doc(path: str):
    import pypdfium2 as pdfium
    mt = os.path.getmtime(path)
    hit = _pdf_cache.get(path)
    if hit and hit[0] == mt:
        return hit[1]
    if hit:
        try:
            hit[1].close()
        except Exception:
            pass
    while len(_pdf_cache) >= 2:
        _, (_, old) = _pdf_cache.popitem()
        try:
            old.close()
        except Exception:
            pass
    doc = pdfium.PdfDocument(path)
    _pdf_cache[path] = (mt, doc)
    return doc


def _pdf_info(path: str) -> dict:
    with _pdf_lock:
        doc = _pdf_doc(path)
        n = len(doc)
        sizes = []
        for i in range(min(n, PDF_MAX_PAGES_LISTED)):
            w, h = doc.get_page_size(i)
            sizes.append([round(w, 1), round(h, 1)])
    return {"pages": n, "sizes": sizes}


def _pdf_page(path: str, i: int) -> dict:
    with _pdf_lock:
        doc = _pdf_doc(path)
        if not 0 <= i < len(doc):
            return {"ok": False, "error": "No such page"}
        page = doc[i]
        try:
            img = page.render(scale=PDF_SCALE).to_pil()
        finally:
            page.close()
    buf = io.BytesIO()
    img.convert("RGB").save(buf, "PNG", optimize=False)
    return {"page": i, "width": img.width, "height": img.height,
            "data_url": "data:image/png;base64," + base64.b64encode(buf.getvalue()).decode("ascii")}


# ── Word ─────────────────────────────────────────────────────────────────────
def _docx(path: str) -> dict:
    import mammoth
    with open(path, "rb") as f:
        result = mammoth.convert_to_html(f)
    html = result.value or ""
    words = len(_strip_tags(html).split())
    return {"html": html, "words": words,
            "notes": [m.message for m in (result.messages or [])][:5] if not html.strip() else []}


def _strip_tags(html: str) -> str:
    import re
    return re.sub(r"<[^>]+>", " ", html)


# ── Excel ────────────────────────────────────────────────────────────────────
def _rgb(color) -> str:
    """'#rrggbb' from an openpyxl colour, or '' (theme / indexed colours we can't resolve are left to the theme)."""
    try:
        if color is None or getattr(color, "type", "") != "rgb":
            return ""
        v = str(color.rgb or "")
        if len(v) == 8:                       # ARGB: drop the alpha byte
            v = v[2:]
        if len(v) == 6 and all(c in "0123456789abcdefABCDEF" for c in v):
            return "#" + v.lower()
    except Exception:
        pass
    return ""


def _fmt(value, number_format: str) -> str:
    """The value roughly as Excel shows it."""
    if value is None:
        return ""
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, _dt.datetime):
        return value.strftime("%Y-%m-%d %H:%M") if (value.hour or value.minute) else value.strftime("%Y-%m-%d")
    if isinstance(value, (_dt.date, _dt.time)):
        return value.isoformat()
    if isinstance(value, (int, float)):
        import re
        nf = (number_format or "General").split(";")[0]
        try:
            if nf == "General":
                return f"{value:.10g}" if isinstance(value, float) else str(value)
            m = re.search(r"\.([0#]+)", nf)
            dec = len(m.group(1)) if m else 0
            if "%" in nf:
                return f"{value * 100:.{dec}f}%"
            cur = next((s for s in ("$", "€", "£", "₹", "¥") if s in nf), "")
            s = f"{abs(value):,.{dec}f}" if ("," in nf or cur) else f"{abs(value):.{dec}f}"
            return ("-" if value < 0 else "") + cur + s
        except Exception:
            return str(value)
    return str(value)


class _Formulas:
    """Display-only evaluation of formulas that have no saved result (a workbook written by a script, e.g. Kryex with
    openpyxl, has never been calculated by Excel). Supports + - * / ^ %, parentheses, cell references and ranges on the
    same sheet, and SUM AVERAGE MIN MAX COUNT COUNTA ROUND ABS PRODUCT. A safe recursive-descent parser: nothing is
    ever passed to eval(). Anything else returns None and the panel shows the formula itself."""
    import re as _re
    TOKEN = _re.compile(r"\s*(?:(\$?[A-Z]{1,3}\$?\d+(?::\$?[A-Z]{1,3}\$?\d+)?)|(\d+(?:\.\d+)?(?:[eE][+-]?\d+)?)|"
                        r"([A-Z][A-Z0-9.]*)\s*\(|(\"[^\"]*\")|(<=|>=|<>|[-+*/^%(),:<>=&]))")
    FUNCS = {"SUM", "AVERAGE", "MIN", "MAX", "COUNT", "COUNTA", "ROUND", "ABS", "PRODUCT"}

    def __init__(self, ws_formulas):
        self.ws = ws_formulas
        self.memo: dict = {}

    def value(self, ref: str, depth: int = 0):
        from openpyxl.utils.cell import coordinate_from_string, column_index_from_string
        ref = ref.replace("$", "")
        if ref in self.memo:
            return self.memo[ref]
        if depth > 40:
            raise ValueError("too deep")
        col, row = coordinate_from_string(ref)
        v = self.ws.cell(row=row, column=column_index_from_string(col)).value
        if isinstance(v, str) and v.startswith("="):
            self.memo[ref] = None                     # a cycle reads as empty instead of looping
            v = self.evaluate(v, depth + 1)
        self.memo[ref] = v
        return v

    def cells(self, rng: str, depth: int):
        from openpyxl.utils.cell import range_boundaries, get_column_letter
        c0, r0, c1, r1 = range_boundaries(rng.replace("$", ""))
        if (c1 - c0 + 1) * (r1 - r0 + 1) > 20000:
            raise ValueError("range too big")
        return [self.value(f"{get_column_letter(c)}{r}", depth) for r in range(r0, r1 + 1) for c in range(c0, c1 + 1)]

    def evaluate(self, formula: str, depth: int = 0):
        toks, pos, s = [], 0, formula[1:].upper()
        while pos < len(s):
            m = self.TOKEN.match(s, pos)
            if not m or m.end() == pos:
                raise ValueError("unsupported")
            toks.append(m.groups())
            pos = m.end()
        saved = (getattr(self, "t", None), getattr(self, "i", 0), getattr(self, "d", 0))   # a referenced formula
        self.t, self.i, self.d = toks, 0, depth                                             # parses with its own state
        try:
            out = self._expr()
            if self.i != len(self.t):
                raise ValueError("trailing")
            return out
        finally:
            self.t, self.i, self.d = saved

    def _peek(self, op=None):
        if self.i >= len(self.t):
            return None
        g = self.t[self.i]
        return g if op is None else (g[4] == op)

    def _expr(self):
        v = self._term()
        while self._peek("+") or self._peek("-"):
            op = self.t[self.i][4]; self.i += 1
            r = self._term()
            v = _num(v) + _num(r) if op == "+" else _num(v) - _num(r)
        return v

    def _term(self):
        v = self._power()
        while self._peek("*") or self._peek("/"):
            op = self.t[self.i][4]; self.i += 1
            r = self._power()
            v = _num(v) * _num(r) if op == "*" else _num(v) / _num(r)
        return v

    def _power(self):
        v = self._unary()
        while self._peek("^"):
            self.i += 1
            v = _num(v) ** _num(self._unary())
        return v

    def _unary(self):
        if self._peek("-"):
            self.i += 1
            return -_num(self._unary())
        if self._peek("+"):
            self.i += 1
            return self._unary()
        v = self._atom()
        if self._peek("%"):
            self.i += 1
            v = _num(v) / 100
        return v

    def _atom(self):
        g = self._peek()
        if g is None:
            raise ValueError("end")
        ref, num, fn, text, op = g
        self.i += 1
        if num is not None:
            return float(num)
        if text is not None:
            return text[1:-1]
        if ref is not None:
            if ":" in ref:
                raise ValueError("range outside a function")
            return self.value(ref, self.d)
        if op == "(":
            v = self._expr()
            if not self._peek(")"):
                raise ValueError("paren")
            self.i += 1
            return v
        if fn is not None:
            if fn not in self.FUNCS:
                raise ValueError("function")
            args = []
            while not self._peek(")"):
                g2 = self._peek()
                if g2 and g2[0] and ":" in g2[0]:
                    self.i += 1
                    args.append(self.cells(g2[0], self.d))
                else:
                    args.append(self._expr())
                if self._peek(","):
                    self.i += 1
            self.i += 1
            flat = [x for a in args for x in (a if isinstance(a, list) else [a])]
            nums = [x for x in flat if isinstance(x, (int, float)) and not isinstance(x, bool)]
            if fn == "SUM":
                return sum(nums)
            if fn == "AVERAGE":
                return sum(nums) / len(nums) if nums else 0
            if fn == "MIN":
                return min(nums) if nums else 0
            if fn == "MAX":
                return max(nums) if nums else 0
            if fn == "COUNT":
                return len(nums)
            if fn == "COUNTA":
                return len([x for x in flat if x not in (None, "")])
            if fn == "PRODUCT":
                p = 1.0
                for x in nums:
                    p *= x
                return p
            if fn == "ABS":
                return abs(_num(flat[0]))
            if fn == "ROUND":
                return round(_num(flat[0]), int(_num(flat[1])) if len(flat) > 1 else 0)
        raise ValueError("unsupported")


def _num(v):
    if v is None or v == "":
        return 0
    if isinstance(v, bool):
        return 1 if v else 0
    if isinstance(v, (int, float)):
        return v
    try:
        return float(str(v).replace(",", ""))
    except ValueError:
        raise ValueError("not a number")


def _xlsx(path: str) -> dict:
    import openpyxl
    from openpyxl.utils import get_column_letter
    wb = openpyxl.load_workbook(path, data_only=True)       # cached results of formulas, as Excel last saved them
    wbf = None                                               # the formulas themselves, loaded only if a result is missing
    # A workbook flagged "recalculate everything on open" (xlsxwriter always sets it, and writes 0 as every formula's
    # result) has saved results nobody can trust: work its formulas out instead, keeping a saved result only when
    # that fails and the result isn't the placeholder.
    try:
        recalc = bool(getattr(wb.calculation, "fullCalcOnLoad", False))
    except Exception:
        recalc = False
    sheets = []
    try:
        for ws in wb.worksheets:
            calc = None
            max_r = min(ws.max_row or 0, MAX_SHEET_ROWS)
            max_c = min(ws.max_column or 0, MAX_SHEET_COLS)
            spans, covered = {}, set()
            for rng in ws.merged_cells.ranges:
                r0, c0, r1, c1 = rng.min_row, rng.min_col, rng.max_row, rng.max_col
                if r0 > max_r or c0 > max_c:
                    continue
                spans[(r0, c0)] = (min(r1, max_r) - r0 + 1, min(c1, max_c) - c0 + 1)
                for r in range(r0, min(r1, max_r) + 1):
                    for c in range(c0, min(c1, max_c) + 1):
                        if (r, c) != (r0, c0):
                            covered.add((r, c))
            rows = []
            for r in range(1, max_r + 1):
                row = []
                for c in range(1, max_c + 1):
                    if (r, c) in covered:
                        row.append(None)
                        continue
                    cell = ws.cell(row=r, column=c)
                    d = {"v": _fmt(cell.value, cell.number_format)}
                    if cell.value is None or (recalc and cell.data_type != "s"):
                        # No (trustworthy) saved result: is it a formula nobody has calculated yet?
                        if wbf is None:
                            wbf = openpyxl.load_workbook(path, data_only=False)
                        fv = wbf[ws.title].cell(row=r, column=c).value
                        if isinstance(fv, str) and fv.startswith("="):
                            calc = calc or _Formulas(wbf[ws.title])
                            try:
                                val = calc.evaluate(fv)
                                d = {"v": _fmt(val, cell.number_format), "calc": 1, "f": fv}
                            except Exception:
                                if cell.value not in (None, 0, ""):
                                    d = {"v": _fmt(cell.value, cell.number_format), "f": fv}
                                else:
                                    d = {"v": fv, "f": fv, "raw": 1}
                    f = cell.font
                    if f is not None:
                        if f.b:
                            d["b"] = 1
                        if f.i:
                            d["i"] = 1
                        col = _rgb(f.color)
                        if col and col != "#000000":
                            d["c"] = col
                    try:
                        if cell.fill is not None and cell.fill.fill_type == "solid":
                            bg = _rgb(cell.fill.fgColor)
                            if bg and bg != "#ffffff":
                                d["bg"] = bg
                    except Exception:
                        pass
                    al = getattr(cell.alignment, "horizontal", None)
                    if al in ("center", "right", "left"):
                        d["al"] = al
                    elif (isinstance(cell.value, (int, float)) and not isinstance(cell.value, bool)) or d.get("calc"):
                        d["al"] = "right"
                    if (r, c) in spans:
                        rs, cs = spans[(r, c)]
                        if rs > 1:
                            d["rs"] = rs
                        if cs > 1:
                            d["cs"] = cs
                    row.append(d)
                rows.append(row)
            # Trim empty trailing rows / columns (sheets often report a used range far past the data).
            def empty(d):
                return d is None or (not d.get("v") and "bg" not in d)
            while rows and all(empty(d) for d in rows[-1]):
                rows.pop()
            width = max_c
            while width > 0 and all(empty(row[width - 1]) for row in rows if len(row) >= width):
                width -= 1
            rows = [row[:width] for row in rows]
            widths = []
            for c in range(1, width + 1):
                w = ws.column_dimensions[get_column_letter(c)].width
                widths.append(round(w * 7 + 10) if w else 0)
            sheets.append({"name": ws.title, "rows": rows, "widths": widths,
                           "truncated_rows": (ws.max_row or 0) > MAX_SHEET_ROWS,
                           "truncated_cols": (ws.max_column or 0) > MAX_SHEET_COLS,
                           "total_rows": ws.max_row or 0, "total_cols": ws.max_column or 0,
                           "hidden": ws.sheet_state != "visible"})
    finally:
        wb.close()
        if wbf is not None:
            wbf.close()
    return {"sheets": sheets}


# ── PowerPoint ───────────────────────────────────────────────────────────────
def _pp_rgb(color_format) -> str:
    try:
        if color_format is not None and color_format.type is not None and color_format.rgb is not None:
            return "#" + str(color_format.rgb).lower()
    except Exception:
        pass
    return ""


def _pp_fill(fill) -> str:
    try:
        from pptx.enum.dml import MSO_FILL
        if fill is not None and fill.type == MSO_FILL.SOLID:
            return _pp_rgb(fill.fore_color)
    except Exception:
        pass
    return ""


def _pp_text(tf, default_pt: float, default_al=None) -> list:
    paras = []
    for p in tf.paragraphs:
        runs = []
        for run in p.runs:
            if not run.text:
                continue
            f = run.font
            d = {"t": run.text}
            if f.bold:
                d["b"] = 1
            if f.italic:
                d["i"] = 1
            if f.underline:
                d["u"] = 1
            if f.size is not None:
                d["sz"] = round(f.size.pt, 1)
            col = _pp_rgb(f.color) if f.color is not None else ""
            if col:
                d["c"] = col
            runs.append(d)
        al = None
        try:
            if p.alignment is not None:
                al = str(p.alignment).split(".")[-1].split(" ")[0].lower()
        except Exception:
            pass
        al = al if al in ("center", "right", "justify", "left") else default_al
        paras.append({"runs": runs, "lvl": int(p.level or 0), "al": al if al in ("center", "right", "justify") else None,
                      "sz": default_pt})
    return paras


def _pp_shapes(shapes, W: int, H: int, out: list, depth: int = 0):
    from pptx.enum.shapes import MSO_SHAPE_TYPE, PP_PLACEHOLDER
    for sh in shapes:
        try:
            if sh.shape_type == MSO_SHAPE_TYPE.GROUP and depth < 4:
                _pp_shapes(sh.shapes, W, H, out, depth + 1)
                continue
            if sh.left is None or sh.width is None:
                continue
            box = {"x": sh.left / W * 100, "y": sh.top / H * 100, "w": sh.width / W * 100, "h": sh.height / H * 100}
            if sh.shape_type == MSO_SHAPE_TYPE.PICTURE or type(sh).__name__ == "PlaceholderPicture":
                try:
                    img = sh.image
                    if len(img.blob) <= 8_000_000:
                        out.append(dict(box, type="pic", src=f"data:{img.content_type};base64,"
                                                              + base64.b64encode(img.blob).decode("ascii")))
                    continue
                except Exception:
                    pass
            if getattr(sh, "has_table", False) and sh.has_table:
                rows = [[c.text for c in row.cells] for row in sh.table.rows]
                out.append(dict(box, type="table", rows=rows[:60]))
                continue
            default_pt, default_al, default_va = 18.0, None, None
            try:
                ph = sh.placeholder_format.type if sh.is_placeholder else None
                if ph in (PP_PLACEHOLDER.TITLE, PP_PLACEHOLDER.CENTER_TITLE):
                    default_pt = 40.0
                if ph == PP_PLACEHOLDER.CENTER_TITLE:          # the title slide: centred, sitting on its baseline
                    default_al, default_va = "center", "bottom"
                elif ph == PP_PLACEHOLDER.SUBTITLE:
                    default_pt, default_al = 24.0, "center"
                elif ph == PP_PLACEHOLDER.TITLE:
                    default_va = "middle"
            except Exception:
                pass
            d = dict(box, type="shape")
            if sh.shape_type == MSO_SHAPE_TYPE.AUTO_SHAPE:
                d["auto"] = 1                   # PowerPoint centres text in a drawn shape unless told otherwise
            fill = _pp_fill(getattr(sh, "fill", None))
            if fill:
                d["fill"] = fill
            try:
                ln = sh.line
                lc = _pp_rgb(ln.color) if ln is not None and ln.fill.type is not None else ""
                if lc:
                    d["line"] = lc
            except Exception:
                pass
            if getattr(sh, "has_text_frame", False) and sh.has_text_frame and sh.text_frame.text.strip():
                d["paras"] = _pp_text(sh.text_frame, default_pt, default_al)
                if default_va:
                    d["va"] = default_va
                try:
                    va = sh.text_frame.vertical_anchor
                    if va is not None:
                        d["va"] = str(va).split(".")[-1].split(" ")[0].lower()
                except Exception:
                    pass
            if "paras" in d or "fill" in d or "line" in d:
                out.append(d)
        except Exception:
            continue


def _pptx(path: str) -> dict:
    from pptx import Presentation
    prs = Presentation(path)
    W, H = int(prs.slide_width or 12192000), int(prs.slide_height or 6858000)
    slides = []
    for i, slide in enumerate(prs.slides):
        if i >= MAX_SLIDES:
            break
        shapes: list = []
        _pp_shapes(slide.shapes, W, H, shapes)
        bg = ""
        try:
            bg = _pp_fill(slide.background.fill)
        except Exception:
            pass
        notes = ""
        try:
            if slide.has_notes_slide:
                notes = slide.notes_slide.notes_text_frame.text.strip()
        except Exception:
            pass
        slides.append({"shapes": shapes, "bg": bg, "notes": notes[:4000],
                       "hidden": slide._element.get("show") == "0"})
    return {"slides": slides, "ratio": W / H, "width_pt": W / 12700, "total_slides": len(prs.slides)}


# ── the cloud: a chat's file is bytes in storage, not a path ─────────────────────────────────────────────────────────
# Written once to a temp file named by its content (so a PDF's pages, asked one by one as the panel scrolls, reuse the
# open document), and old ones are removed. Cloud Run's /tmp is memory, so only a little is kept.
import hashlib as _hashlib
import tempfile as _tempfile

_TMP = os.path.join(_tempfile.gettempdir(), "kx-chat-preview")
_TMP_KEEP_BYTES = 120_000_000
_TMP_KEEP_FILES = 24


def _tmp_prune():
    try:
        items = sorted(((e.stat().st_mtime, e.stat().st_size, e.path) for e in os.scandir(_TMP) if e.is_file()),
                       reverse=True)
    except OSError:
        return
    total = 0
    for i, (_, size, path) in enumerate(items):
        total += size
        if i >= _TMP_KEEP_FILES or total > _TMP_KEEP_BYTES:
            try:
                with _pdf_lock:
                    hit = _pdf_cache.pop(path, None)
                    if hit:
                        hit[1].close()
                os.remove(path)
            except Exception:
                pass


def preview_bytes(data: bytes, name: str, page=None) -> dict:
    """preview() for a file held as bytes (an attached or a written chat file)."""
    if data is None:
        return _bad("File not found")
    if len(data) > MAX_DOC_BYTES:
        return _bad(f"File too large to view ({len(data)} bytes, max {MAX_DOC_BYTES})", too_large=True)
    ext = os.path.splitext(str(name or ""))[1].lower()
    if not kind_of("x" + ext):
        return _bad("This file type has no preview.", unsupported=True)
    os.makedirs(_TMP, exist_ok=True)
    path = os.path.join(_TMP, _hashlib.sha256(data).hexdigest()[:40] + ext)
    if not os.path.isfile(path):
        _tmp_prune()
        part = path + f".{os.getpid()}.part"
        with open(part, "wb") as f:
            f.write(data)
        os.replace(part, path)
    return preview(path, page=page)
