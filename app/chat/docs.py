"""The text of an attached Word, Excel or PowerPoint file (.docx / .xlsx / .pptx), with Python's standard library only.

These are zip files of XML: the words are read straight from that XML -- paragraphs and tables in Word, cell values
sheet by sheet in Excel (shared strings and numbers; formulas give their saved value), slide text and notes in
PowerPoint. Nothing is run, nothing is rendered. Guarded against hostile files: a capped number of zip entries and of
uncompressed bytes read, and XML parsed without entity expansion (the stdlib parser doesn't fetch or expand external
entities). Old binary formats (.doc, .xls, .ppt) aren't read: the person is told to save them as the newer kind.
"""
from __future__ import annotations

import io
import re
import zipfile
from xml.etree import ElementTree as ET

KINDS = {".docx": "Word document", ".xlsx": "Excel workbook", ".pptx": "PowerPoint presentation"}
OLD = {".doc": ".docx", ".xls": ".xlsx", ".ppt": ".pptx"}
MAX_ENTRIES = 3000
MAX_UNCOMPRESSED = 60 * 1024 * 1024     # all the XML read from one file together
MAX_TEXT = 400_000
_W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
_S = "{http://schemas.openxmlformats.org/spreadsheetml/2006/main}"
_A = "{http://schemas.openxmlformats.org/drawingml/2006/main}"


class DocError(Exception):
    pass


def ext_of(name: str) -> str:
    m = re.search(r"(\.[A-Za-z0-9]{1,6})$", str(name or ""))
    return m.group(1).lower() if m else ""


def is_doc(name: str) -> bool:
    return ext_of(name) in KINDS


class _Zip:
    def __init__(self, data: bytes):
        try:
            self.z = zipfile.ZipFile(io.BytesIO(data))
        except zipfile.BadZipFile:
            raise DocError("this file isn't a readable Office document")
        infos = self.z.infolist()
        if len(infos) > MAX_ENTRIES:
            raise DocError("this file has too many parts to read")
        self.names = {i.filename: i for i in infos}
        self.read_total = 0

    def xml(self, name: str):
        info = self.names.get(name)
        if info is None:
            return None
        if info.file_size > MAX_UNCOMPRESSED or self.read_total + info.file_size > MAX_UNCOMPRESSED:
            raise DocError("this file is too big to read")
        with self.z.open(info) as f:
            raw = f.read(MAX_UNCOMPRESSED + 1)
        self.read_total += len(raw)
        if self.read_total > MAX_UNCOMPRESSED:
            raise DocError("this file is too big to read")
        if b"<!ENTITY" in raw[:4096]:
            raise DocError("this file uses XML features that aren't read")
        try:
            return ET.fromstring(raw)
        except ET.ParseError:
            return None


def _docx(z: _Zip) -> str:
    root = z.xml("word/document.xml")
    if root is None:
        raise DocError("no document text found")
    out = []
    body = root.find(f"{_W}body")
    for el in (list(body) if body is not None else []):
        if el.tag == f"{_W}p":
            t = "".join(x.text or "" for x in el.iter(f"{_W}t"))
            style = el.find(f"{_W}pPr/{_W}pStyle")
            sv = (style.get(f"{_W}val") if style is not None else "") or ""
            if t.strip() and sv.lower().startswith("heading"):
                level = re.sub(r"\D", "", sv) or "1"
                t = "#" * min(6, int(level)) + " " + t
            elif t.strip() and (el.find(f"{_W}pPr/{_W}numPr") is not None or sv.lower().startswith("list")):
                t = "- " + t
            out.append(t)
        elif el.tag == f"{_W}tbl":
            for tr in el.iter(f"{_W}tr"):
                cells = ["".join(x.text or "" for x in tc.iter(f"{_W}t")).strip() for tc in tr.iter(f"{_W}tc")]
                out.append("| " + " | ".join(cells) + " |")
            out.append("")
    return "\n".join(out)


def _col(ref: str) -> int:
    n = 0
    for ch in re.sub(r"\d", "", ref or ""):
        n = n * 26 + (ord(ch.upper()) - 64)
    return max(0, n - 1)


def _xlsx(z: _Zip) -> str:
    shared = []
    sst = z.xml("xl/sharedStrings.xml")
    if sst is not None:
        for si in sst.iter(f"{_S}si"):
            shared.append("".join(t.text or "" for t in si.iter(f"{_S}t")))
    names = []
    wb = z.xml("xl/workbook.xml")
    if wb is not None:
        names = [s.get("name") or f"Sheet{i + 1}" for i, s in enumerate(wb.iter(f"{_S}sheet"))]
    sheets = sorted((n for n in z.names if re.fullmatch(r"xl/worksheets/sheet\d+\.xml", n)),
                    key=lambda n: int(re.sub(r"\D", "", n.rsplit("/", 1)[-1]) or 0))
    out = []
    for i, name in enumerate(sheets):
        root = z.xml(name)
        if root is None:
            continue
        out.append(f"## {names[i] if i < len(names) else f'Sheet{i + 1}'}")
        for row in root.iter(f"{_S}row"):
            vals = {}
            for c in row.iter(f"{_S}c"):
                t, v = c.get("t"), c.find(f"{_S}v")
                if t == "s" and v is not None and (v.text or "").isdigit():
                    k = int(v.text)
                    val = shared[k] if k < len(shared) else ""
                elif t == "inlineStr":
                    val = "".join(x.text or "" for x in c.iter(f"{_S}t"))
                else:
                    val = v.text if v is not None and v.text is not None else ""
                    f = c.find(f"{_S}f")
                    if not val and f is not None and f.text:
                        val = "=" + f.text                 # a formula never worked out yet (no saved value)
                vals[_col(c.get("r") or "")] = val
            if vals and any(str(x).strip() for x in vals.values()):
                width = max(vals) + 1
                out.append("\t".join(str(vals.get(j, "")) for j in range(width)))
        out.append("")
    return "\n".join(out)


_R = "{http://schemas.openxmlformats.org/package/2006/relationships}"


def _notes_of(z: _Zip, slide: str) -> str:
    """The notes page of one slide, from the slide's own relationships (notes files aren't numbered like slides)."""
    base = slide.rsplit("/", 1)[-1]
    rels = z.xml(f"ppt/slides/_rels/{base}.rels")
    if rels is not None:
        for r in rels.iter(f"{_R}Relationship"):
            if str(r.get("Type") or "").endswith("/notesSlide"):
                target = str(r.get("Target") or "")
                return "ppt/" + target.replace("../", "", 1) if target.startswith("../") else target.lstrip("/")
    return ""


def _pptx(z: _Zip) -> str:
    slides = sorted((n for n in z.names if re.fullmatch(r"ppt/slides/slide\d+\.xml", n)),
                    key=lambda n: int(re.sub(r"\D", "", n.rsplit("/", 1)[-1]) or 0))
    out = []
    for i, name in enumerate(slides, 1):
        root = z.xml(name)
        if root is None:
            continue
        paras = []
        for p in root.iter(f"{_A}p"):
            t = "".join(x.text or "" for x in p.iter(f"{_A}t")).strip()
            if t:
                paras.append(t)
        out.append(f"## Slide {i}\n" + "\n".join(paras))
        notes = z.xml(_notes_of(z, name))
        if notes is not None:
            nt = [("".join(x.text or "" for x in p.iter(f"{_A}t"))).strip() for p in notes.iter(f"{_A}p")]
            nt = [x for x in nt if x and not x.isdigit()]
            if nt:
                out.append("Notes: " + " ".join(nt))
        out.append("")
    return "\n".join(out)


def extract(data: bytes, name: str) -> str:
    """The file's text (markdown-ish). Raises DocError with a sentence for the person / the model."""
    ext = ext_of(name)
    if ext in OLD:
        raise DocError(f"this is an older {ext} file; save it as {OLD[ext]} and attach it again")
    if ext not in KINDS:
        raise DocError("this kind of file isn't read")
    z = _Zip(data)
    text = {".docx": _docx, ".xlsx": _xlsx, ".pptx": _pptx}[ext](z)
    text = re.sub(r"\n{3,}", "\n\n", text).strip()
    if not text:
        raise DocError("no text was found in it")
    return text[:MAX_TEXT] + ("\n[…cut: the document is longer]" if len(text) > MAX_TEXT else "")
