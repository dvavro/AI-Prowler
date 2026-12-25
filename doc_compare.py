"""
doc_compare.py
==============
compare_documents: what changed between two revisions of a long document (2026-12-23, David).
Personal installs only (the tool is in ai_prowler_mcp._TIER_A_SUPPRESSED).

Why not diff_files or the search tools:
  - diff_files compares lines of plain text. In a PDF one added sentence re-wraps the rest of
    the paragraph and moves every page break, so everything after it looks changed.
  - The search tools find passages about a subject. They can't see that something is missing,
    and "5/8 inch" and "1/2 inch" look the same to them.

How it works (no AI, no guessing; Claude, Muse or Grok explains the result afterwards):
  1. Read both files (PDF, Word, text). Pages without text are read with Tesseract OCR.
  2. Take off running page headers, footers and page numbers (they are listed in the report).
  3. Cut into sections by their numbers (CSI "SECTION 07 52 16", ARTICLE 5, 3.2 Title, Word
     headings) and match the sections of the two files by number.
  4. Inside a section compare sentence by sentence. Line wrapping, page breaks, spacing and
     curly quotes don't count. What is left is changed, added, removed or moved.
     Tables are compared cell by cell and pictures by how they look (doc_compare_media.py).
     Addenda are read and checked against both revisions (doc_compare_addenda.py).
  5. Count: every sentence of both files must land in exactly one of those groups. The result
     says so, or says it doesn't add up.

A 1,000-page file takes a while, so the work runs in its own process (this file run as a
script). The tool waits a little and otherwise says how far it is; calling it again with the
same files picks up the finished result.
"""
from __future__ import annotations

import argparse
import collections
import hashlib
import html
import itertools
import json
import os
import re
import shutil
import subprocess
import sys
import time
import unicodedata
from difflib import SequenceMatcher
from pathlib import Path

ENGINE = "2026-12-23g"                       # part of the cache key: bump when results would change
TYPES = (".pdf", ".docx", ".txt", ".md")
KEEP_DAYS = 30
MAX_MB = 300
_NO_WINDOW = 0x08000000 if os.name == "nt" else 0


class CompareError(Exception):
    """A plain message for the user."""


# ══════════════════════════════════════════════════════════════════════════════
# 1. Reading
# ══════════════════════════════════════════════════════════════════════════════
class Doc:
    def __init__(self, name):
        self.name, self.pages = name, 0
        self.lines = []            # (text, page, style) - style: "" (a line) or whole: "h1".."h9" | "li" | "row" | "p"
        self.starts = {}           # line index -> CSI number taken from a page header / footer
        self.titles = {}           # CSI number -> section title taken from a page header
        self.furniture = []        # distinct header / footer lines taken off
        self.ocr, self.unread, self.notes = [], [], []
        self.tables, self.pictures = [], []
        self.rules, self.images, self.page_keys = {}, {}, {}     # per page: drawn lines, picture boxes, its text
        self.headed = {}           # page -> addendum number, where "ADDENDUM NO. 1" is the page header


_ADD_HEAD = re.compile(r"^ADDENDUM\s*(?:NO\.?|NUMBER|#)?\s*[:#]?\s*(\d{1,3}|ONE|TWO|THREE|FOUR|FIVE|SIX|SEVEN|EIGHT|NINE|TEN)\b(.{0,60})$", re.I)
_NUMBER = {w: str(n) for n, w in enumerate("ONE TWO THREE FOUR FIVE SIX SEVEN EIGHT NINE TEN".split(), 1)}


def addendum_no(t: str) -> str:
    """"1" for a heading like "ADDENDUM NO. 1", "" for anything else (a sentence that mentions one, a contents line)."""
    m = _ADD_HEAD.match(t.strip())
    if not m or "..." in t or t.rstrip().endswith((".", ",", ";")) or len(m[2].split()) > 6 or not (t[:8].isupper() or not m[2].strip(" -–—:|")):
        return ""
    return _NUMBER.get(m[1].upper(), m[1].lstrip("0") or "0")


def _tidy(s: str) -> str:
    # U+FFFE / U+0002: how PDFium marks a hyphen at a line end
    s = s.replace("\ufffe", "-").replace("\x02", "-").replace("\u00ad", "").replace("\u00a0", " ")
    return re.sub(r"[ \t]+", " ", re.sub(r"[\x00-\x08\x0b-\x1f]", " ", s)).strip()


def _tesseract():
    local = os.environ.get("LOCALAPPDATA", "")
    for c in (shutil.which("tesseract"), local and os.path.join(local, "Programs", "Tesseract-OCR", "tesseract.exe"),
              r"C:\Program Files\Tesseract-OCR\tesseract.exe", r"C:\Program Files (x86)\Tesseract-OCR\tesseract.exe"):
        if c and os.path.isfile(c):
            return c
    return None


def _unreadable(text: str) -> bool:
    """No text layer, or one that is mostly rubbish (fonts without a letter map)."""
    t = re.sub(r"\s", "", text)
    if len(t) < 25:
        return True
    odd = sum(1 for c in t if c == "\ufffd" or unicodedata.category(c) in ("Co", "Cn"))
    return odd > len(t) * 0.2


def read_pdf(path: Path, say, ocr: bool) -> Doc:
    import pypdfium2 as pdfium
    doc = Doc(path.name)
    try:
        pdf = pdfium.PdfDocument(path.read_bytes())
    except Exception as e:  # noqa: BLE001
        if "password" in str(e).lower():
            raise CompareError(f"{path.name} is password-protected. Save a copy without the password first.") from e
        raise CompareError(f"{path.name} could not be opened as a PDF.") from e
    pages, need = [], []
    doc.pages = len(pdf)
    for i in range(len(pdf)):
        page = pdf[i]
        tp = page.get_textpage()
        raw = tp.get_text_range()
        tp.close()
        seen = 0
        for o in itertools.islice(page.get_objects(max_depth=2), 9000):
            seen += 1
            if o.type == 2:
                doc.rules[i + 1] = doc.rules.get(i + 1, 0) + 1
            elif o.type == 3:
                doc.images.setdefault(i + 1, []).append(tuple(o.get_bounds()))
        if _unreadable(raw) and seen:
            need.append(i)                           # something is drawn there, but not as text
        pages.append([x for x in (_tidy(s) for s in raw.splitlines()) if x])
        page.close()
        if i % 25 == 0:
            say(f"reading {path.name}: page {i + 1:,} of {doc.pages:,}")
    exe = _tesseract() if ocr and need else None
    if need and exe:
        import pytesseract
        from concurrent.futures import ThreadPoolExecutor
        pytesseract.pytesseract.tesseract_cmd = exe

        def one(img):
            try:
                return pytesseract.image_to_string(img, lang="eng", timeout=180)
            except Exception:  # noqa: BLE001 - this page stays on the unread list
                return ""
        with ThreadPoolExecutor(max(1, min(4, (os.cpu_count() or 2) // 2))) as pool:
            for at in range(0, len(need), 8):        # a few pages at a time: page pictures are big
                part = need[at:at + 8]
                say(f"reading scanned pages of {path.name} (OCR): {at + 1:,} of {len(need):,}")
                pics = []
                for i in part:
                    page = pdf[i]
                    scale = min(300 / 72, 5000 / max(page.get_width(), page.get_height(), 1))
                    pics.append(page.render(scale=scale).to_pil().convert("L"))
                    page.close()
                for i, text in zip(part, pool.map(one, pics)):
                    got = [x for x in (_tidy(s) for s in text.splitlines()) if x]
                    if len("".join(got)) >= 25:
                        pages[i] = got
                        doc.ocr.append(i + 1)
                    else:
                        doc.unread.append(i + 1)
    else:
        doc.unread = [i + 1 for i in need]
        if need and ocr:
            doc.notes.append("Tesseract OCR isn't installed, so scanned pages couldn't be read.")
    pdf.close()
    _strip_furniture(doc, pages)
    by = collections.defaultdict(list)
    for t, p, _s in doc.lines:
        by[p].append(t)
    doc.page_keys = {p: key(" ".join(v)) for p, v in by.items()}
    return doc


def read_docx(path: Path, say) -> Doc:
    """Paragraphs and tables in reading order. Tracked insertions count as text and tracked
    deletions don't (as if all changes were accepted)."""
    import io

    from docx import Document
    say(f"reading {path.name}")
    try:
        d = Document(io.BytesIO(path.read_bytes()))
    except Exception as e:  # noqa: BLE001
        raise CompareError(f"{path.name} could not be opened as a Word document.") from e
    W = "{http://schemas.openxmlformats.org/wordprocessingml/2006/main}"
    styles = {s.style_id: (s.name or "") for s in d.styles}
    doc, tracked = Doc(path.name), 0

    def text(el):
        nonlocal tracked
        out = []

        def walk(e):
            nonlocal tracked
            for c in e:
                tag = str(c.tag)
                if tag in (W + "del", W + "moveFrom"):
                    tracked += 1
                elif tag.endswith("}Fallback") or tag == W + "p":
                    continue                           # a second copy / a text box's own paragraph
                elif tag == W + "t":
                    out.append(c.text or "")
                elif tag in (W + "tab", W + "br", W + "cr"):
                    out.append(" ")
                elif tag == W + "noBreakHyphen":
                    out.append("-")
                else:
                    if tag in (W + "ins", W + "moveTo"):
                        tracked += 1
                    walk(c)
        walk(el)
        return _tidy("".join(out))

    def para(p):
        t = text(p)
        ppr, style = p.find(W + "pPr"), "p"
        if ppr is not None:
            ps = ppr.find(W + "pStyle")
            m = re.match(r"heading (\d)", styles.get(ps.get(W + "val"), "").lower()) if ps is not None else None
            style = "h" + m[1] if m else ("li" if ppr.find(W + "numPr") is not None else "p")
        if t:
            doc.lines.append((t, 0, style))
        for box in p.iter(W + "txbxContent"):
            if not any(str(a.tag).endswith("}Fallback") for a in box.iterancestors()):
                for q in box.findall(W + "p"):
                    para(q)

    def block(parent):
        for el in parent:
            if el.tag == W + "p":
                para(el)
            elif el.tag == W + "tbl":
                title, rows = (doc.lines[-1][0][:90] if doc.lines else ""), []
                for row in el.iter(W + "tr"):
                    cells = [" ".join(x for x in (text(p) for p in c.iter(W + "p")) if x) for c in row.findall(W + "tc")]
                    if any(cells):
                        doc.lines.append((" | ".join(cells), 0, "row"))
                        rows.append(cells)
                if len(rows) > 1 and max(map(len, rows)) > 1:
                    wide = max(map(len, rows))
                    doc.tables.append({"pages": [0], "title": title, "top": False, "rows": [r + [""] * (wide - len(r)) for r in rows]})
            elif el.tag in (W + "sdt", W + "sdtContent", W + "ins"):
                block(el)
    block(d.element.body)
    if tracked:
        doc.notes.append(f"{path.name} has tracked changes; it was read as if they were all accepted.")
    if any(s == "li" for _t, _p, s in doc.lines):
        doc.notes.append(f"{path.name} uses Word's automatic numbering, which isn't stored as text, so its list numbers "
                         "aren't shown or compared.")
    return doc


def read_text(path: Path) -> Doc:
    raw = path.read_bytes()
    if b"\0" in raw[:4096] and not raw[:2] in (b"\xff\xfe", b"\xfe\xff"):
        raise CompareError(f"{path.name} is not a text file.")
    for enc in ("utf-16" if raw[:2] in (b"\xff\xfe", b"\xfe\xff") else "utf-8-sig", "cp1252", "latin-1"):
        try:
            t = raw.decode(enc)
            break
        except UnicodeDecodeError:
            continue
    doc = Doc(path.name)
    for s in t.splitlines():
        m = re.match(r"(#{1,6})\s+(.*)", s) if path.suffix.lower() == ".md" else None
        s2 = _tidy(m[2] if m else s)
        if s2:
            doc.lines.append((s2, 0, "h" + str(len(m[1])) if m else ""))
    return doc


def read_any(path: Path, say=lambda s: None, ocr: bool = True) -> Doc:
    ext = path.suffix.lower()
    if ext == ".doc":
        raise CompareError(f"{path.name} is an old Word file. Open it in Word, save it as .docx, and compare that.")
    if ext not in TYPES:
        raise CompareError(f"{path.name}: only PDF, Word (.docx) and text files can be compared.")
    if path.stat().st_size > MAX_MB * 1e6:
        raise CompareError(f"{path.name} is over {MAX_MB} MB.")
    doc = read_pdf(path, say, ocr) if ext == ".pdf" else read_docx(path, say) if ext == ".docx" else read_text(path)
    if not doc.lines:
        raise CompareError(f"No text could be read from {path.name}." + (
            " It looks scanned, and OCR found nothing or isn't installed." if doc.unread else ""))
    return doc


# ---- running headers and footers ------------------------------------------------
_CSI = r"\d{2}[ .\-]?\d{2}[ .\-]?\d{2}(?:\.\d{1,3})?"
_SEC_LINE = re.compile(rf"^SECTION\s+({_CSI}|\d{{5}}[A-Z]?)(?!\d)\s*[-–—:.]*\s*(.*)$", re.I)
_PAGE_ID = re.compile(rf"(?:^|\s)({_CSI})\s*[-–—/]\s*\d{{1,3}}(?!\d)")
_PAGE_NO = re.compile(r"^[-– ]*(?:page\s*)?(?:#|[ivxl]+)(?:\s*(?:of|/|-)\s*#)*[-– ]*$")
_PAGE_ID_LINE = re.compile(rf"^{_CSI}\s*[-–—/]\s*\d{{1,3}}(?!\d)(?:\s+[\d./\-]+)?$")       # "07 52 16 - 3 26010.00"
_LEADER = re.compile(r"^(.*?\w.*?)\s*(?:[.…]\s?){4,}\s*(\d{1,4})$")                                # "Summary of Work ........ 12"
TOP, BOTTOM = 5, 4


def _caps(s: str) -> bool:
    return (s.upper() == s and len(s) < 90 and bool(re.search(r"[A-Z]{3}", s)) and not re.match(r"(PART|END|SECTION)\b", s)
            and not _MARK.match(s) and not _PAGE_ID.search(s))


def csi(s: str) -> str:
    m = re.match(r"(\d{2})[ .\-]?(\d{2})[ .\-]?(\d{2})((?:\.\d{1,3})?)$", s.strip())
    return f"{m[1]} {m[2]} {m[3]}{m[4]}" if m else s.strip().upper()


def _shape(s: str) -> str:
    return re.sub(r"\s+", " ", re.sub(r"\d+", "#", s.lower())).strip()


def _strip_furniture(doc: Doc, pages: list):
    """A running header or footer is a line at the same height on three pages or more, the same
    each time or with a number that counts the pages. "PART 1 GENERAL" and numbered paragraphs
    never are. Nothing goes missing unseen: every line taken off is listed in the report."""
    def spots(p):                                      # (zone, distance from the page's edge, line number)
        return [(0, k, k) for k in range(min(TOP, len(p)))] + [(1, len(p) - 1 - k, k) for k in range(max(TOP, len(p) - BOTTOM), len(p))]

    def numbers(s):
        return [int(x) for x in re.findall(r"\d{1,9}", s)]

    def may_run(line):                                 # numbered paragraphs and part headings never run
        return not _MARK.match(line) and not re.match(r"(PART|END OF)\s", line)
    inside = collections.Counter(_shape(x) for p in pages for x in p[TOP:len(p) - BOTTOM])       # not at an edge
    index = []                                         # per page: {(zone, shape): [(distance, numbers)]}
    for p in pages:
        at = collections.defaultdict(list)
        for z, e, k in spots(p):
            if may_run(p[k]):
                at[z, _shape(p[k])].append((e, numbers(p[k])))
        index.append(at)
    runs = collections.Counter()                       # (zone, shape) -> pages where it repeats
    for i, at in enumerate(index):
        for zs, mine in at.items():
            for j in (i - 2, i - 1, i + 1, i + 2):
                if 0 <= j < len(index) and any(
                        abs(e - e2) <= 1 and all(y == x or y - x == j - i for x, y in zip(n, n2))
                        for e, n in mine for e2, n2 in index[j].get(zs, ())):
                    runs[zs] += 1
                    break
    seen = collections.Counter()
    first = {}
    contents = False
    # Section titles in the page header. A line in capitals beside "SECTION 07 52 16" that only
    # ever goes with that one section is its title (the project's name goes with many).
    of_page, caps, homes = [], [], collections.defaultdict(set)
    for p in pages:
        at = next((k for k, x in enumerate(p[:TOP]) if _SEC_LINE.match(x)), None)
        sec = csi(_SEC_LINE.match(p[at])[1]) if at is not None else None
        near = [] if sec is None else [k for k in (at - 1, at + 1, at + 2) if 0 <= k < min(len(p), TOP) and _caps(p[k])]
        of_page.append(sec)
        caps.append(near)
        for k in near:
            homes[key(p[k])].add(sec)
    for i, p in enumerate(pages):
        if of_page[i] and of_page[i] not in doc.titles:
            t = next((p[k] for k in caps[i] if len(homes[key(p[k])]) == 1), None)
            if t:
                doc.titles[of_page[i]] = t.strip(" -–—")
    for i, p in enumerate(pages):
        found = None
        keep = []
        title = key(doc.titles.get(of_page[i], "")) if of_page[i] else ""
        edge = {k: z for z, _e, k in spots(p)}
        for k, line in enumerate(p):
            sh = _shape(line)
            drop = False
            if k in edge and may_run(line):
                words = len(re.findall(r"[a-z]", sh)) >= 3
                drop = bool(_PAGE_ID_LINE.match(line)) or bool(k < TOP and of_page[i] and (
                    _SEC_LINE.match(line) and (seen[sh] or i + 1 < len(pages) and of_page[i + 1] == of_page[i])
                    or title and key(line) == title)) or (
                    runs[edge[k], sh] >= 3 and inside[sh] <= runs[edge[k], sh] * 0.2 and (words or bool(_PAGE_NO.match(sh)) or bool(_PAGE_ID.search(line))))
            if drop:
                if addendum_no(line):
                    doc.headed[i + 1] = addendum_no(line)
                m = _SEC_LINE.match(line) or _PAGE_ID.search(line)
                if m and found is None:
                    found = csi(m[1])
                if not seen[sh]:
                    first[sh] = line
                seen[sh] += 1
            else:
                keep.append(line)
        if found:
            doc.starts[len(doc.lines)] = found
        # a contents page: its page numbers move with every revision
        toc = [m for m in map(_LEADER.match, keep) if m]
        if len(toc) >= 5 and all(int(a[2]) <= int(b[2]) for a, b in zip(toc, toc[1:])):
            keep = [m[1] if (m := _LEADER.match(x)) else x for x in keep]
            contents = True
        doc.lines += [(x, i + 1, "") for x in keep]
    if contents:
        doc.notes.append(f"Page numbers in the contents list of {doc.name} were not compared.")
    doc.furniture = [(first[s], n) for s, n in seen.most_common()]


# ══════════════════════════════════════════════════════════════════════════════
# 2. Sections
# ══════════════════════════════════════════════════════════════════════════════
class Section:
    def __init__(self, sid, title="", page=0):
        self.id, self.title, self.page, self.lines, self.units = sid, title, page, [], []
        self.eaten = None          # (place, line): the line of the text that was taken as the title

    @property
    def name(self):
        return (self.id + (" " + self.title if self.title else "")).strip()


_WORD_HEAD = re.compile(r"^(ARTICLE|CHAPTER|SECTION|APPENDIX|EXHIBIT|ATTACHMENT|SCHEDULE|DIVISION|PART)\s+"
                        r"([IVXLCDM]+|\d+(?:\.\d+)*|[A-Z])\b[\s.:\-–—]*(.{0,90})$", re.I)
_NUM_HEAD = re.compile(r"^(\d{1,2}(?:\.\d{1,2})?)\.?\s+([A-Z][A-Za-z0-9 ,/&\-()'’]{2,70})$")
FRONT = "Front pages"


def _csi_heads(doc: Doc) -> dict:
    """line index -> (number, title) for every CSI section start."""
    heads, per_page = {}, collections.Counter()
    for i, (t, p, _s) in enumerate(doc.lines):
        m = _SEC_LINE.match(t)
        if m and len(t) < 110 and not re.search(r"[.,;]$|\.{4}", t):
            near = [x[0] for x in doc.lines[i + 1:i + 9]]
            if t.startswith("SECTION") or any(re.match(r"(PART\s+1\b|1\.0?1\s)", x, re.I) for x in near):
                heads[i] = (csi(m[1]), m[2].strip(" -–—:"))
                per_page[p] += 1
    for i in [i for i in heads if doc.lines[i][1] and per_page[doc.lines[i][1]] >= 4]:
        del heads[i]                                   # a list of sections (contents), not their starts
    if not any(p for _t, p, _s in doc.lines):          # Word / text: a run of headings with nothing between
        order = sorted(heads)
        runs = [i for n, i in enumerate(order) if (n + 1 < len(order) and order[n + 1] - i <= 2)
                or (n and i - order[n - 1] <= 2)]
        if len(runs) >= 4:
            for i in runs[:-1]:
                heads.pop(i, None)
    for i, n in doc.starts.items():
        if i not in heads:
            heads[i] = (n, "")
    return heads


def _other_heads(doc: Doc, how: str) -> dict:
    heads, per_page = {}, collections.Counter()
    for i, (t, p, s) in enumerate(doc.lines):
        got = None
        if "...." in t:
            continue
        if how == "style" and s in ("h1", "h2"):
            m = re.match(r"(?:(?:ARTICLE|SECTION|CHAPTER|PART)\s+)?([\dIVX]+(?:\.\d+)*)[.):\s]+(.*)", t)
            got = (m[1], m[2]) if m else (t[:80], "")
        elif how == "word":
            m = _WORD_HEAD.match(t)
            if m and not re.search(r"[,;]$", t) and (t[:4].isupper() or s.startswith("h")):
                got = (f"{m[1].title()} {m[2].upper()}", m[3].strip())
        elif how == "number":
            m = _NUM_HEAD.match(t)
            if m and "." in m[1]:
                got = (m[1], m[2].strip())
        if got:
            heads[i] = got
            per_page[p] += 1
    later = collections.Counter(h[0] for h in heads.values())
    for i in list(heads):                               # contents pages list what comes again later
        if doc.lines[i][1] and per_page[doc.lines[i][1]] >= 6 and later[heads[i][0]] > 1:
            later[heads[i][0]] -= 1
            del heads[i]
    return heads


def cut(docs: list) -> tuple:
    """(how, [sections of each doc]). Both files are cut the same way."""
    for how in ("csi", "style", "word", "number", "whole"):
        heads = [_csi_heads(d) if how == "csi" else {} if how == "whole" else _other_heads(d, how) for d in docs]
        if how == "whole" or all(len({h[0] for h in hh.values()}) >= (1 if how == "csi" else 2) for hh in heads):
            break
    return how, [_cut_one(d, h, how) for d, h in zip(docs, heads)]


def _cut_one(doc: Doc, heads: dict, how: str) -> dict:
    out, cur = {}, None

    def begin(sid, title, page):
        nonlocal cur
        if sid not in out:
            out[sid] = Section(sid, title, page)
        cur = out[sid]
        if title and not cur.title:
            cur.title = title
    if how == "csi":
        heads = {i: (n, t or doc.titles.get(n, "")) for i, (n, t) in heads.items()}
    begin("Document" if how == "whole" else FRONT, "", 1)
    ask_title = 0
    for i, (t, p, s) in enumerate(doc.lines):
        h = heads.get(i)
        if h:
            if h[0] != cur.id:
                begin(h[0], h[1], p)
                ask_title = 3 if how == "csi" and not cur.title else 0
            if i not in doc.starts or _SEC_LINE.match(t):
                if how == "csi" and _SEC_LINE.match(t):
                    continue                            # the heading line itself: number is the id
                if how != "csi":
                    continue
        if ask_title and not cur.title:
            ask_title -= 1
            if _caps(t):
                cur.title = t.strip(" -–—")
                cur.eaten = (len(cur.lines), (t, p, s))
                continue
        cur.lines.append((t, p, s))
    return {k: v for k, v in out.items() if v.lines or k not in (FRONT,)}


# ══════════════════════════════════════════════════════════════════════════════
# 3. Sentences
# ══════════════════════════════════════════════════════════════════════════════
class Unit:
    __slots__ = ("text", "label", "where", "page", "key", "soft", "full")

    def __init__(self, text, label, where, page):
        self.text, self.label, self.where, self.page = text, label, where, page
        self.key = key(text)
        self.soft = soft_key(text)
        self.full = key((label + " " + text).strip())


_SAME = str.maketrans({"’": "'", "‘": "'", "`": "'", "′": "'", "”": '"', "“": '"', "″": '"', "–": "-", "—": "-",
                       "−": "-", "‐": "-", "‑": "-", "⁄": "/", "•": " ", "·": " ", "▪": " ", "\uf0b7": " "})


def key(s: str) -> str:
    """The same for two sentences that say the same thing: spacing, line-end hyphens and curly
    quotes don't matter. Letters, numbers and punctuation do. "1 1/2" never equals "11/2"."""
    s = unicodedata.normalize("NFKC", s.replace("½", " 1/2").replace("¼", " 1/4").replace("¾", " 3/4")).translate(_SAME)
    s = re.sub(r"(?<=[A-Za-z])-\s?(?=[A-Za-z])", "", s)
    s = re.sub(r"(?<=\d)\s+(?=\d)", "_", s)
    return re.sub(r"\s+", "", s)


def soft_key(s: str) -> str:
    """As key(), without capitals and without punctuation that isn't beside a digit."""
    return re.sub(r"(?<!\d)[^\w$%#<>=+\-/](?!\d)", "", key(s).lower())


_ROMAN = r"(?:i{1,3}|iv|vi{0,3}|ix|x)"
_MARK = re.compile(rf"^(PART\s+\d+|\d{{1,2}}\.\d{{1,2}}(?:\.\d+)*\.?(?=\s+[A-Z\"“(])|[A-Z]\.|\(?\d{{1,3}}[.)]|\(?(?:[a-z]|{_ROMAN})[.)]"
                   r"|[•·▪◦‣\uf0b7*]|[-–—o](?=\s+[A-Z]))\s+(?=\S)")
_ABBR = {"no.", "nos.", "fig.", "sec.", "approx.", "min.", "max.", "in.", "ft.", "lb.", "lbs.", "inc.", "co.", "corp.", "st.",
         "dr.", "mr.", "mrs.", "ms.", "vs.", "e.g.", "i.e.", "etc.", "art.", "par.", "ga.", "sq.", "dia.", "std.", "ref.", "u.s."}
_END = re.compile(r"(?<=[.;?!])[\"”')\]]?\s+(?=[A-Z0-9\"“(\[])")


def sentences(t: str) -> list:
    out, at = [], 0
    for m in _END.finditer(t):
        if t[at:m.start()].split()[-1:] and t[at:m.start()].split()[-1].lower().strip("(\"") in _ABBR:
            continue
        out.append(t[at:m.end()].strip())
        at = m.end()
    out.append(t[at:].strip())
    return [x for x in out if x]


def _level(mark: str) -> int:
    if mark.upper().startswith("PART"):
        return 0
    if re.match(r"\d+\.\d", mark):
        return 1
    if re.match(r"[A-Z]\.", mark):
        return 2
    if re.match(r"\(?\d+\.", mark):
        return 3
    if re.match(r"\(?[a-z]+\.", mark):
        return 4
    if re.match(r"\(?\d+\)", mark):
        return 5
    return 6 if re.match(r"\(?[a-z]+\)", mark) else 7


def _wrapped(mark: str, path: dict, before: str) -> bool:
    """Is this "12." the end of the sentence above ("... Section 01 60" / "00. Submit ...") and not
    a list number? Yes when it doesn't carry on the list and the line above is unfinished."""
    m = re.match(r"\(?(?:(\d+)|([A-Za-z]))[.)]$", mark)
    if not m or not before or re.search(r"[.:;!?\"”)]$", before):
        return False
    if (m[1] or "").startswith("0"):
        return True
    n = int(m[1]) if m[1] else ord(m[2].lower()) - 96
    last = path.get(_level(mark), "0")
    last = int(last) if last.isdigit() else ord(last[0].lower()) - 96 if last else 0
    return n != 1 and not last < n <= last + 3


def units(sec: Section) -> list:
    clauses, path = [], {}
    before = ""
    for t, p, s in sec.lines:
        m = _MARK.match(t)
        if m and not s and _wrapped(m[1].strip(), path, before):
            m = None
        before = t
        if m:
            mark, rest = m[1].strip(), t[m.end():]
            lv = _level(mark)
            for k in [k for k in path if k >= lv]:
                del path[k]
            if lv < 7:
                path[lv] = mark.strip("().")
            where = ".".join(path[k] for k in sorted(path) if k) if any(path) else path.get(0, "")
            clauses.append([mark, where, p, rest])
        elif not clauses or s:                          # Word paragraphs and table rows stand alone
            clauses.append(["", ".".join(path[k] for k in sorted(path) if k) or path.get(0, ""), p, t])
        else:
            c = clauses[-1]
            c[3] += ("" if re.search(r"[A-Za-z]-$", c[3]) and t[:1].islower() else " ") + t
    out = []
    for mark, where, p, text in clauses:
        for n, x in enumerate(sentences(text)):
            out.append(Unit(x, mark if n == 0 else "", where, p))
    return [u for u in out if u.key]


# ══════════════════════════════════════════════════════════════════════════════
# 4. Comparing
# ══════════════════════════════════════════════════════════════════════════════
def _words(s: str) -> list:
    return re.findall(r"\S+", s)


def _bag(u: Unit):
    return collections.Counter(re.findall(r"[a-z]+|\d[\d.,/]*|\S", u.text.lower()))


def _close(a, b) -> float:
    n = sum(a.values()) + sum(b.values())
    return 2 * sum((a & b).values()) / n if n else 0.0


def _pair(old: list, new: list) -> list:
    """[(old or None, new or None)] in order: which old sentence became which new one."""
    if not old or not new or len(old) * len(new) > 90_000:
        return [(o, None) for o in old] + [(None, n) for n in new]
    A, B = [_bag(o) for o in old], [_bag(n) for n in new]
    lone = len(old) == len(new) == 1
    H, W = len(old), len(new)
    sim = [[0.0] * W for _ in range(H)]
    for i in range(H):
        for j in range(W):
            s = _close(A[i], B[j])
            sim[i][j] = s if s >= (0.3 if lone else 0.5) else -1
    best = [[0.0] * (W + 1) for _ in range(H + 1)]
    for i in range(H - 1, -1, -1):
        for j in range(W - 1, -1, -1):
            best[i][j] = max(best[i + 1][j], best[i][j + 1], best[i + 1][j + 1] + sim[i][j] if sim[i][j] > 0 else 0)
    out, i, j = [], 0, 0
    while i < H and j < W:
        if sim[i][j] > 0 and best[i][j] == best[i + 1][j + 1] + sim[i][j]:
            out.append((old[i], new[j]))
            i, j = i + 1, j + 1
        elif best[i][j] == best[i + 1][j]:
            out.append((old[i], None))
            i += 1
        else:
            out.append((None, new[j]))
            j += 1
    return out + [(o, None) for o in old[i:]] + [(None, n) for n in new[j:]]


JOIN = 15                                    # sentences or list items put together at most


def _same_split_differently(old: list, new: list) -> tuple:
    """Take out sentences that are the same words cut in other places (a wrapped line that began
    with "12." read as a list number, for example). Returns (old left, new left, pairs)."""
    pairs, i, left_o = [], 0, []
    new = list(new)

    def said(us):
        return key(" ".join(u.label + " " + u.text for u in us))
    ko, kn = [u.full.replace("_", "") for u in old], [u.full.replace("_", "") for u in new]
    while i < len(old):
        hit, want = None, ""
        for a in range(1, min(JOIN, len(old) - i) + 1):
            want += ko[i + a - 1]
            for j in range(len(new)):
                if not (want.startswith(kn[j]) or kn[j] == want):
                    continue
                got = ""
                for b in range(1, min(JOIN, len(new) - j) + 1):
                    got += kn[j + b - 1]
                    if len(got) >= len(want):
                        break
                if got == want and said(old[i:i + a]) == said(new[j:j + b]):
                    hit = (a, j, b)
                    break
            if hit:
                break
        if hit:
            a, j, b = hit
            pairs.append((old[i:i + a], new[j:j + b]))
            del new[j:j + b], kn[j:j + b]
            i += a
        else:
            left_o.append(old[i])
            i += 1
    return left_o, new, pairs


MONTH = r"(?:jan|feb|mar|apr|may|jun|jul|aug|sep|oct|nov|dec)[a-z]*\.?\s+\d+"
_FLAGS = (("money", re.compile(r"\$\s?[\d,.]+", re.I)),
          ("date", re.compile(rf"\b{MONTH}|\b\d{{1,2}}/\d{{1,2}}/\d{{2,4}}\b|\b\d+\s+(?:calendar |working |business )?days?\b", re.I)),
          ("standard", re.compile(r"\b(?:ASTM|ANSI|NFPA|UL|FM|ASCE|AISC|ACI|AAMA|SMACNA|NRCA|ASHRAE|IBC|FBC|OSHA|TAS)\b(?:\s+[A-Z]?-?\d[\w.\-]*)?")),
          ("obligation", re.compile(r"\b(?:shall|must|should|may|will|not|no|never|only|except|unless|required|prohibited|"
                                    r"permitted|allowed|minimum|maximum|least|equal|approved|optional)\b", re.I)),
          ("number", re.compile(r"\d")))


def _marked(a: str, b: str) -> list:
    """Word by word: [[op, words]...]. op: " " same, "-" old, "+" new."""
    x, y = _words(a), _words(b)
    kx, ky = [key(w) or w for w in x], [key(w) or w for w in y]
    out = []
    for op, i1, i2, j1, j2 in SequenceMatcher(None, kx, ky, autojunk=False).get_opcodes():
        if op == "equal":
            out.append([" ", " ".join(y[j1:j2])])
            continue
        if i2 > i1:
            out.append(["-", " ".join(x[i1:i2])])
        if j2 > j1:
            out.append(["+", " ".join(y[j1:j2])])
    return out


def _flags(kind: str, *texts) -> list:
    if kind == "changed":
        a, b = texts
        return [n for n, r in _FLAGS if sorted(r.findall(a)) != sorted(r.findall(b)) or
                (n == "number" and re.findall(r"[\d.,/]*\d", a) != re.findall(r"[\d.,/]*\d", b))]
    return [n for n, r in _FLAGS[:3] if r.search(texts[0])]


def compare(old: Doc, new: Doc, say=lambda s: None) -> dict:
    say("matching sections")
    how, (so, sn) = cut([old, new])
    for s in list(so.values()) + list(sn.values()):
        s.units = units(s)
    pairs = [(so[k], sn[k]) for k in so if k in sn]
    for a, b in pairs:           # a cover page wrapped another way: a different line was taken as its title. Put them back
        if a.title and b.title and soft_key(a.title) != soft_key(b.title):
            text = {id(s): soft_key(" ".join([s.title] + [x[0] for x in s.lines])) for s in (a, b)}
            if (a.eaten and soft_key(a.title) in text[id(b)]) or (b.eaten and soft_key(b.title) in text[id(a)]):
                for s in (a, b):
                    if s.eaten:
                        s.lines.insert(*s.eaten)
                        s.eaten = None
                    s.units = units(s)
                a.title = b.title
    only_o, only_n = [s for k, s in so.items() if k not in sn], [s for k, s in sn.items() if k not in so]
    renamed = []
    for a in list(only_o):                               # same text under another number
        ka = {u.key for u in a.units if len(_words(u.text)) >= 5}            # not "PART 1 GENERAL"
        best = max(only_n, key=lambda b: len(ka & {u.key for u in b.units}), default=None) if ka else None
        if best:
            kb = {u.key for u in best.units if len(_words(u.text)) >= 5}
            if len(ka & kb) >= 3 and len(ka & kb) >= 0.5 * max(len(ka), len(kb)):
                pairs.append((a, best))
                renamed.append([a.name, best.name])
                only_o.remove(a)
                only_n.remove(best)
    order = {id(s): i for i, s in enumerate(sn.values())}
    pairs.sort(key=lambda p: order[id(p[1])])
    renamed += [[a.name, b.name] for a, b in pairs if a.id == b.id and a.title and b.title and soft_key(a.title) != soft_key(b.title)]
    changes, renumbered = [], []
    same_o = same_n = 0

    def add(kind, sec, o, n):
        c = {"kind": kind, "section": sec.name, "id": sec.id}
        if o:
            c.update(old=o.text, old_where=o.where, old_page=o.page)
        if n:
            c.update(new=n.text, new_where=n.where, new_page=n.page)
        if o and n:
            if o.soft == n.soft:
                c["kind"] = "minor"
                c["flags"] = []
            else:
                c["marked"] = _marked(o.text, n.text)
                c["flags"] = _flags("changed", o.text, n.text)
        else:
            c["flags"] = _flags(kind, (o or n).text)
        changes.append(c)

    for a, b in pairs:
        say(f"comparing section {b.name[:60]}")
        ops = SequenceMatcher(None, [u.key for u in a.units], [u.key for u in b.units], autojunk=False).get_opcodes()
        for op, i1, i2, j1, j2 in ops:
            if op == "equal":
                same_o += i2 - i1
                same_n += j2 - j1
                for o, n in zip(a.units[i1:i2], b.units[j1:j2]):
                    if o.label != n.label and (o.label or n.label):
                        renumbered.append([b.name, o.where or o.label, n.where or n.label, n.text[:70]])
                continue
            lo, ln, same = _same_split_differently(a.units[i1:i2], b.units[j1:j2])
            same_o += sum(len(x) for x, _ in same)
            same_n += sum(len(y) for _, y in same)
            for o, n in _pair(lo, ln):
                add("changed" if o and n else "removed" if o else "added", b if n else a if a.name == b.name else b, o, n)
    for s in only_o:
        for u in s.units:
            add("removed", s, u, None)
    for s in only_n:
        for u in s.units:
            add("added", s, None, u)
    # moved: the same sentence taken out in one place and put in at another
    gone = collections.defaultdict(list)
    for c in changes:
        if c["kind"] == "removed" and len(_words(c["old"])) >= 5:
            gone[key(c["old"])].append(c)
    for c in changes:
        if c["kind"] == "added" and gone.get(key(c["new"])):
            o = gone[key(c["new"])].pop(0)
            c.update(kind="moved", old=o["old"], old_where=o.get("old_where"), old_page=o.get("old_page"),
                     old_section=o["section"], flags=[])
            o["kind"] = "gone"
    changes = [c for c in changes if c["kind"] != "gone"]
    count = collections.Counter(c["kind"] for c in changes)
    total_o, total_n = (sum(len(s.units) for s in d.values()) for d in (so, sn))
    both = count["changed"] + count["minor"] + count["moved"]
    adds_up = (same_o + both + count["removed"] == total_o) and (same_n + both + count["added"] == total_n)
    # how much of the shorter file is in the other one, short boilerplate ("PART 1 GENERAL") left out
    long_o, long_n = ([u.key for s in d.values() for u in s.units if len(_words(u.text)) >= 5] for d in (so, sn))
    kept = sum((collections.Counter(long_o) & collections.Counter(long_n)).values())
    near = sum(1 for c in changes if c["kind"] in ("changed", "minor") and len(_words(c["new"])) >= 5)
    short = max(1, min(len(long_o), len(long_n)))
    related = {"same": round(kept / short, 3), "alike": round(min(1.0, (kept + near) / short), 3)}
    fo, fn = {_shape(x): x for x, _ in old.furniture}, {_shape(x): x for x, _ in new.furniture}
    r = {
        "engine": ENGINE, "cut_by": how, "same": same_n, "adds_up": adds_up, "related": related,
        "old": _about(old, so, total_o), "new": _about(new, sn, total_n),
        "sections_added": [s.name for s in only_n], "sections_removed": [s.name for s in only_o],
        "sections_renamed": renamed, "renumbered": renumbered, "changes": changes,
        "headers_old_only": [v for k, v in fo.items() if k not in fn][:40],
        "headers_new_only": [v for k, v in fn.items() if k not in fo][:40],
        "tables": [], "pictures": [], "addenda": None, "_secs": (so, sn),
    }
    tally(r)
    return r


def tally(r: dict):
    """Number the changes and count them (again after table text is set aside)."""
    table = {}
    r["changes"].sort(key=lambda c: c["kind"] in FOLDED)
    for n, c in enumerate(r["changes"], 1):
        c["n"] = n
        if c["kind"] not in FOLDED:
            t = table.setdefault(c["section"], {"section": c["section"]})
            t[c["kind"]] = t.get(c["kind"], 0) + 1
    r["counts"] = dict(collections.Counter(c["kind"] for c in r["changes"]))
    r["table"] = list(table.values())


FOLDED = ("table_text", "picture_text")


def is_revision(r: dict) -> bool:
    return r["related"]["same"] >= 0.25 or r["related"]["alike"] >= 0.6


def _about(d: Doc, secs: dict, n: int) -> dict:
    return {"name": d.name, "pages": d.pages, "sections": len([k for k in secs if k != FRONT]), "sentences": n,
            "words": sum(len(_words(t)) for t, _p, _s in d.lines), "ocr": d.ocr, "unread": d.unread, "notes": d.notes,
            "headers": [[t, c] for t, c in d.furniture[:60]]}


# ══════════════════════════════════════════════════════════════════════════════
# 5. Showing it
# ══════════════════════════════════════════════════════════════════════════════
KINDS = ("changed", "added", "removed", "moved", "minor")
ONLY = KINDS + ("tables", "pictures", "addenda")
_WEIGHT = {"money": 5, "obligation": 4, "date": 4, "number": 3, "standard": 3}


def _pages(nums: list) -> str:
    out, i = [], 0
    while i < len(nums):
        j = i
        while j + 1 < len(nums) and nums[j + 1] == nums[j] + 1:
            j += 1
        out.append(str(nums[i]) if i == j else f"{nums[i]}-{nums[j]}")
        i = j + 1
    return ", ".join(out[:25]) + (" ..." if len(out) > 25 else "")


def _place(c: dict) -> str:
    w = c.get("new_where") or c.get("old_where") or ""
    pg = [f"{n} p.{c[k]}" for n, k in (("old", "old_page"), ("new", "new_page")) if c.get(k)]
    return " ".join(x for x in (c["section"], w and f"para {w}", pg and "(" + ", ".join(pg) + ")") if x)


def _line(c: dict) -> str:
    head = f"#{c['n']} {c['kind'].upper()}  {_place(c)}" + (f"  [{', '.join(c['flags'])}]" if c.get("flags") else "")
    if c["kind"] == "changed":
        body = " ".join(w if op == " " else f"[-{w}-]" if op == "-" else f"{{+{w}+}}" for op, w in c["marked"])
    elif c["kind"] == "minor":
        body = f"was: {c['old']}\n   now: {c['new']}"
    elif c["kind"] == "moved":
        body = f"from {c['old_section']} {c.get('old_where') or ''}: {c['new']}"
    else:
        body = c.get("new") or c.get("old")
    return head + "\n   " + body


def weight(c: dict) -> int:
    return sum(_WEIGHT[f] for f in c.get("flags") or []) + (3 if c["kind"] == "changed" else 0)


def brief(c: dict, n: int = 150) -> str:
    """One change in a few words: "Provide a [20 -> 10] year no dollar limit"."""
    def clip(s):
        return s if len(s) <= n else s[:n].rsplit(" ", 1)[0] + " ..."
    if c["kind"] != "changed":
        return {"added": "added: ", "removed": "taken out: ", "moved": "moved: ", "minor": ""}.get(c["kind"], "") + clip(c.get("new") or c.get("old"))
    out, i, m = [], 0, c["marked"]
    while i < len(m):
        op, w = m[i]
        if op == " ":
            ws = w.split()
            first, last = not out, i == len(m) - 1
            out.append(w if len(ws) <= 9 else " ".join((["..."] + ws[-5:]) if first else ws[:5] + ["..."] if last else ws[:4] + ["..."] + ws[-4:]))
        elif op == "-" and i + 1 < len(m) and m[i + 1][0] == "+":
            out.append(f"[{clip(w)} -> {clip(m[i + 1][1])}]")
            i += 1
        else:
            out.append(f"[{'taken out' if op == '-' else 'added'}: {clip(w)}]")
        i += 1
    return " ".join(out)


def _spot(c: dict) -> str:
    w = c.get("new_where") or c.get("old_where") or ""
    return c["section"] + (f", para {w}" if w else "")


def summary(r: dict, most: int = 14) -> dict:
    """{"text": one plain sentence, "points": the differences that matter most, in words}."""
    c = r["counts"]
    tabs = [t for t in r["tables"] if t["status"] != "same"]
    parts = [f"{c[k]} sentence{'s' if c[k] != 1 else ''} {w}" for k, w in
             (("changed", "changed"), ("added", "added"), ("removed", "taken out"), ("moved", "moved")) if c.get(k)]
    if tabs:
        parts.append(f"{len(tabs)} table{'s' if len(tabs) != 1 else ''} changed")
    if r["pictures"]:
        parts.append(f"{len(r['pictures'])} picture{'s' if len(r['pictures']) != 1 else ''} or drawing{'s' if len(r['pictures']) != 1 else ''} changed")
    secs = {x["section"] for x in r["changes"] if x["kind"] not in FOLDED + ("minor",)}
    text = (", ".join(parts) + (f", in {len(secs)} section{'s' if len(secs) != 1 else ''}" if secs else "") + ".") if parts else \
        "No differences in wording, tables or pictures."
    pts = [f"New section: {s}" for s in r["sections_added"][:15]] + [f"Section taken out: {s}" for s in r["sections_removed"][:15]]
    whole = set(r["sections_added"]) | set(r["sections_removed"])
    best = sorted((x for x in r["changes"] if x["kind"] in ("changed", "added", "removed") and x["section"] not in whole),
                  key=lambda x: (-weight(x), x["n"]))
    pts += [f"{_spot(x)}: {brief(x)}  (#{x['n']})" for x in best[:most]]
    for t in tabs[:8]:
        name = f"Table \"{t['title'] or 'untitled'}\"" + (f" (p.{(t['new_pages'] or t['old_pages'])[0]})" if (t["new_pages"] or t["old_pages"])[0] else "")
        if t["status"] != "changed":
            pts.append(f"{name}: {'new table' if t['status'] == 'added' else 'taken out'}")
        for x in t["cells"][:5]:
            pts.append(f"{name}: {x['row']} / {x['col']}: {x['old'] or '(blank)'} -> {x['new'] or '(blank)'}")
        for k, w in (("rows_added", "new row"), ("rows_removed", "row taken out")):
            if t["status"] == "changed":
                pts += [f"{name}: {w}: {' | '.join(x)[:140]}" for x in t[k][:3]]
    return {"text": text[:1].upper() + text[1:], "points": pts, "more": max(0, len(best) - most)}


def cautions(r: dict) -> list:
    out = []
    for d in [x for x in (r["old"], r["new"]) if x]:
        if d["ocr"]:
            out.append(f"{d['name']}: {len(d['ocr'])} scanned page(s) were read with OCR (p. {_pages(d['ocr'])}). "
                       "Small differences there can be reading mistakes; check them by eye.")
        if d["unread"]:
            out.append(f"{d['name']}: NO TEXT could be read on p. {_pages(d['unread'])} (drawings, photos or scans). "
                       "Their wording was NOT compared, only how they look.")
        out += d["notes"]
    if r["new"] is None:
        return out
    if not r["adds_up"]:
        out.append("The sentence count does not add up, so something may be missing from this list. Don't rely on it.")
    if r["related"]["alike"] < 0.6:
        out.append(f"Only {r['related']['alike']:.0%} of the wording is alike. Check that these are two revisions of the same document.")
    if r["cut_by"] == "whole":
        out.append("No section numbers were found in both files, so they were compared as one long text.")
    return out


def _addenda_text(r: dict) -> list:
    A = r["addenda"]
    if not A:
        return []
    from doc_compare_addenda import STATUS
    order = ("problem", "not_done", "partly", "check", "replaced", "done", "ready", "notice")
    n = collections.Counter(x["status"] for x in A["items"])
    L = ["\nADDENDUM CHECK: " + "; ".join(A["names"]),
         "  " + (", ".join(f"{n[s]} {STATUS[s]}" for s in order if n[s]) or "no instructions could be read")]
    for s in order:
        for x in [x for x in A["items"] if x["status"] == s]:
            at = " ".join(y for y in (x["section"], x["para"] and "para " + x["para"]) if y)
            L.append(f"  [{STATUS[s].upper() if s in ('problem', 'not_done', 'partly') else STATUS[s]}] {x['addendum']} p.{x['page'] or '-'}"
                     f" {at}: {x['text'][:260]}" + (f"\n      -> {x['why']}" if x["why"] else ""))
    if r["new"] is not None:
        u = A["uncovered"]
        L.append(f"  Changes in the new revision that no addendum mentions: " + (", ".join(f"#{i}" for i in u[:60]) +
                 (f" and {len(u) - 60} more" if len(u) > 60 else "") if u else "none"))
    return L


def _table_text(t: dict) -> list:
    pg = "/".join(str(p[0]) for p in (t["old_pages"], t["new_pages"]) if p and p[0])
    L = [f"  Table \"{t['title'] or 'untitled'}\"" + (f" (p.{pg})" if pg else "") + ("" if t["status"] == "changed" else f": {t['status'].upper()}")]
    L += [f"    {c['row']} / {c['col']}: {c['old'] or '(blank)'} -> {c['new'] or '(blank)'}" for c in t["cells"][:30]]
    for k, w in (("rows_added", "row added"), ("rows_removed", "row removed")):
        L += [f"    {w}: {' | '.join(x)[:220]}" for x in t[k][:20 if t["status"] == "changed" else 6]]
    return L


def _picture_text(p: dict) -> str:
    pg = ", ".join(f"{n} p.{v}" for n, v in (("old", p["old_page"]), ("new", p["new_page"])) if v)
    return f"  Picture {p['n']} ({p['kind']}{', ' + pg if pg else ''}): {p['status'].upper()}" + \
        (f", {p['share']}% of it differs" if p["status"] == "changed" else "")


def render(r: dict, report: str = "", section: str = "", kind: str = "", start: int = 1, max_changes: int = 40, learned: str = "") -> str:
    c, o, n = r["counts"], r["old"], r["new"]
    first = start <= 1 and not section and not kind
    L = [f"OLD: {o['name']}  ({o['pages'] or '-'} pages, {o['sections']} sections, {o['words']:,} words)"]
    if n is None:
        L.append("NEW: not given, so the addendum was checked against the old document only.")
        L += ["CAUTION: " + x for x in cautions(r)] + _addenda_text(r)
        if report:
            L.append(f"\nFull report: {report}")
        return "\n".join(L + _ask(learned))
    L.append(f"NEW: {n['name']}  ({n['pages'] or '-'} pages, {n['sections']} sections, {n['words']:,} words)")
    tabs = [t for t in r["tables"] if t["status"] != "same"]
    if not r["changes"]:
        L.append("\nNO WORDING CHANGES: every sentence that could be read is the same in both files.")
    else:
        L.append(f"\n{c.get('changed', 0)} changed, {c.get('added', 0)} added, {c.get('removed', 0)} removed, "
                 f"{c.get('moved', 0)} moved, {c.get('minor', 0)} minor (capitals / punctuation only); "
                 f"{r['same']:,} sentences unchanged.")
    L.append(f"Tables: {len(tabs)} changed of {len(r['tables'])} compared. Pictures and drawings: {len(r['pictures'])} changed"
             f" of {r.get('pictures_compared', 0)} compared.")
    if r["adds_up"]:
        L.append(f"Check: all {o['sentences']:,} old and {n['sentences']:,} new sentences are accounted for.")
    folded = sum(c.get(k, 0) for k in FOLDED)
    if folded:
        L.append(f"({folded} of them are text inside tables or drawings, shown under TABLES or PICTURES instead.)")
    L += ["CAUTION: " + x for x in cautions(r)]
    if first:
        s = summary(r)
        if s["points"]:
            L.append("\nSUMMARY OF THE DIFFERENCES (most important first)\n  " + s["text"])
            L += ["  - " + x for x in s["points"]]
            if s["more"]:
                L.append(f"  ... and {s['more']} more below.")
    if first or kind == "addenda":
        L += _addenda_text(r)
    if first:
        for t, k in (("Sections ADDED", "sections_added"), ("Sections REMOVED", "sections_removed")):
            if r[k]:
                L.append(f"{t}: " + "; ".join(r[k][:40]))
        for a, b in r["sections_renamed"][:20]:
            L.append(f"Section renamed: {a} -> {b}")
        if r["renumbered"]:
            L.append(f"{len(r['renumbered'])} unchanged paragraphs only got a new number.")
        if r["headers_old_only"] or r["headers_new_only"]:
            L.append("Page headers/footers differ. Only in old: " + (" | ".join(r["headers_old_only"][:6]) or "-") +
                     ". Only in new: " + (" | ".join(r["headers_new_only"][:6]) or "-"))
    if tabs and (first or kind == "tables"):
        L.append("\nTABLES")
        for t in tabs[:25 if first else 200]:
            L += _table_text(t)
        if first and len(tabs) > 25:
            L.append(f"  ... {len(tabs) - 25} more tables: kind=\"tables\" shows them all.")
    if r["pictures"] and (first or kind == "pictures"):
        L.append("\nPICTURES (picture=<number> shows the old and new one side by side, so you can say what changed)")
        L += [_picture_text(p) for p in r["pictures"][:40 if first else 400]]
    if first and r["table"]:
        L.append("\nBY SECTION")
        for t in r["table"][:120]:
            L.append(f"  {t['section'][:80]}: " + ", ".join(f"{t[k]} {k}" for k in KINDS if t.get(k)))
    if kind in ("tables", "pictures", "addenda"):
        want = []
    else:
        want = [x for x in r["changes"] if x["kind"] not in FOLDED and (not kind or x["kind"] == kind)
                and (not section or _norm(section) in _norm(x["section"]) or _norm(section) in _norm(x.get("old_section", "")))]
    if section or kind in KINDS:
        L.append(f"\nShowing {kind or 'all'} changes" + (f" in sections matching '{section}'" if section else "") + f": {len(want)}")
    part = want[max(0, start - 1):max(0, start - 1) + max_changes]
    if part:
        L.append("\nCHANGES ([-taken out-] {+put in+})")
        L += [_line(x) for x in part]
    left = len(want) - max(0, start - 1) - len(part)
    if left > 0:
        L.append(f"\n{left} more not shown. Call again with start={max(1, start) + len(part)}"
                 " (or section=\"07\" / kind=\"removed\") to see them. Say so if you answer from this part only.")
    if report:
        L.append(f"\nFull report with every change marked: {report}")
    return "\n".join(L + (_ask(learned) if first else []))


def _ask(learned: str) -> list:
    if learned:
        return [f"\nThese changes were saved to AI-Prowler's learnings on {learned}."]
    return ["\nASK THE USER at the end of your answer: \"Do you want AI-Prowler to remember these changes?\" Only if they say yes, "
            "call compare_documents again with the same files and learn=True."]


def learn_text(r: dict, report: str = "") -> dict:
    """What is saved when the user says yes: a short summary, not the whole list."""
    s = summary(r, 10) if r["new"] else {"text": "", "points": []}
    title = f"What changed: {r['old']['name']} to {r['new']['name']}" if r["new"] else \
        f"Addendum to {r['old']['name']}: " + ", ".join(r["addenda"]["names"])
    L = [s["text"]] + ["- " + p for p in s["points"]]
    if r["addenda"]:
        from doc_compare_addenda import STATUS
        L.append("Addenda: " + ", ".join(r["addenda"]["names"]))
        L += [f"- {STATUS[x['status']]}: {x['section']} {x['para']} {x['text'][:160]}" for x in r["addenda"]["items"] if x["status"] != "notice"][:14]
    if r["new"]:
        L.append(f"The newer revision is {r['new']['name']}; {r['old']['name']} is out of date.")
    if report:
        L.append(f"Full report: {report}")
    return {"title": title[:180], "content": "\n".join(x for x in L if x)[:3800],
            "tags": ["document-revision", _norm(r["old"]["name"].rsplit(".", 1)[0])[:40]]}


def _norm(s: str) -> str:
    return re.sub(r"[^a-z0-9]", "", str(s).lower())


def report_html(r: dict, made: str) -> str:
    e = html.escape

    def marked(c):
        kind = c.get("was") or c["kind"]
        if kind == "changed":
            return " ".join(e(w) if op == " " else f"<del>{e(w)}</del>" if op == "-" else f"<ins>{e(w)}</ins>" for op, w in c["marked"])
        if kind == "minor":
            return f"<del>{e(c['old'])}</del><br><ins>{e(c['new'])}</ins>"
        if kind == "moved":
            return f"<em>Moved from {e(c['old_section'])} {e(c.get('old_where') or '')}</em><br>{e(c['new'])}"
        return f"<ins>{e(c['new'])}</ins>" if kind == "added" else f"<del>{e(c['old'])}</del>"
    o, n, k = r["old"], r["new"], r["counts"]
    H = ["<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Changes: "
         + e((n or o)["name"]) + "</title><style>"
         "body{font:15px/1.5 'Segoe UI',system-ui,sans-serif;max-width:1000px;margin:24px auto;padding:0 16px;color:#16262c;background:#fff;overflow-wrap:anywhere}"
         "h1{font-size:24px;margin:0 0 4px}h2{font-size:18px;margin:28px 0 8px;border-bottom:2px solid #0e7c86;padding-bottom:4px}h3{font-size:15px;margin:16px 0 4px}"
         "table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #d7e2e6;padding:6px 8px;text-align:left;vertical-align:top}"
         "del{background:#fde3e1;color:#8c1d18}ins{background:#dff3e4;color:#14532d;text-decoration:none;font-weight:600}"
         ".c{border-left:4px solid #9bb3ba;padding:6px 12px;margin:10px 0}.changed{border-color:#c98a00}.added{border-color:#2e8b57}"
         ".removed{border-color:#b3261e}.w{color:#5a6d74;font-size:13px}.f{background:#fff3d6;border-radius:4px;padding:0 6px;margin-left:4px;font-size:12px}"
         ".bad{color:#8c1d18;font-weight:600}.good{color:#14532d;font-weight:600}img{max-width:100%;border:1px solid #d7e2e6}"
         ".warn{background:#fff3d6;border-left:4px solid #c98a00;padding:8px 12px;margin:8px 0}@media print{.c{break-inside:avoid}}</style></head><body>",
         f"<h1>{'What changed' if n else 'Addendum check'}</h1>",
         f"<p><b>Old:</b> {e(o['name'])} ({o['pages'] or '-'} pages)<br>" +
         (f"<b>New:</b> {e(n['name'])} ({n['pages'] or '-'} pages)<br>" if n else "") +
         f"<span class='w'>Compared {e(made)} by AI-Prowler</span></p>"]
    if n:
        s = summary(r, 20)
        H.append(f"<h2>Summary</h2><p>{e(s['text'])}</p><ul>" + "".join(f"<li>{e(p)}</li>" for p in s["points"]) + "</ul>")
        H.append(f"<p><b>{k.get('changed', 0)}</b> changed, <b>{k.get('added', 0)}</b> added, <b>{k.get('removed', 0)}</b> removed, "
                 f"<b>{k.get('moved', 0)}</b> moved, <b>{k.get('minor', 0)}</b> minor (capitals or punctuation only). {r['same']:,} sentences are the same.</p>")
        if r["adds_up"]:
            H.append(f"<p class='w'>Check: all {o['sentences']:,} old and {n['sentences']:,} new sentences are accounted for.</p>")
    H += [f"<div class='warn'>{e(x)}</div>" for x in cautions(r)]
    if r["addenda"]:
        from doc_compare_addenda import STATUS
        H.append("<h2>Addendum check</h2><table><tr><th>Addendum</th><th>Where</th><th>Instruction</th><th>Result</th></tr>")
        for x in r["addenda"]["items"]:
            cls = "bad" if x["status"] in ("problem", "not_done", "partly") else "good" if x["status"] in ("done", "ready") else "w"
            H.append(f"<tr><td>{e(x['addendum'])} p.{x['page'] or '-'}</td><td>{e(x['section'])} {e(x['para'])}</td><td>{e(x['text'])}</td>"
                     f"<td><span class='{cls}'>{e(STATUS[x['status']])}</span><br><span class='w'>{e(x['why'])}</span></td></tr>")
        H.append("</table>")
        if n:
            u = r["addenda"]["uncovered"]
            H.append("<p><b>Changes in the new revision that no addendum mentions:</b> " +
                     (", ".join(f"<a href='#c{i}'>#{i}</a>" for i in u) if u else "none") + "</p>")
    if n:
        for t, key_ in (("Sections added", "sections_added"), ("Sections removed", "sections_removed")):
            if r[key_]:
                H.append(f"<h2>{t}</h2><ul>" + "".join(f"<li>{e(x)}</li>" for x in r[key_]) + "</ul>")
        tabs = [t for t in r["tables"] if t["status"] != "same"]
        if tabs:
            H.append("<h2>Tables</h2>")
            for t in tabs:
                pg = "/".join(str(p[0]) for p in (t["old_pages"], t["new_pages"]) if p and p[0])
                H.append(f"<h3>{e(t['title'] or 'Table')} <span class='w'>{'p.' + pg if pg else ''} {t['status']}</span></h3><table>")
                H += [f"<tr><td>{e(c['row'])}</td><td>{e(c['col'])}</td><td><del>{e(c['old']) or '(blank)'}</del> <ins>{e(c['new']) or '(blank)'}</ins></td></tr>" for c in t["cells"]]
                H += [f"<tr><td colspan='3'><{g}>{e(' | '.join(x))}</{g}></td></tr>" for q, g in (("rows_added", "ins"), ("rows_removed", "del")) for x in t[q]]
                H.append("</table>")
        if r["pictures"]:
            import base64
            H.append("<h2>Pictures and drawings</h2><p class='w'>Old on the left, new on the right. What differs is boxed in red.</p>")
            for p in r["pictures"]:
                H.append(f"<h3>{e(_picture_text(p).strip())}</h3>")
                f = Path(p.get("file") or "")
                if p["n"] <= 60 and f.is_file():
                    H.append(f"<img alt='{e(_picture_text(p).strip())}' src='data:image/jpeg;base64,{base64.b64encode(f.read_bytes()).decode()}'>")
        if r["table"]:
            H.append("<h2>By section</h2><table><tr><th>Section</th>" + "".join(f"<th>{x.title()}</th>" for x in KINDS) + "</tr>")
            for i, t in enumerate(r["table"]):
                H.append(f"<tr><td><a href='#s{i}'>{e(t['section'])}</a></td>" + "".join(f"<td>{t.get(x) or ''}</td>" for x in KINDS) + "</tr>")
            H.append("</table>")
        at = {t["section"]: i for i, t in enumerate(r["table"])}
        by = collections.defaultdict(list)
        for c in r["changes"]:
            if c["kind"] not in FOLDED:
                by[c["section"]].append(c)

        def card(c, sec):
            return (f"<div class='c {c['kind']}' id='c{c['n']}'><div class='w'>#{c['n']} <b>{(c.get('was') or c['kind']).title()}</b> {e(_place(c)[len(sec):].strip())}" +
                    "".join(f"<span class='f'>{f}</span>" for f in c.get("flags", [])) + f"</div>{marked(c)}</div>")
        for s, i in at.items():
            H.append(f"<h2 id='s{i}'>{e(s)}</h2>")
            H += [card(c, s) for c in by[s]]
        folded = [c for c in r["changes"] if c["kind"] in FOLDED]
        if folded:
            H.append(f"<h2>Text inside tables and drawings ({len(folded)})</h2><p class='w'>Already covered by the lists of tables and pictures above.</p>")
            H += [card(c, "") for c in folded[:1500]]
        if r["renumbered"]:
            H.append(f"<h2>Only the number changed ({len(r['renumbered'])})</h2><table>" + "".join(
                f"<tr><td>{e(s)}</td><td>{e(a)} &rarr; {e(b)}</td><td>{e(t)}</td></tr>" for s, a, b, t in r["renumbered"][:1000]) + "</table>")
        H.append("<h2>Page headers and footers left out</h2><p class='w'>Lines repeated at the top or bottom of pages. They were not "
                 "compared as text.</p><table><tr><th>Old</th><th>New</th></tr><tr>" + "".join(
                     "<td>" + "<br>".join(f"{e(t)} <span class='w'>&times;{c}</span>" for t, c in d["headers"]) + "</td>" for d in (o, n)) + "</tr></table>")
    return "\n".join(H) + "</body></html>"


# ══════════════════════════════════════════════════════════════════════════════
# 6. The job (its own process)
# ══════════════════════════════════════════════════════════════════════════════
def _write(p: Path, text: str):
    tmp = p.with_name(p.name + f".{os.getpid()}.tmp")
    tmp.write_text(text, encoding="utf-8")
    for _ in range(20):
        try:
            os.replace(tmp, p)
            return
        except PermissionError:                       # being read this instant (Windows)
            time.sleep(0.05)
    os.replace(tmp, p)


def full_compare(old: Path, new: Path | None, addenda: list, folder: Path, say=lambda s: None, ocr: bool = True) -> dict:
    """Everything: wording, tables, pictures and addenda. new=None: only the addenda, against the old document.
    The newest document's text goes to spec.json by section, for the Estimator's spec check."""
    import doc_compare_addenda as ad
    a = read_any(old, say, ocr)
    inside = ad.bound(a)                                  # addenda bound into the file itself
    if new is None:
        _how, (so, _x) = cut([a, a])
        for s in so.values():
            s.units = units(s)
        r = {"engine": ENGINE, "cut_by": _how, "same": 0, "adds_up": True, "related": {"same": 1, "alike": 1}, "counts": {},
             "old": _about(a, so, sum(len(s.units) for s in so.values())), "new": None, "sections_added": [], "sections_removed": [],
             "sections_renamed": [], "renumbered": [], "changes": [], "table": [], "headers_old_only": [], "headers_new_only": [],
             "tables": [], "pictures": [], "addenda": None, "_secs": (so, None)}
    else:
        b = read_any(new, say, ocr)
        before, inside = inside, ad.bound(b)
        nos = {x["no"] for x in before}
        gone = nos - {x["no"] for x in inside}
        if gone:
            b.notes.append(f"{old.name} has Addendum {', '.join(sorted(gone))} bound into it and {new.name} doesn't. Check that the new "
                           "one takes it in.")
        inside = [x for x in inside if x["no"] not in nos]           # one that was already in the old file is no news
        r = compare(a, b, say)
        if not is_revision(r):
            top = " ".join(x[0] for x in b.lines[:12]).lower()
            if "addend" in new.name.lower() or "addendum" in top:
                raise CompareError(f"{new.name} looks like an addendum, not a new revision. Give it as addenda, with the new revision as "
                                   "new_file, or with new_file empty if there isn't one.")
            raise CompareError(f"{old.name} and {new.name} are not two revisions of the same document: only "
                               f"{r['related']['same']:.0%} of the wording is the same. This comparison is only for revisions of one document.")
        import doc_compare_media as media
        for p, d, other, tag in ((old, a, b, "o"), (new, b, a, "n")):
            try:
                if p.suffix.lower() == ".pdf":
                    media.read_pdf(p, d, other, folder / "pics", tag, say)
                elif p.suffix.lower() == ".docx":
                    media.read_docx(p, d, folder / "pics", tag)
            except Exception as x:  # noqa: BLE001 - the wording is still compared
                d.notes.append(f"{d.name}: its tables and pictures could NOT be compared ({type(x).__name__}).")
        r["tables"] = media.compare_tables(a.tables, b.tables)
        say("comparing pictures")
        r["pictures"], same = media.compare_pictures(a.pictures, b.pictures, folder / "pics", say)
        r["pictures_compared"] = max(len(a.pictures), len(b.pictures))
        scans = ({p for x, _y in same for p in x["pages"] if p in a.ocr}, {p for _x, y in same for p in y["pages"] if p in b.ocr})
        media.fold(r["changes"], r["tables"], scans)
        for t in r["tables"]:
            t.pop("_o"), t.pop("_n")
        tally(r)
    if addenda or inside:
        items, names, own = [], [], set()
        for p in addenda:
            say(f"reading {p.name}")
            d = read_any(p, say, ocr)
            names.append(p.name)
            items += ad.read(d, p.name)
            own.add(ad.number_in(d))
            if d.unread:
                r["old"]["notes"].append(f"{p.name}: no text could be read on p. {_pages(d.unread)}.")
        so, sn = r["_secs"]
        ad.check(items, so, sn)
        held = [x for x in inside if x["no"] not in own]              # the same one was also given as a file
        extra = [y for x in held for y in x["items"]]
        ad.check(extra, so, sn if new else so)                        # with one file: does its own text have it?
        if not new:
            for y in extra:
                y["why"] = "" if y["status"] == "done" else y["why"].replace("the new revision", "the spec's own text")
        items = extra + items
        for n, x in enumerate(items, 1):
            x["n"] = n
        r["addenda"] = {"names": [f"Addendum {x['no']}, inside {(new or old).name}" for x in held] + names, "items": items,
                        "inside": [x["no"] for x in held], "uncovered": ad.uncovered(r["changes"], items) if new else []}
    so, sn = r.pop("_secs")
    folder.mkdir(parents=True, exist_ok=True)
    _write(folder / "spec.json", json.dumps([{"id": s.id, "name": s.name, "page": s.page, "text": "\n".join(x[0] for x in s.lines)}
                                             for s in (sn or so).values() if s.lines], ensure_ascii=False))
    return r


def run_job(old: str, new: str, out: str, report: str, ocr: bool, addenda: list = ()) -> int:
    d = Path(out)
    d.mkdir(parents=True, exist_ok=True)
    last = [0.0]

    def say(s, force=False):
        if force or time.time() - last[0] > 0.7:
            last[0] = time.time()
            _write(d / "status.json", json.dumps({"state": "working", "step": s, "pid": os.getpid(), "t": time.time()}))
    try:
        say("starting", True)
        r = full_compare(Path(old), Path(new) if new else None, [Path(x) for x in addenda], d, say, ocr)
        say("writing the report", True)
        rp = Path(report)
        rp.parent.mkdir(parents=True, exist_ok=True)
        rp.write_text(report_html(r, time.strftime("%B %d, %Y %I:%M %p")), encoding="utf-8")
        r["report"] = str(rp)
        _write(d / "result.json", json.dumps(r, ensure_ascii=False))
        _write(d / "status.json", json.dumps({"state": "done"}))
        return 0
    except CompareError as e:
        msg = str(e)
    except MemoryError:
        msg = "This PC ran out of memory comparing these files."
    except Exception as e:  # noqa: BLE001
        import traceback
        (d / "error.txt").write_text(traceback.format_exc(), encoding="utf-8")
        msg = f"The comparison failed ({type(e).__name__}: {str(e)[:200]})."
    _write(d / "status.json", json.dumps({"state": "failed", "message": msg}))
    return 1


_jobs: dict = {}
WAIT_SECONDS = 75.0


def _read_json(p: Path) -> dict:
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return {}


def _prune(root: Path):
    try:
        for d in root.iterdir():
            if d.is_dir() and time.time() - d.stat().st_mtime > KEEP_DAYS * 86400:
                shutil.rmtree(d, ignore_errors=True)
    except OSError:
        pass


def _report_path(folder: Path, files: list, job: str) -> Path:
    def short(p):
        return re.sub(r"[^A-Za-z0-9 ._-]+", "_", p.stem).strip()[:45] or "file"
    return Path(folder) / f"Changes {short(files[0])} to {short(files[-1])} {job[:6]}.html"


def job(old: Path, new: Path | None, addenda: list, *, root: Path, report_dir: Path, python_exe: str, ocr: bool = True,
        wait: float | None = None, keep: bool = False) -> tuple:
    """Start (or pick up) a comparison in its own process. ("done", result, folder), ("working", step, folder) or
    ("failed", message, folder). The Estimator calls this too, with keep=True: its results belong to an estimate."""
    h = hashlib.sha256(f"{ENGINE}|{bool(ocr)}|{bool(new)}".encode())
    files = [p for p in (old, new, *addenda) if p]
    for p in files:
        s = p.stat()
        h.update(f"|{str(p).lower()}|{s.st_size}|{s.st_mtime_ns}".encode())
    jid = h.hexdigest()[:24]
    d = Path(root) / jid

    def finished():
        r = _read_json(d / "result.json")
        if not r:
            return None
        rep = Path(r.get("report") or "")
        if not rep.is_file():                          # the report was deleted: write it again
            try:
                rep.parent.mkdir(parents=True, exist_ok=True)
                rep.write_text(report_html(r, time.strftime("%B %d, %Y %I:%M %p")), encoding="utf-8")
            except OSError:
                r["report"] = ""
        return r
    got = finished()
    if got:
        return "done", got, d
    proc = _jobs.get(jid)
    st = _read_json(d / "status.json")
    alive = (proc is not None and proc.poll() is None) or (
        proc is None and st.get("state") == "working" and time.time() - float(st.get("t") or 0) < 240)
    if not alive:
        Path(root).mkdir(parents=True, exist_ok=True)
        if not keep:
            _prune(Path(root))
        shutil.rmtree(d, ignore_errors=True)
        d.mkdir(parents=True, exist_ok=True)
        st = {}
        cmd = [python_exe, str(Path(__file__).resolve()), "--old", str(old), "--out", str(d),
               "--report", str(_report_path(report_dir, files, jid))] + (["--new", str(new)] if new else []) + ([] if ocr else ["--no-ocr"])
        for p in addenda:
            cmd += ["--addendum", str(p)]
        with open(d / "log.txt", "w", encoding="utf-8") as log:           # never a pipe
            proc = _jobs[jid] = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                                                 creationflags=_NO_WINDOW, cwd=str(Path(__file__).resolve().parent))
    end = time.time() + (WAIT_SECONDS if wait is None else wait)
    while True:
        over = proc is not None and proc.poll() is not None
        st = _read_json(d / "status.json")
        if st.get("state") in ("done", "failed") or over or time.time() >= end:
            break
        time.sleep(0.3)
    if st.get("state") in ("done", "failed") or over:
        _jobs.pop(jid, None)
        if st.get("state") == "done":
            r = finished()
            return ("done", r, d) if r else ("failed", "The result could not be read.", d)
        return "failed", st.get("message") or "The comparison stopped unexpectedly. Please try again.", d
    return "working", st.get("step") or "starting", d


# ══════════════════════════════════════════════════════════════════════════════
# 7. The MCP tool
# ══════════════════════════════════════════════════════════════════════════════
TOOL_NAMES = ("compare_documents",)
_H = None


def set_hooks(h):
    global _H
    _H = h


def compare_impl(old_file: str, new_file: str = "", addenda: str = "", section: str = "", kind: str = "", start: int = 1,
                 max_changes: int = 40, picture: int = 0, learn: bool = False, ocr: bool = True, wait: float | None = None):
    if _H.server_mode():
        return "compare_documents is available on personal installs only."
    kind = str(kind or "").lower().strip()
    if kind and kind not in ONLY:
        return f"kind must be one of: {', '.join(ONLY)}."
    more = [x.strip().strip('"') for x in re.split(r"[;\n]", str(addenda or "")) if x.strip()]
    if not str(old_file or "").strip():
        return "Please give old_file: the full path of the older revision."
    if not str(new_file or "").strip() and not more:
        return "Please give new_file (the newer revision), or addenda to check against the old document."
    paths = []
    for f in [old_file, new_file, *more]:
        f = str(f or "").strip().strip('"')
        if not f:
            paths.append(None)
            continue
        resolved, err = _H.resolve_read(f)
        if err:
            return str(err)
        p = Path(resolved)
        if not p.is_file():
            return f"File not found: {f}"
        paths.append(p)
    state, got, d = job(paths[0], paths[1], paths[2:], root=Path(_H.state_dir) / "doc_compare", report_dir=Path(_H.report_dir),
                        python_exe=_H.python_exe, ocr=ocr, wait=wait)
    if state == "failed":
        return "Could not compare: " + str(got)
    if state == "working":
        return (f"STILL WORKING ({got}). It keeps running by itself. Call compare_documents again with the "
                "same files in a minute to get the result; don't answer from memory or from a search meanwhile.")
    if picture:
        p = next((x for x in got["pictures"] if x["n"] == int(picture)), None)
        if p is None:
            return f"There is no changed picture {picture}. " + (f"They are numbered 1 to {len(got['pictures'])}." if got["pictures"] else "No pictures changed.")
        return (_picture_text(p).strip() + ". Old on the left, new on the right, differences boxed in red.", p["file"])
    known = _read_json(d / "learned.json").get("on") or ""
    if learn:
        if known:
            return f"These changes were already saved on {known}."
        t = learn_text(got, got.get("report") or "")
        said = str(_H.record_learning(t["title"], t["content"], t["tags"]))
        if said.startswith(("❌", "⛔")):
            return said
        _write(d / "learned.json", json.dumps({"on": time.strftime("%B %d, %Y")}))
        return said
    return render(got, got.get("report") or "", section, kind, max(1, int(start or 1)), max(1, min(200, int(max_changes or 40))), known)


async def compare_documents(old_file: str, new_file: str = "", addenda: str = "", section: str = "", kind: str = "", start: int = 1,
                            max_changes: int = 40, picture: int = 0, learn: bool = False, ocr: bool = True):
    """
    Compare two REVISIONS OF THE SAME document (specs, project manuals, contracts) and check addenda.
    PDF, Word (.docx) or text; the two may be different types. Built for 1,000-page specs. Two
    different documents are refused: comparing them would only give noise.

    USE THIS, not search_documents, for "what changed in the new revision?", "is this the same as
    the old contract?", "was the addendum done right?". Search finds passages about a subject; it
    cannot see small edits or missing text. Use diff_files for code and plan_compare_revisions for
    plan sets. For what a spec change does to an ESTIMATE's cost, use est_spec_check.

    It compares wording sentence by sentence (sections matched by number), tables cell by cell, and
    pictures and drawings by how they look. Page breaks, line wrapping and running headers don't
    count. Every sentence is accounted for, and scanned or unreadable pages are named.

    Addenda: each instruction is read and checked. Does it fit the old document (section exists, the
    quoted words are there)? Was it carried out in the new revision? Which changes does no addendum
    mention? With no new revision, leave new_file empty and give old_file and addenda.

    After it returns:
      1. Start with a SUMMARY in plain words: money, dates, quantities, materials, shall/may/not, new
         or dropped sections. Quote section and paragraph numbers.
      2. Pass on every CAUTION, and every addendum instruction that is a problem, not carried out or
         "check by eye". Say so if you have seen only part of the changes.
      3. For changed pictures, call again with picture=<number> and look at it before saying what
         changed.
      4. Ask the user whether AI-Prowler should remember the changes. Only on a yes, call again with
         learn=True.
      5. To see what a change affects elsewhere, search for its SUBJECT with search_documents.

    Args:
        old_file:    Full path of the older revision (in a tracked or access-only folder).
        new_file:    Full path of the newer revision. Empty: only check the addenda.
        addenda:     Full paths of the addenda, in order, separated by ";".
        section:     Only sections whose number or title contains this, e.g. "07" or "07 52 16".
        kind:        Only "changed", "added", "removed", "moved", "minor", "tables", "pictures" or "addenda".
        start:       First change to show (for the next part of a long list).
        max_changes: How many to show (default 40, at most 200).
        picture:     Show changed picture number N, old and new side by side.
        learn:       Save the summary to the learnings. ONLY after the user said yes.
        ocr:         Read scanned pages with OCR (default true; slow for long scans).

    Long files take a few minutes: if it says STILL WORKING, call it again with the same files.
    Don't know the path? list_directory or search_documents shows where the files are.

    Voice examples:
        "What changed between these two spec revisions?"
        "Did they put addendum 2 into the new spec correctly?"
    """
    import asyncio
    out = await asyncio.to_thread(compare_impl, old_file, new_file, addenda, section, kind, start, max_changes, picture, learn, ocr)
    if isinstance(out, tuple):
        from mcp.server.fastmcp import Image
        return [out[0], Image(path=out[1])]
    return out


_TOOL_FUNCS = (compare_documents,)


def register(mcp, hooks) -> int:
    set_hooks(hooks)
    for fn in _TOOL_FUNCS:
        mcp.tool()(fn)
    return len(_TOOL_FUNCS)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    for a in ("--old", "--out", "--report"):
        ap.add_argument(a, required=True)
    ap.add_argument("--new", default="")
    ap.add_argument("--addendum", action="append", default=[])
    ap.add_argument("--no-ocr", action="store_true")
    q = ap.parse_args()
    import doc_compare                                 # the module the helpers import, not a second copy
    sys.exit(doc_compare.run_job(q.old, q.new, q.out, q.report, not q.no_ocr, q.addendum))
