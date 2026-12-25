"""The sheet number and title from the picture of a sheet's title block, read on this PC with Tesseract (2026-12-23, David: 37
sheets were all called "Page 1").

Many CAD programs draw every letter of a plan as tiny lines, so the PDF has no text at all for titleblock.py; others write the
title up the side of the sheet. Here the right edge (and, when that isn't enough, the bottom right) is drawn as a picture and read
three ways: upright and turned both ways. No AI and nothing leaves the PC; about a second a sheet.

A wrong name is worse than none, so nothing is trusted on one look:
- the number is cut out by itself and read again at several sizes; the reads must agree, and there must be as many characters as
  there are separate shapes in the ink (a first look at "114" gave "14");
- the title is cut out and read again, and the two must agree.
What doesn't pass is returned with sure = False, for a person (or the AI, when asked) to look at.
"""
from __future__ import annotations

import re
from collections import Counter
from dataclasses import dataclass, field

DPI = 300
RIGHT_SHARE = 0.86             # the strip down the right edge starts here
BOTTOM = (0.50, 0.86)          # ... and the piece along the bottom, right half
LABEL = re.compile(r"^\W*(SHEET|SHT|DWG|DRAWING)\s*(NO|NUMBER|NUM|#)?\W*$", re.I)
NUMBER = re.compile(r"^(?:[A-Z]{1,3}[-. ]?)?\d{1,4}(?:\.\d{1,3})?[A-Z]?$")
PREFIXED = re.compile(r"^[A-Z]{1,3}[-. ]?\d{1,3}(?:\.\d{1,3})?[A-Z]?$")
TITLE_WORDS = re.compile(
    r"\b(PLANS?|ELEVATIONS?|SECTIONS?|DETAILS?|SCHEDULES?|NOTES|COVER|TITLE SHEET|LAYOUTS?|DIAGRAMS?|RISERS?|LEGENDS?|INDEX|PROFILES?|"
    r"SURVEY|MAPS?|CALCULATIONS|CALCS|SPECIFICATIONS|ABBREVIATIONS|ISOMETRICS?|DEMOLITION|GRADING|PAVING|EROSION CONTROL|TABLES?|KEY PLAN)\b", re.I)
NOT_TITLE = re.compile(r"^\W*(SCALE|SEE|REF|MATCH ?LINE|NOTE:|DATE|DRAWN|CHECKED|DESIGNED|APPROVED|PROJECT|FILE|REV|(SHEET|DRAWING|DWG)\s+(TITLE|NO|INDEX))", re.I)
MIN_TITLE_IN = 0.09            # capital letters at least this tall
WORD_CONF = 40


@dataclass
class Name:
    sheet_no: str | None = None
    title: str | None = None
    sheet_no_sure: bool = False
    title_sure: bool = False
    of: int | None = None                       # "OF 179 SHEETS"
    why: list = field(default_factory=list)     # what a person should look at

    @property
    def sure(self) -> bool:
        return bool(self.sheet_no and self.title and self.sheet_no_sure and self.title_sure)


@dataclass
class _Line:
    text: str
    conf: float
    x0: int
    y0: int
    x1: int
    y1: int
    turn: int = 0

    @property
    def h(self) -> int:
        return self.y1 - self.y0


def _ocr(img, config: str) -> dict:
    import pytesseract
    return pytesseract.image_to_data(img, config=config, output_type=pytesseract.Output.DICT, timeout=60)


def _tidy(text: str) -> str:
    text = text.replace("|", "I").replace("—", "-").replace("–", "-").replace("’", "'").replace("“", '"').replace("”", '"')
    return re.sub(r"\s+", " ", text).strip()


def _lines(img, turn: int = 0, psm: int = 11, conf: float = WORD_CONF) -> list[_Line]:
    d, rows = _ocr(img, f"--oem 1 --psm {psm}"), {}
    for i, t in enumerate(d["text"]):
        if t.strip() and float(d["conf"][i]) >= conf and d["width"][i] > 0:
            rows.setdefault((d["block_num"][i], d["par_num"][i], d["line_num"][i]), []).append(i)
    out = []
    for ids in rows.values():
        box = (min(d["left"][i] for i in ids), min(d["top"][i] for i in ids),
               max(d["left"][i] + d["width"][i] for i in ids), max(d["top"][i] + d["height"][i] for i in ids))
        out.append(_Line(_tidy(" ".join(d["text"][i].strip() for i in ids)), min(float(d["conf"][i]) for i in ids), *box, turn))
    return out


def _dark(img):
    import numpy as np
    return np.asarray(img) < 128


def _no_rules(img, letter_h: float):
    """The picture without the title block's own lines: a box's border read beside the words gives "I FIRST FLOOR PLAN"."""
    import numpy as np
    from PIL import Image
    from scipy import ndimage
    a = np.asarray(img).copy()
    H, W = a.shape
    lab, _n = ndimage.label(a < 200, structure=[[1, 1, 1]] * 3)
    for i, sl in enumerate(ndimage.find_objects(lab), 1):
        h, w = sl[0].stop - sl[0].start, sl[1].stop - sl[1].start
        edge = sl[0].start == 0 or sl[1].start == 0 or sl[0].stop == H or sl[1].stop == W
        if h > 1.7 * letter_h or w > 6 * letter_h or (edge and (h >= 0.9 * H or w >= 0.6 * W)):
            part = a[sl]
            part[lab[sl] == i] = 255
    return Image.fromarray(a)


# ---------------------------------------------------------------- the number

def _shapes(img, box, min_h: int):
    """The separate shapes of ink in a box that are as tall as writing, left to right: [(x0, y0, x1, y1)]. Long thin ones are rules."""
    from scipy import ndimage
    x0, y0, x1, y1 = (max(0, int(v)) for v in box)
    lab, n = ndimage.label(_dark(img)[y0:y1, x0:x1], structure=[[1, 1, 1]] * 3)
    out = []
    for sl in ndimage.find_objects(lab):
        h, w = sl[0].stop - sl[0].start, sl[1].stop - sl[1].start
        side = sl[1].start == 0 or sl[1].stop == x1 - x0              # a sliver of the cell's border, not a letter
        if h >= min_h and h <= (y1 - y0) * 0.92 and w <= 4 * h and not (side and w < 0.12 * h):
            out.append((x0 + sl[1].start, y0 + sl[0].start, x0 + sl[1].stop, y0 + sl[0].stop))
    return sorted(out)


_ONE = str.maketrans({"I": "1", "l": "1", "i": "1", "O": "0", "o": "0"})          # a sheet number of one character is a digit


def _read_number(img, box, run) -> tuple[str | None, bool]:
    """One number, cut out and read by itself. (text, whether the reads agree). run: its shapes, one per character.

    Tesseract reads lines of writing; a lone "77" or "114" it often gets wrong (tried on David's 37 sheets: 1 in 3). The same
    cut-out six times in a row is a line, and gives six votes at each size (37 of 37 right)."""
    from PIL import Image, ImageOps
    x0, y0, x1, y1 = box
    pad = max(3, (y1 - y0) // 10)
    cut = img.crop((max(0, x0 - pad), max(0, y0 - pad), min(img.size[0], x1 + pad), min(img.size[1], y1 + pad)))
    votes, said = Counter(), 0
    for tall in (28, 36, 46):
        k = tall / max(1, y1 - y0)
        im = cut.resize((max(1, round(cut.size[0] * k)), max(1, round(cut.size[1] * k))), Image.Resampling.LANCZOS)
        gap = int(tall * 0.7)
        row = Image.new("L", (6 * (im.size[0] + gap) + gap, im.size[1]), 255)
        for i in range(6):
            row.paste(im, (gap + i * (im.size[0] + gap), 0))
        got = " ".join(_ocr(ImageOps.expand(row, 20, 255), "--oem 1 --psm 7")["text"]).split()
        whole = re.sub(r"[^A-Za-z0-9.-]", "", "".join(got))
        if len(run) == 1 and len(whole) >= 5 and len(set(whole.translate(_ONE))) == 1:     # "7 7 7 7 7 7" read as one word
            got = [whole.translate(_ONE)[0]] * 6
        elif len(got) < 3 and len(whole) % 6 == 0 and whole == whole[:len(whole) // 6] * 6:
            got = [whole[:len(whole) // 6]] * 6
        for w in got:
            t = re.sub(r"^[^A-Za-z0-9]+|[^A-Za-z0-9]+$", "", w.replace("—", "-").replace("–", "-")).upper()
            if not t:
                continue
            said += 1
            if NUMBER.match(t) and len(re.sub(r"[-.]", "", t)) == len(run):    # one character for each shape of ink
                votes[t] += 1
    if not votes:
        return None, False
    ranked = votes.most_common(2)
    text, n = ranked[0]
    return text, n >= 6 and n >= 0.5 * said and (len(ranked) == 1 or n >= 3 * ranked[1][1])


def _number(img, lines: list[_Line], dpi: int) -> tuple[str | None, bool, int | None, str]:
    """(number, sure, of how many sheets, why not sure) from an upright strip."""
    total, total_y = None, None
    for ln in lines:
        m = re.search(r"\bOF\s+(\d{1,4})\b", ln.text, re.I) or (re.fullmatch(r"\d{1,4}", ln.text) if any(
            re.fullmatch(r"\W*OF\W*", o.text, re.I) and abs((o.y0 + o.y1) / 2 - (ln.y0 + ln.y1) / 2) < ln.h and 0 < ln.x0 - o.x1 < 1.5 * dpi for o in lines) else None)
        if m:
            total, total_y = int(m.group(1) if m.groups() else m.group(0)), ln.y0
    spots = []
    for lab in lines:
        if not LABEL.match(lab.text):
            continue
        # The number is right of its label or under it, bigger, in the same cell: down to "OF ..." when that is there.
        floor = lab.y1 + int(2.0 * dpi)
        for o in lines:
            if re.match(r"\W*OF\b", o.text, re.I) and o.y0 > lab.y1:
                floor = min(floor, o.y0)
        if total_y is not None and total_y > lab.y1:
            floor = min(floor, total_y)
        # ... and never past a line drawn across the cell, or into the next cell
        right = min(img.size[0], int(lab.x0 + 3.2 * dpi))
        under = _dark(img)[lab.y1 + 3:floor, max(0, lab.x0):min(img.size[0], lab.x0 + int(0.6 * dpi))]
        across = [i for i, v in enumerate(under.mean(axis=1)) if v > 0.95] if under.size else []
        if across:
            floor = lab.y1 + 3 + across[0]
        beside = _dark(img)[lab.y0:max(lab.y1, floor - 4), lab.x1 + 3:right]
        # (five columns together: a line that leans a little, as a plotted one can, is still a line)
        walls = [i for i in range(beside.shape[1] - 4) if beside[:, i:i + 5].any(axis=1).mean() > 0.95] if beside.size else []
        if walls:
            right = lab.x1 + 3 + walls[0]
        got = [s for s in _shapes(img, (lab.x0 - 0.2 * dpi, lab.y0 - 0.15 * dpi, right, floor + 0.02 * dpi), int(max(lab.h * 1.25, 0.1 * dpi)))]
        if got:
            spots.append(got)
    loose = False
    if not spots:                                          # no label: the biggest A-101 near the corner
        loose = True
        low = [ln for ln in lines if ln.y0 > img.size[1] - 5 * dpi]
        big = [ln for ln in low if re.search(r"\d", ln.text) and re.match(r"^[A-Z0-9$§]{1,4}[-. ]?\d{1,3}(\.\d{1,3})?[A-Z]?$", ln.text.upper())
               and ln.h >= 0.18 * dpi and (len(low) < 4 or ln.h >= 1.3 * sorted(o.h for o in low)[len(low) // 2])]
        if big:
            b = max(big, key=lambda x: x.h)
            got = _shapes(img, (b.x0 - 0.3 * b.h, b.y0 - 0.2 * b.h, b.x1 + 0.6 * b.h, b.y1 + 0.2 * b.h), int(b.h * 0.6))
            if got:
                spots.append(got)
    best = (None, False, total, "no sheet number was found")
    for got in spots:
        tallest = max(s[3] - s[1] for s in got)
        row = [s for s in got if s[3] - s[1] >= 0.7 * tallest]
        # one row, one run: shapes further apart than two letters belong to something else
        run = [row[0]]
        for s in row[1:]:
            if s[0] - run[-1][2] < 1.6 * tallest and abs(s[3] - run[-1][3]) < 0.4 * tallest:
                run.append(s)
        box = (min(s[0] for s in run), min(s[1] for s in run), max(s[2] for s in run), max(s[3] for s in run))
        text, agree = _read_number(img, box, run)
        if not text or not (PREFIXED if loose else NUMBER).match(text):      # without its label, only an A-101 is a sheet number
            continue
        why = "" if agree else "the reads of the number didn't agree"
        if total and text.isdigit() and int(text) > total:
            why = f"{text} is more than the {total} sheets"
        cand = (text, not why, total, f"sheet number {text}: {why}" if why else "")
        if cand[1] or best[0] is None:
            best = cand
        if cand[1]:
            break
    return best


# ---------------------------------------------------------------- the title

def _ruled(img, above: _Line, below: _Line) -> bool:
    """A line drawn between two lines of writing: they are in different boxes of the title block."""
    y0, y1 = min(above.y1, below.y0) - 2, max(above.y1, below.y0) + 2
    x0, x1 = min(above.x0, below.x0), max(above.x1, below.x1)
    d = _dark(img)[max(0, y0):y1, x0:x1]
    return bool(d.size and d.mean(axis=1).max() > 0.9)


def _title(imgs: dict, found: dict, dpi: int) -> tuple[str | None, bool, str]:
    best = None
    for turn, lines in found.items():
        heads = [ln for ln in lines if re.search(r"\b(SHEET|DRAWING|DWG)\s+TITLE\b", ln.text, re.I)]
        for ln in lines:
            if ln.h < MIN_TITLE_IN * dpi or not TITLE_WORDS.search(ln.text) or NOT_TITLE.match(ln.text) or ln.conf < 50:
                continue
            score = ln.h + (60 if any(abs(ln.y0 - h.y1) < 1.5 * dpi and abs(ln.x0 - h.x0) < 3 * dpi for h in heads) else 0)
            if best is None or score > best[0]:
                best = (score, turn, ln)
    if best is None:
        return None, False, "no title was found"
    _s, turn, ln = best
    img, lines = imgs[turn], [o for o in found[turn] if len(re.sub(r"[^A-Za-z0-9]", "", o.text)) > 0]
    block = [ln]
    grew = True
    while grew:                                            # the lines right over and under it, same size, same box
        grew = False
        for o in lines:
            if o in block or not 0.62 <= o.h / ln.h <= 1.6 or not re.search(r"[A-Za-z0-9]", o.text) or NOT_TITLE.match(o.text):
                continue
            top, bot = min(b.y0 for b in block), max(b.y1 for b in block)
            beside = next((b for b in block if abs(b.y0 - o.y0) < 0.4 * ln.h and abs(b.y1 - o.y1) < 0.5 * ln.h
                           and 0 <= max(o.x0 - b.x1, b.x0 - o.x1) < 3 * ln.h), None)
            if beside is not None:                         # the rest of the same line ("MECHANICAL PLAN" "- LEVEL 2")
                gapx = _dark(img)[max(o.y0, beside.y0):min(o.y1, beside.y1), min(o.x1, beside.x1):max(o.x0, beside.x0)]
                if not (gapx.size and gapx.mean(axis=0).max() > 0.95):
                    block.append(o)
                    grew = True
                continue
            gap = o.y0 - bot if o.y0 >= bot - ln.h * 0.4 else top - o.y1
            mid = (o.x0 + o.x1) / 2
            if gap > ln.h * 1.6 or gap < -ln.h * 0.5 or not min(b.x0 for b in block) - 2 * ln.h <= mid <= max(b.x1 for b in block) + 2 * ln.h:
                continue
            near = min(block, key=lambda b: abs(b.y0 - o.y0))
            if _ruled(img, *sorted((near, o), key=lambda z: z.y0)):
                continue
            # The project's name over the title, in bigger letters and further off, isn't part of it.
            if gap > ln.h * 0.75 and abs(o.h - ln.h) > 0.1 * ln.h:
                continue
            block.append(o)
            grew = True
    block.sort(key=lambda b: (round((b.y0 - ln.y0) / ln.h), b.x0))
    pad = int(ln.h * 0.35)
    # cut out by itself and read again as one block; room at the ends for a letter the first look left out
    cut = img.crop((max(0, min(b.x0 for b in block) - 3 * pad), max(0, block[0].y0 - pad),
                    min(img.size[0], max(b.x1 for b in block) + 3 * pad), min(img.size[1], block[-1].y1 + pad)))
    cut = _no_rules(cut, ln.h)
    from PIL import Image, ImageOps
    reads = [_tidy(" ".join(b.text for b in block))]
    for tall in (60, 46, 34, 26):
        k = tall / ln.h
        im = ImageOps.expand(cut.resize((max(1, int(cut.size[0] * k)), max(1, int(cut.size[1] * k))), Image.Resampling.LANCZOS), 20, 255)
        reads.append(_tidy(" ".join(x.text for x in sorted(_lines(im, psm=6, conf=0), key=lambda z: z.y0))))
    reads = [_spell(t) for t in reads if t]

    def key(t):
        return re.sub(r"[^A-Z0-9]", "", t.upper())
    # As many letters as there are shapes of ink: a read that skipped "E2" is caught. (Letters that touch make one shape of two.)
    small = min(b.h for b in block)
    ink = len(_shapes(cut, (0, 0, *cut.size), int(small * 0.5)))

    signs = max((len(re.findall(r"[#&/()%$@]", t)) for t in reads), default=0)          # as tall as letters, not letters

    def fits(t):
        return -signs <= len(key(t)) - ink <= max(1, round(0.12 * ink))
    votes = Counter(key(t) for t in reads if key(t))
    if not votes:
        return None, False, "no title was found"
    ranked = sorted(votes, key=lambda k: (votes[k] + (2 if fits(k) else 0), votes[k]), reverse=True)
    top = ranked[0]
    same = Counter(t for t in reads if key(t) == top)           # the same letters: the usual spacing, and "LINE A" over "LINEA"
    text = max(same, key=lambda t: (same[t], len(t.split())))
    text = re.sub(r"\s+([,.;:])", r"\1", re.sub(r",(?=\S)", ", ", text)).strip(" -_.,;:'\"")
    why = "" if votes[top] >= 2 and fits(top) and len(top) >= 4 else (
        f'the title was read differently each time ("{text}")' if votes[top] < 2 else f'part of the title may be missing ("{text}")')
    if not why and re.fullmatch(r"PROFILE|PLAN|PLANS|SECTION|DETAIL|ELEVATION|LAYOUT|DIAGRAM|RISER|TABLE|SCHEDULE|MAP", text.upper()):
        why = f'only one word of the title was read ("{text}")'          # of what? there is more to it
    return text[:200], not why, why


def _spell(t: str) -> str:
    """Slips of the eye that can be told from the words around them: "€1.1" is E1.1, and in "A1, A2, A3, AS" the last is A5."""
    t = re.sub(r"[€£](?=\d|\b)", "E", t)
    t = re.sub(r"\b(LINE|AREA|LEVEL|PHASE|PART|BUILDING|UNIT|ZONE|SECTION|SHEET)([A-Z0-9])$", r"\1 \2", t)          # "LINEA"
    marks = re.findall(r"(?<![A-Z0-9.])[A-Z]\d+(?:\.\d+)*(?![A-Z0-9])", t)
    if len(marks) >= 2:
        fix = str.maketrans({"S": "5", "O": "0", "I": "1", "L": "1", "B": "8", "Z": "2"})
        heads = {m[0] for m in marks}
        t = re.sub(r"(?<=[ ,])([A-Z])([SOILBZ]|[\d.]*[SOILBZ][\d.]*)(?=,|$)",
                   lambda m: m.group(1) + m.group(2).translate(fix) if m.group(1) in heads else m.group(0), t)
    return t


# ---------------------------------------------------------------- one sheet

def _with_labels(img, lines: list[_Line], dpi: int) -> list[_Line]:
    """"SHEET NO." is small and sits against a border, and is missed at times: then the corner is looked at again, larger and
    without the lines around it."""
    if any(LABEL.match(ln.text) for ln in lines):
        return lines
    from PIL import Image
    W, H = img.size
    x0, y0 = max(0, W - int(5.0 * dpi)), max(0, H - int(4.5 * dpi))
    cut = _no_rules(img.crop((x0, y0, W, H)), 1.2 * dpi)
    k = 1.5
    big = cut.resize((int(cut.size[0] * k), int(cut.size[1] * k)), Image.Resampling.LANCZOS)
    more = [_Line(ln.text, ln.conf, x0 + int(ln.x0 / k), y0 + int(ln.y0 / k), x0 + int(ln.x1 / k), y0 + int(ln.y1 / k))
            for psm in (11, 6) for ln in _lines(big, psm=psm) if LABEL.match(ln.text) or re.match(r"\W*OF\b", ln.text, re.I)]
    return lines + more


def _block_only(img, dpi: int):
    """The strip from the title block's own left border on. What the drawing beside it says ("MATCHLINE STA 5+60") otherwise gets
    read together with the title (David's sheets 62, 68 and 79). The strip as it is when no such border is drawn."""
    d = _dark(img)
    H, W = d.shape
    cols = [x for x in range(W - 3) if d[:, x:x + 3].any(axis=1).mean() > 0.8]
    for x in cols:
        if 1.2 * dpi <= W - x <= 0.92 * W:                   # wide enough for a title block, and something is left of it
            return img.crop((x + 3, 0, W, H))
    return img


def read_pictures(right, bottom=None, dpi: int = DPI) -> Name:
    """right: the strip down the right edge, grey; bottom: a function giving the piece along the bottom (only asked when needed)."""
    block = _block_only(right, dpi)
    out = _read_strip(block, bottom, dpi)
    if block is right or out.sure:
        return out
    more = _read_strip(right, None, dpi)                     # perhaps that line wasn't the title block's: the whole strip
    if more.sheet_no_sure and not out.sheet_no_sure:
        out.sheet_no, out.sheet_no_sure, out.of = more.sheet_no, True, more.of
    if more.title_sure and not out.title_sure:
        out.title, out.title_sure = more.title, True
    out.why = [w for w in out.why if ("title" in w and not out.title_sure) or ("title" not in w and not out.sheet_no_sure)]
    return out


def _read_strip(right, bottom, dpi: int) -> Name:
    imgs = {0: right, -90: right.rotate(-90, expand=True), 90: right.rotate(90, expand=True)}
    found = {0: _with_labels(right, _lines(right), dpi), -90: _lines(imgs[-90], -90)}
    out = Name()
    out.sheet_no, out.sheet_no_sure, out.of, why_no = _number(right, found[0], dpi)
    title, sure, why_t = _title(imgs, found, dpi)
    if not sure:                                           # some firms write it the other way up
        found[90] = _lines(imgs[90], 90)
        title, sure, why_t = _title(imgs, found, dpi)
    if (not sure or not out.sheet_no_sure) and bottom is not None:
        low = bottom()
        lines = _with_labels(low, _lines(low), dpi)
        if not sure:
            t2, s2, w2 = _title({0: low}, {0: lines}, dpi)
            if s2 or not title:
                title, sure, why_t = t2, s2, w2
        if not out.sheet_no_sure:
            n2, ns2, of2, wn2 = _number(low, lines, dpi)
            if ns2 or not out.sheet_no:
                out.sheet_no, out.sheet_no_sure, out.of, why_no = n2, ns2, of2 or out.of, wn2
    out.title, out.title_sure = title, sure
    out.why = [w for w in (why_no if not out.sheet_no_sure else "", why_t if not sure else "") if w]
    return out


def read_pdf(pdf_path, page_no: int) -> Name:
    """The name of one PDF page. Raises RuntimeError with a plain message when OCR isn't installed."""
    import pypdfium2 as pdfium

    from estimator.plan_engine import ocr
    from estimator.plan_engine.pdf_pages import PDFIUM_LOCK

    if not ocr.available():
        raise RuntimeError(ocr.status_note())

    def draw(x_share, y_share):
        with PDFIUM_LOCK:
            doc = pdfium.PdfDocument(str(pdf_path))
            try:
                page = doc[page_no - 1]
                try:
                    w, h = page.get_size()
                    long = max(w * (1 - x_share), h * (1 - y_share)) / 72
                    dpi = int(min(DPI, 9000 / max(long, 1)))
                    return page.render(scale=dpi / 72, crop=(w * x_share, 0, 0, h * y_share)).to_pil().convert("L"), dpi
                finally:
                    page.close()
            finally:
                doc.close()
    right, dpi = draw(RIGHT_SHARE, 0)
    return read_pictures(right, lambda: draw(*BOTTOM)[0], dpi)
