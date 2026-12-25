"""The scales printed on a sheet, read from its picture on this PC (2026-12-23, David: 37 drainage sheets "need a scale", each with
"HORIZONTAL/VERTICAL = 20'/2'" under every profile).

CAD programs often draw every letter as lines, so the PDF has no text for viewports.py. Here the whole sheet is read with Tesseract,
each line that looks like a scale is cut out and read again at several sizes, and viewports.py then finds the drawing each belongs to.
A wrong scale makes every measurement wrong, so a scale is sure only when the reads agree and it is one that drawings really use;
others come back with sure = False for a person to look at. No AI. A few seconds a sheet, up to a minute for a very busy one.
"""
from __future__ import annotations

import re
from collections import Counter
from decimal import Decimal

from estimator.drawing_model import geometry as geo
from estimator.errors import InvalidInput

DPI = 250
MAX_PX = 10800                       # long side
TIMEOUT_S = 150
LOOKS = re.compile(r"\bSCALE\b|\bHORI[ZSX2]|\bVERTI?C|\b1\s*\W{1,3}\s*=\s*\d|\d/\d+\s*\W{1,2}\s*=|\bN\.?T\.?S\b|\bNOT TO SCALE\b", re.I)
_FEET = (1, 2, 3, 4, 5, 6, 8, 10, 15, 16, 20, 25, 30, 40, 50, 60, 80, 100, 120, 150, 200, 250, 300, 400, 500, 600, 800, 1000, 2000)
_FRACTIONS = ("3", "1 1/2", "1", "3/4", "1/2", "3/8", "1/4", "3/16", "1/8", "3/32", "1/16", "1/32", "6", "12")
STRETCH = (1, 2, 4, 5, 8, 10, 20)    # how much a profile's heights are stretched


def usual(ratio, up=None) -> bool:
    """Is this a scale that drawings use? 1 inch = a round number of feet, or an architect's fraction of an inch to the foot."""
    r = Decimal(ratio)
    ok = r in {Decimal(f) * 12 for f in _FEET} or any(abs(r - 12 / geo._number(f)) < Decimal("0.01") for f in _FRACTIONS)
    return ok and (up is None or (Decimal(up) > 0 and r / Decimal(up) in STRETCH))


def note_in(text: str) -> tuple[str, Decimal | None, Decimal | None] | None:
    """(the scale as it's written, horizontal, vertical if another) in one read of a line, or None. Mends what a reader of tiny
    letters gets wrong: 20°/2° and 20'72' for 20'/2'."""
    t = re.sub(r"\s+", " ", text.translate(str.maketrans({"’": "'", "‘": "'", "”": '"', "“": '"', "°": "'", "`": "'", "´": "'", "*": "'", "″": '"', "′": "'", "»": '"'})))
    t = re.sub(r"''|\"'|'\"", '"', t)
    if re.search(r"\bN\.?\s?T\.?\s?S\b|\bNOT TO SCALE\b", t, re.I):
        return "NTS", None, None
    m = re.search(r"HORI\w*\s*[/7IL|]?\s*VERT\w*\s*(?:SCALE)?\s*[=:\-]*\s*(?:1\s*\"\s*=\s*)?(\d{1,4})\s*'\s*[/7IL|]\s*(?:1\s*\"\s*=\s*)?(\d{1,3})\s*'", t, re.I)
    if m:
        a, b = Decimal(m.group(1)) * 12, Decimal(m.group(2)) * 12
        if usual(a, b):
            return f"HORIZONTAL/VERTICAL = {m.group(1)}'/{m.group(2)}'", a, None if a == b else b
        return None
    try:
        ratio, up, nts = geo.parse_scales(t) if re.search(r"\bH(OR\w*)?\b.*\bV(ERT\w*)?\b|\bV(ERT\w*)?\b.*\bH(OR\w*)?\b", t, re.I) else (None, None, False)
        if ratio and usual(ratio, up):
            return f"H: 1\" = {ratio / 12:f}' V: 1\" = {(up or ratio) / 12:f}'", ratio, up
    except InvalidInput:
        pass
    m = re.search(r"(?<![\d/])((?:\d+[ -])?\d+/\d+|\d+)\s*\"?\s*=\s*(\d+)\s*'\s*(?:-?\s*(\d+)\s*\")?", t)
    if m:
        note = f"{m.group(1)}\" = {m.group(2)}'" + (f"-{m.group(3)}\"" if m.group(3) else "")
        try:
            ratio, _nts = geo.parse_scale(note)
        except InvalidInput:
            return None
        return (note, ratio, None) if usual(ratio) else None
    m = re.search(r"\b1\s*:\s*(\d{1,4})\b", t)
    if m and re.search(r"\bSCALE\b", t, re.I):
        return f"1:{m.group(1)}", Decimal(m.group(1)), None
    return None


def _again(img, box, ppi) -> tuple[tuple | None, bool]:
    """One scale, cut out and read by itself at several sizes: (what most reads say, whether they agree)."""
    import pytesseract
    from PIL import Image, ImageOps
    x0, y0, x1, y1 = box
    h = y1 - y0
    cut = img.crop((max(0, int(x0 - h)), max(0, int(y0 - 0.5 * h)), min(img.size[0], int(x1 + max(3 * ppi * 0.9, 4 * h))), min(img.size[1], int(y1 + 0.5 * h))))
    got = Counter()
    for tall in (34, 44, 54, 66):
        k = tall / max(h, 1)
        im = ImageOps.expand(cut.resize((max(1, int(cut.size[0] * k)), max(1, int(cut.size[1] * k))), Image.Resampling.LANCZOS), 20, 255)
        for psm in (7, 11):
            try:
                n = note_in(pytesseract.image_to_string(im, config=f"--oem 1 --psm {psm}", timeout=30).replace("\n", " "))
            except RuntimeError:
                continue
            if n:
                got[n] += 1
    if not got:
        return None, False
    ranked = Counter()
    for n, c in got.items():
        ranked[n[1:]] += c
    top = ranked.most_common(2)
    best = max((n for n in got if n[1:] == top[0][0]), key=lambda n: got[n])
    return best, top[0][1] >= 3 and (len(top) == 1 or top[0][1] >= 3 * top[1][1])


def read_pdf(pdf_path, page_no: int) -> dict:
    """{"views": [{title, bbox, scale, sure}], "how": "text" | "picture"}. Raises RuntimeError in plain words when OCR isn't installed."""
    from estimator.plan_engine import ocr, pdf_pages, titleblock, viewports

    page = pdf_pages.read_one(pdf_path, page_no)
    if page.words:
        zone = titleblock.read(page).zone
        found = [v for v in viewports.find(page, zone) if v.get("scale_note")]
        if found:
            return {"how": "text", "views": [{"title": v["label"], "bbox": v["bbox"], "scale": v["scale_note"], "sure": True} for v in found]}
    if not ocr.available():
        raise RuntimeError(ocr.status_note())
    import pypdfium2 as pdfium
    dpi = min(DPI, MAX_PX / max(page.width, page.height, 1))
    with pdf_pages.PDFIUM_LOCK:
        doc = pdfium.PdfDocument(str(pdf_path))
        try:
            p = doc[page_no - 1]
            try:
                img = p.render(scale=dpi / 72).to_pil().convert("L")
            finally:
                p.close()
        finally:
            doc.close()
    return {"how": "picture", "views": from_picture(img, dpi, page)}


def _words(img, ppi) -> list:
    import pytesseract

    from estimator.plan_engine.pdf_pages import Word
    try:
        d = pytesseract.image_to_data(img, config="--oem 1 --psm 11", output_type=pytesseract.Output.DICT, timeout=TIMEOUT_S)
    except RuntimeError:
        raise RuntimeError("this sheet is so busy that reading it took too long; set its scale by hand") from None
    rows: dict = {}
    for i, t in enumerate(d["text"]):
        if t.strip() and d["width"][i] > 0 and float(d["conf"][i]) >= 25:
            rows.setdefault((d["block_num"][i], d["par_num"][i], d["line_num"][i]), []).append(
                Word(t.strip(), d["left"][i] / ppi, d["top"][i] / ppi, (d["left"][i] + d["width"][i]) / ppi, (d["top"][i] + d["height"][i]) / ppi,
                     round(d["height"][i] / ppi * 72, 1)))
    return list(rows.values())


def from_picture(img, ppi: float, page) -> list[dict]:
    from estimator.plan_engine import titleblock, viewports
    from estimator.plan_engine.pdf_pages import Line, Word

    img = img.point(lambda v: 255 if v > 225 else v)
    lines, sure, out = [Line(r) for r in _words(img, ppi)], {}, []
    zone = _title_block(img, ppi)
    here = [ln for ln in lines if zone is None or ln.x0 < zone[0]]

    def note(ln):
        n, ok = _again(img, [ln.x0 * ppi, ln.top * ppi, ln.x1 * ppi, ln.bottom * ppi], ppi)
        if n is None:
            return None
        w = Word(("" if n[0].startswith("H") else "SCALE: ") + n[0], ln.x0, ln.top, ln.x1, ln.bottom, ln.words[0].size)
        sure[n[0]] = sure.get(n[0], True) and ok
        return Line([w])
    for ln in lines:
        out.append((note(ln) if LOOKS.search(ln.text) else None) or ln)
    # A drawing's title with no scale by it: looked at once more, closer (the first look at a whole sheet misses some).
    for ln in here:
        if titleblock._is_plan_title(ln.text) and ln.x1 - ln.x0 > 1 and not any(
                o.text in sure or o.text[7:] in sure for o in out if abs(o.top - ln.top) < 1.2 and o.x0 < ln.x1 + 1.5 and o.x1 > ln.x0 - 3.5):
            box = [max(0, ln.x0 - 3.5), max(0, ln.top - 1.1), min(page.width, ln.x1 + 1.5), min(page.height, ln.bottom + 1.1)]
            cut = img.crop(tuple(int(v * ppi) for v in box))
            for k in (0.8, 1.4):
                more = [Line(r) for r in _words(cut.resize((int(cut.size[0] * k), int(cut.size[1] * k))), ppi * k)]
                found = None
                for m in more:
                    if LOOKS.search(m.text):
                        found = note(Line([Word(w.text, w.x0 + box[0], w.top + box[1], w.x1 + box[0], w.bottom + box[1], w.size) for w in m.words]))
                        if found:
                            break
                if found:
                    out.append(found)
                    break
    if not sure:
        return []
    out = _whole_titles(img, ppi, out)
    page.lines, page.words = out, [w for ln in out for w in ln.words]
    views = [v for v in viewports.find(page, zone or titleblock.read(page).zone) if v.get("scale_note")]
    runs, notes = _runs(out), {id(ln): ln for ln in out if ln.text in sure or ln.text[7:] in sure}
    got, profs, own = [], [], _notes_of(views, out, notes)
    for i, v in enumerate(views):                            # the note each view came from: by its title, else at the bottom of its box
        mine = [ln for ln in notes.values() if (ln.text == v["scale_note"] or ln.text[7:] == v["scale_note"])
                and v["bbox"][0] <= ln.cx <= v["bbox"][2] and v["bbox"][1] <= ln.top <= v["bbox"][3]]
        ln = own.get(i) or (max(mine, key=lambda z: z.top) if mine else None)
        profs.append(_profile({"cx": ln.cx, "top": ln.top, "bottom": ln.bottom}, out, runs) if ln else None)
        name = re.sub(r"\b(DETAIL|SECTION|LINE)([A-Z0-9])\b", r"\1 \2", v["label"]) if v["label"] else None             # "DETAILA"
        got.append(_checked({"title": name, "bbox": v["bbox"], "scale": v["scale_note"], "sure": bool(sure.get(v["scale_note"], False))}, profs[-1]))
        if profs[-1]:                                        # what it was checked with, for a second look (sheet_names.read_scales ai=True)
            r = profs[-1]["run"]
            got[-1]["marks"] = {"stations": [list(p) for p in r["pts"]], "top": r["top"], "x0": r["x0"], "feet_y": profs[-1]["feet_y"], "n_y": profs[-1].get("n_y", 0)}
    _own_boxes(got, profs, page, zone)
    return _one_plan(got, viewports.drawing_area(page, zone))


def _notes_of(views: list[dict], lines, notes: dict) -> dict:
    """{view: the scale note that belongs to its title}, each note once, the closest pairs first. Two profiles side by side with the same
    scale used to take each other's (sheet 79)."""
    pairs = []
    for i, v in enumerate(views):
        for t in lines:
            if v["label"] and t.text.strip() == v["label"].strip():
                pairs += [(abs(t.cx - n.cx) + 2 * abs(t.top - n.top), i, id(n), n) for n in notes.values()
                          if v["scale_note"] in (n.text, n.text[7:]) and abs(t.top - n.top) <= 2 and abs(t.cx - n.cx) <= 6]
    out: dict = {}
    used: set = set()
    for _d, i, k, n in sorted(pairs, key=lambda p: p[:3]):
        if i not in out and k not in used:
            out[i] = n
            used.add(k)
    return out


def _title_block(img, ppi: float) -> list[float] | None:
    """The title block down the right edge, from its own border, in inches; None when no such line is drawn."""
    from estimator.plan_engine import corner
    W, H = img.size
    x = int(W * 0.7)
    strip = img.crop((x, 0, W, H)).resize((int((W - x) * 0.5), H // 2))
    block = corner._block_only(strip, int(ppi / 2))
    return None if block is strip else [round((W - 2 * block.size[0]) / ppi, 3), 0, round(W / ppi, 3), round(H / ppi, 3)]


def _whole_titles(img, ppi: float, lines: list) -> list:
    """The drawings' titles put together ("STORM DRAIN" "LINE G1 PROFILE") and read again by themselves: G1 is easily read as G7."""
    import pytesseract
    from PIL import Image, ImageOps

    from estimator.plan_engine import titleblock
    from estimator.plan_engine.pdf_pages import Line, Word
    gone, new = set(), []
    for ln in lines:
        if id(ln) in gone or not titleblock._is_plan_title(ln.text) or "SCALE" in ln.text.upper() or ln.bottom - ln.top < 0.1:
            continue
        run, grew = [ln], True
        while grew:                                          # its neighbours on the same line, in the same size of letters
            grew = False
            for o in lines:
                h = ln.bottom - ln.top
                if o not in run and id(o) not in gone and abs(o.top - ln.top) < 0.5 * h and abs((o.bottom - o.top) - h) < 0.5 * h and re.search(r"[A-Za-z]", o.text) \
                        and min(max(o.x0 - r.x1, r.x0 - o.x1) for r in run) < 6 * h:
                    run.append(o)
                    grew = True
        run.sort(key=lambda r: r.x0)
        x0, y0, x1, y1 = run[0].x0, min(r.top for r in run), run[-1].x1, max(r.bottom for r in run)
        h = y1 - y0
        cut = img.crop((int((x0 - 0.35 * h) * ppi), int((y0 - 0.3 * h) * ppi), int((x1 + 0.35 * h) * ppi), int((y1 + 0.3 * h) * ppi)))
        reads = Counter()
        for tall in (28, 36, 44, 54, 64):
            k = tall / max(1, h * ppi)
            im = ImageOps.expand(cut.resize((max(1, int(cut.size[0] * k)), max(1, int(cut.size[1] * k))), Image.Resampling.LANCZOS), 20, 255)
            try:
                s = pytesseract.image_to_string(im, config="--oem 1 --psm 7", timeout=30)
            except RuntimeError:
                continue
            s = re.sub(r"\s+", " ", re.sub(r"[—–~]+", "-", s)).strip(" -_.,|[]'\"")
            if titleblock._is_plan_title(s):
                reads[re.sub(r"\s*-\s*", " - ", s) if " " in s else s] += 1
        text = reads.most_common(1)[0][0] if reads else " ".join(r.text for r in run)
        gone |= {id(r) for r in run}
        new.append(Line([Word(text, x0, y0, x1, y1, ln.words[0].size)]))
    return [ln for ln in lines if id(ln) not in gone] + new


# ---------------------------------------------------------------- does the drawing itself agree?
# David's Line G2.1 says HORIZONTAL/VERTICAL = 20'/2' like its neighbours, but was plotted at 30'/3': its stations and elevations show it.

_STATION = re.compile(r"^\W*?(-?)\s*([0-9O]{1,3})\s*\+\s*([0-9O]\s?[0-9O])$")


def _runs(lines) -> list[dict]:
    """The rows of stations (0+00 ... 1+00) on the sheet, one for each profile: {pts: [(x, feet)], top, x0, x1, feet: feet to the inch}."""
    rows: dict = {}
    for ln in lines:
        m = _STATION.match(re.sub(r"[—–~]", "-", ln.text.upper()).strip())
        if m:
            ft = int(m.group(2).replace("O", "0")) * 100 + int(re.sub(r"\s", "", m.group(3)).replace("O", "0"))
            x = ln.cx + (0.5 * (ln.x1 - ln.x0) / 6 if m.group(1) else 0)          # the middle of the digits, not of the minus before them
            rows.setdefault(next((k for k in rows if abs(k - ln.top) < 0.12), ln.top), []).append((x, -ft if m.group(1) else ft, bool(re.fullmatch(r"0\d", m.group(2).replace("O", "0")))))
    out = []
    for top, row in rows.items():
        # "-0+25" misread as "04+25" (David's Line D2): no plan writes 4+25 with a 0 in front, unless all its stations have one
        odd = [p for p in row if p[2]]
        odd = [] if len(odd) > len(row) / 2 else odd         # its number is left out, but it still marks where the profile starts
        part: list = []
        lead = None
        for p in sorted(p[:2] for p in row if p not in odd) + [None]:
            if p is None or (part and p[1] <= part[-1][1]):          # it starts again: the next profile
                got = _steady(part, 0.08) if len(part) > 1 else None
                if got and got[0] > 0:
                    first = min([o[0] for o in odd if (lead is None or o[0] > lead) and o[0] < part[0][0]] + [part[0][0]])
                    out.append({"pts": part, "top": top, "x0": first, "x1": part[-1][0], "feet": got[0]})
                lead, part = part[-1][0] if part else lead, []
            if p is not None:
                part.append(p)
    return out


def _heights(lines, run: dict) -> tuple[float, float, float, int] | None:
    """(feet to the inch up and down, where the top one stands, their left edge, how many agree) from the elevations up the left side of a profile."""
    cols: dict = {}
    for ln in lines:
        t = ln.text.strip()
        if re.fullmatch(r"\d{2,5}", t) and run["x0"] - 1.3 <= ln.cx <= run["x0"] + 0.4 and ln.top < run["top"]:
            cols.setdefault(next((k for k in cols if abs(k - ln.x1) < 0.15), ln.x1), []).append(((ln.top + ln.bottom) / 2, int(t)))
    best = None
    for edge, col in cols.items():
        col.sort(reverse=True)                               # from the bottom up
        part = [p for i, p in enumerate(col) if i == 0 or all(a[0] - b[0] <= 2.5 for a, b in zip(col[:i], col[1:i + 1]))]
        if run["top"] - part[0][0] > 1.6:                    # the lowest one stands just over the stations
            continue
        got = _steady(part, 0.08) if len(part) >= 3 else None
        if not got or got[0] >= 0:
            continue
        on = [y for y, v in part if any(abs((v - w) - got[0] * (y - z)) <= 0.16 * -got[0] for z, w in part if z != y)]
        if best is None or got[1] > best[0]:
            best = (got[1], -got[0], min(on or [part[-1][0]]), edge, got[1])
    return best[1:] if best else None


def _profile(note: dict, lines, runs) -> dict | None:
    """The profile a scale is written under (or over): its stations, its elevations and the box around it."""
    near = [r for r in runs if r["x0"] - 1 <= note["cx"] and 0 <= note["top"] - r["top"] <= 2.5]
    if not near:
        return None
    r = max(near, key=lambda r: (r["x0"], r["top"]))         # the one that starts nearest to its left
    if note["cx"] - r["x1"] > 8:
        return None
    h = _heights(lines, r)
    # Without its elevations: from where they would stand, and up to the scale note above it (_own_boxes fills that in).
    return {"run": r, "feet_y": h[0] if h else None, "n_y": h[3] if h else 0, "box": [h[2] - 0.8, h[1] - 0.5, note["bottom"] + 0.2] if h else [r["x0"] - 1.7, None, note["bottom"] + 0.2]}


def _steady(pts: list, tol: float) -> tuple[float, int] | None:
    """(value per inch, how many points stand on that line) of points that should be evenly spaced; None when they aren't. A misread number
    is left out, unless there are only two."""
    pts = sorted(set(pts))
    best = None
    for i, (x0, v0) in enumerate(pts):
        for x1, v1 in pts[i + 1:]:
            if x1 - x0 < 0.4 or v1 == v0:
                continue
            k = (v1 - v0) / (x1 - x0)
            n = [p for p in pts if abs(p[1] - (v0 + k * (p[0] - x0))) <= tol * abs(k) + 0.001]
            key = (len(n), x1 - x0)
            if best is None or key > best[0]:
                best = (key, k)
    return (best[1], best[0][0]) if best and best[0][0] >= max(2, 0.6 * len(pts)) else None


def _near_usual(ft: float) -> int | None:
    f = min(_FEET, key=lambda v: abs(v - ft) / v)
    return f if abs(f - ft) / f <= 0.07 else None


def _checked(v: dict, prof: dict | None) -> dict:
    try:
        across, up, nts = geo.parse_scales(v["scale"])
    except InvalidInput:
        return v
    if nts or across is None or up is None or prof is None:  # only profiles have stations along the bottom
        return v
    said_x, said_y = float(across) / 12, float(up) / 12
    x, y = prof["run"]["feet"], prof["feet_y"]
    if abs(x / said_x - 1) <= 0.12 and (y is None or abs(y / said_y - 1) <= 0.12):
        return {**v, "checked": True}
    # Its stations don't stand on one line, so one is misread ("0+80" as "0+60", sheet 88): two that fit the printed scale settle it.
    n_x = (_steady(prof["run"]["pts"], 0.08) or (0, 0))[1]
    if n_x < 3 <= len(prof["run"]["pts"]) and (y is None or abs(y / said_y - 1) <= 0.12) and any(
            abs((b[1] - a[1]) / (b[0] - a[0]) / said_x - 1) <= 0.05 for i, a in enumerate(prof["run"]["pts"]) for b in prof["run"]["pts"][i + 1:] if b[0] - a[0] >= 0.4):
        return {**v, "checked": True}
    fx, fy = _near_usual(x), _near_usual(y) if y else None
    out = {**v, "sure": False, "printed": v["scale"]}
    if fx and fy and usual(fx * 12, fy * 12):
        out["scale"] = f"HORIZONTAL/VERTICAL = {fx}'/{fy}'"
        out["why"] = f"the plan prints {said_x:g}'/{said_y:g}', but its stations and elevations measure {fx}'/{fy}'"
        # Three stations and four elevations or more, each evenly spaced, and the heights stretched as much as printed: the note is the mistake.
        if n_x >= 3 and prof.get("n_y", 0) >= 4 and abs(fx / fy - said_x / said_y) < 0.01:
            out.update(sure=True, fixed=True, why=out["why"] + f" ({n_x} stations and {prof['n_y']} elevations agree), so {fx}'/{fy}' is used")
    else:
        what = " and ".join(p for p in (f"its stations measure 1\" = {x:.0f}'" if abs(x / said_x - 1) > 0.12 else "",
                                        f"its elevations measure 1\" = {y:.1f}'" if y and abs(y / said_y - 1) > 0.12 else "") if p)
        out["why"] = f"the plan prints {said_x:g}'/{said_y:g}', but {what}"
    return out


def second_look(v: dict, scale, stations) -> dict:
    """A drawing this PC wasn't sure of, after the AI read its writing: {scale, sure, why, ai}. The numbers are the AI's, where they stand
    is this PC's, so a scale is only sure when both agree with each other."""
    n, marks = note_in(str(scale or "")), v.get("marks") or {}
    vals = []
    for t in stations if isinstance(stations, list) else []:
        m = _STATION.match(re.sub(r"[—–~]", "-", str(t).upper()).strip())
        if m:
            ft = int(m.group(2).replace("O", "0")) * 100 + int(re.sub(r"\s", "", m.group(3)).replace("O", "0"))
            vals.append(-ft if m.group(1) else ft)
    out = {"ai": True, "sure": False, "why": v.get("why") or ""}
    old = v.get("printed") or v["scale"]
    if n is None:
        return {**out, "why": (out["why"] + "; " if out["why"] else "") + "the AI couldn't read its scale either"}
    pts = marks.get("stations") or []
    if len(vals) == len(pts) and len(pts) > 1 and all(b > a for a, b in zip(vals, vals[1:])):
        pts = [(p[0], ft) for p, ft in zip(pts, vals)]
    got = _steady([tuple(p) for p in pts], 0.08) if len(pts) > 1 else None
    if n[0] == "NTS":
        return {**out, "scale": "NTS", "why": "the AI reads it as not to scale (NTS)"}
    if got and got[0] > 0:
        prof = {"run": {"pts": [tuple(p) for p in pts], "feet": got[0]}, "feet_y": marks.get("feet_y"), "n_y": marks.get("n_y", 0)}
        c = _checked({"scale": n[0], "sure": True}, prof)
        if c.get("checked") or c.get("fixed"):
            return {**out, "scale": c["scale"], "sure": True, "fixed": bool(c.get("fixed")), "why": c.get("why") or "the AI read it again, and its stations agree"}
        return {**out, "scale": c["scale"], "why": c.get("why") or out["why"]}
    a, b = geo.parse_scales(n[0])[:2], geo.parse_scales(old)[:2] if old != "NTS" else (None, None)
    if a == b:
        return {**out, "scale": v["scale"], "sure": True, "why": "this PC and the AI read the same scale"}
    return {**out, "scale": n[0], "why": f"this PC reads {old}, the AI reads {n[0]}"}


def _own_boxes(views: list[dict], profs: list, page, zone) -> None:
    """Each profile gets the box around itself, so one plotted at another scale never lends its scale to its neighbour."""
    right = zone[0] if zone else page.width
    got = [(v, p) for v, p in zip(views, profs) if p]
    if len(views) < 2 or not got:
        return
    for v, p in got:
        if p["box"][1] is None:
            over = [q["box"][2] for w, q in got if w is not v and q["box"][2] < p["run"]["top"]
                    and q["run"]["x0"] < p["run"]["x1"] and q["run"]["x1"] > p["run"]["x0"]]
            p["box"][1] = max(over) if over else v["bbox"][1]
    for v, p in got:                                         # from its own elevations to the next profile's, or to the title block
        x0, y0, y1 = p["box"]
        nexts = [q["box"][0] for w, q in got if w is not v and q["box"][1] < y1 and q["box"][2] > y0 and q["box"][0] > x0 + 1]
        # ... or to one whose stations couldn't be read, when it starts to the right of this one's
        nexts += [w["bbox"][0] for w, q in zip(views, profs) if not q and w["bbox"][0] >= p["run"]["x1"] and w["bbox"][1] < y1 and w["bbox"][3] > y0]
        v["bbox"] = [round(max(0.0, x0), 3), round(max(0.0, y0), 3), round(min([right] + nexts), 3), round(min(page.height, y1), 3)]


def _one_plan(views: list[dict], area: list[float]) -> list[dict]:
    """A plan's scale stands by the north arrow, under no title: it's the whole sheet's. A little "DETAIL A - NTS" elsewhere on the sheet
    mustn't take the plan from it."""
    rest = [v for v in views if v["scale"] != "NTS"]
    if len(rest) != 1 or rest[0]["title"] or rest[0]["scale"].startswith("H") or len(rest) == len(views):
        return views
    names = ", ".join(v["title"] or "a detail" for v in views if v["scale"] == "NTS")
    return [{**rest[0], "bbox": area, "why": f"{names}: not to scale. Don't measure there with this scale, or draw a view around it marked NTS."}]


def fix_names(views: list[dict], sheet_title: str | None) -> list[dict]:
    """G1 is easily read as G7 in slanted letters. The sheet's own title lists its lines (LINE G1, G2, G2.1, G3), so a name that isn't
    on it, and is one letter's slip from one that is and that no other drawing has, is that one."""
    m = re.search(r"\bLINES?\s+([A-Z0-9.,&\s-]+)$", (sheet_title or "").upper())
    names = [n for n in re.split(r"[\s,&]+", m.group(1)) if n] if m else []
    same = str.maketrans({"7": "1", "I": "1", "L": "1", "F": "1", "T": "1", "S": "5", "O": "0", "B": "8", "Z": "2", "&": "8"})

    def key(n):                                              # its first letter names the line; slips are told apart after it
        return n[:1] + n[1:].translate(same)
    is_line = re.compile(r"\bLINE\s+([A-Z0-9.&]+)", re.I)
    have = {m.group(1).upper() for v in views if (m := is_line.search(v["title"] or ""))}
    for v in views:
        m = is_line.search(v["title"] or "")
        if m and m.group(1).upper() not in names:
            fits = [n for n in names if n not in have and key(n) == key(m.group(1).upper())]
            if len(fits) == 1:
                v["title"] = v["title"][:m.start(1)] + fits[0] + v["title"][m.end(1):]
                have.add(fits[0])
    return views
