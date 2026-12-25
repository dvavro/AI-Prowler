"""The pipe written on site, storm, sewer and water sheets (2026-12-24, David: "I want AI to do the measurements for pipe sizes and length"):
"127 LF OF 12" HDPE", "162.12' LF of 8" PVC @ 0.00%".

Each note says the length and the size, so nothing is scaled off the drawing. CAD programs often draw letters as lines, so the sheet's picture
is read with Tesseract on this PC, twice at different sizes; a note both reads agree on is sure, another is cut out and read again by itself.
On a profile the lengths of a line are then added up and held against its stations: 18 + 127 ft and the last structure at 1+45.80 agree. No AI.
"""
from __future__ import annotations

import re
from collections import Counter
from decimal import Decimal

DPIS = (250, 375)                    # drawn at the first, read there and made bigger: drawing a busy sheet at the second takes minutes
MAX_FT = 3000
_NUM = r"(\d{1,2},\d{3}(?:\.\d{1,2})?|\d{1,4}(?:\s?\.\s?\d{1,2})?)"
_LF = r"L\s?\.?\s?F\b\.?"
_IN = r"(\d{1,3})\s*(?:\"|''|°|\*|-?\s?IN(?:CH)?\b\.?|(?=\s?(?:HDPE|RCP|CMP|PVC|DIP|PP)\b))"
_BOX = r"(\d{1,2})\s*'?\s*[X×]\s*(\d{1,2})\s*'?\s*(?:RCB|CBC|BOX)"
NOTE = re.compile(rf"(?:(?<![\d.+]){_NUM})?\s?[^\w\s]{{0,3}}\s*{_LF}\s*[-–]?\s*(?:O?[O0]F)?\s*[-–]?\s*(?:{_BOX}|{_IN})", re.I)
MATERIAL = re.compile(r"\b(HDPE|RCP|CMP|PVC|DIP|D\.I\.P|HP\s?PP|PP|DI|SDR|C-?900|VCP)\b", re.I)
SLOPE = re.compile(r"[@©]\s*(-?\s?\d{1,3}\.\d{1,3})\s*%")
OLD = re.compile(r"\bEX\b\.?|\bEXIST|\bREMOVE|\bABANDON|\bBY OTHERS", re.I)
_STA = re.compile(r"\bSTA\w{0,3}\W*(\d{1,3})\s?\+\s?(\d{2})(?:\s?\.\s?(\d{1,2}))?", re.I)
_STA4 = re.compile(r"\bSTA\w{0,3}\W*(\d{1,2})4(\d{2})\s?\.\s?(\d{2})\b", re.I)          # 5+13.79 read as 5413.79
_FOLD = str.maketrans({"S": "5", "O": "0", "I": "1", "L": "1", "|": "1", "!": "1", "Z": "2", "G": "6", "B": "8"})


def clean(t: str) -> str:
    t = t.translate(str.maketrans({"’": "'", "‘": "'", "′": "'", "`": "'", "”": '"', "“": '"', "″": '"', "—": "-", "–": "-", "~": "-"}))
    return re.sub(r"\s+", " ", t)


def system_of_title(title: str | None) -> str | None:
    """What a sheet's pipes are for, by its title: storm, ww or water."""
    t = (title or "").upper()
    if re.search(r"\bSTORM|\bDRAIN|\bCULVERT", t):
        return "storm"
    if re.search(r"\bWASTE\s?WATER|\bSANITARY|\bSEWER|\bWW\b", t):
        return "ww"
    return "water" if re.search(r"\bWATER|\bFIRE LINE", t) else None


def fold(name: str) -> str:
    """A line's name with the letters a reader mixes up made the same: A5 is read as AS, G3 as 63."""
    return re.sub(r"[^A-Z0-9.]", "", (name or "").upper().translate(_FOLD))


def notes_in(text: str) -> list[dict]:
    """Every pipe note in one line of text: {ft (None: the number wasn't readable), size, box, material, slope}."""
    t, out = clean(text), []
    for m in NOTE.finditer(t):
        ft = Decimal(re.sub(r"[,\s]", "", m.group(1))) if m.group(1) else None
        size = int(m.group(4)) if m.group(4) else None
        if size is not None and not 2 <= size <= 144:
            continue
        rest = t[m.end():m.end() + 40]
        mat, slope = MATERIAL.search(rest), SLOPE.search(rest)
        out.append({"ft": ft if ft and 0 < ft <= MAX_FT else None, "size": size, "box": f"{m.group(2)}x{m.group(3)}" if m.group(2) else None,
                    "material": _material(mat.group(1)) if mat else None, "slope": slope.group(1).replace(" ", "") if slope else None,
                    "span": (m.start(), m.end())})
    return out


def _material(m: str) -> str:
    m = re.sub(r"[\s.\-]", "", m.upper())
    return {"DI": "DIP", "HPPP": "PP", "SDR": "PVC", "C900": "PVC"}.get(m, m)


# ---------------------------------------------------------------- one reading of a sheet

def _found(lines) -> list[dict]:
    """The notes in one reading, with where they stand and what's written round them."""
    out = []
    for ln in lines:
        h = ln.bottom - ln.top
        if h > 0.6:                                          # two texts taken for one: the letters' own height
            h = min((w.bottom - w.top for w in ln.words), default=h)
        for n in notes_in(ln.text):
            a, b = n.pop("span")                             # the note's own words: far off on the same line there may be others, or specks
            at, mine = 0, []
            for w in ln.words:
                if at < b and at + len(w.text) > a:
                    mine.append(w)
                at += len(w.text) + 1
            mine = mine or ln.words
            nx0, nx1 = min(w.x0 for w in mine), max(w.x1 for w in mine)
            cx = (nx0 + nx1) / 2
            cy = (ln.top + ln.bottom) / 2
            near = [o for o in lines if o is not ln and o.x0 < nx1 + 0.35 and o.x1 > nx0 - 0.35]
            under = [o for o in near if 0 <= o.top - ln.bottom < 1.2 * h]
            over = [o for o in near if 0 <= ln.top - o.bottom < 1.2 * h]
            if not n["material"]:
                m = next((m for m in (MATERIAL.match(clean(o.text).strip(" '\"|.:-")) for o in under) if m), None)
                n["material"] = _material(m.group(1)) if m else None
            if not n["slope"]:
                n["slope"] = next((m.group(1).replace(" ", "") for m in (SLOPE.search(clean(o.text)) for o in under) if m), None)
            name, pipe = next((m for m in (_name(o.text) for o in over) if m), (None, None))
            old = bool(OLD.search(ln.text) or any(OLD.match(clean(o.text).strip()) for o in over + under))
            out.append({**n, "x": cx, "y": cy, "x0": nx0, "x1": nx1, "h": h, "name": name, "pipe": pipe, "old": old})
    return out


def _name(text: str) -> tuple[str, str] | None:
    """(G2, 1) of "G2-P1", the pipe's own name written over its length."""
    m = re.search(r"(?<![A-Z0-9])([A-Z0-9]{1,3}(?:\.\d{1,2}){0,3})\s?[-=]{1,2}\s?P\s?([!|Il\d]{1,2})\b", clean(text).upper())
    return (m.group(1), re.sub(r"\D", "1", m.group(2))) if m else None


def _same(a: dict, b: dict) -> bool:
    return abs(a["y"] - b["y"]) < max(0.09, 0.6 * a["h"]) and min(a["x1"], b["x1"]) - max(a["x0"], b["x0"]) > 0.3 * min(a["x1"] - a["x0"], b["x1"] - b["x0"]) \
        and abs(a["x"] - b["x"]) < 1.0


def merge(reads: list[list[dict]], look=None) -> list[dict]:
    """The readings of one sheet put together. sure: two of them say the same. look(note) reads one note again by itself, for the others."""
    groups: list = []
    for i, r in enumerate(reads):
        for n in r:
            g = next((g for g in groups if i not in g["from"] and _same(g["all"][0], n)), None)
            if g:
                g["all"].append(n)
                g["from"].add(i)
            else:
                groups.append({"all": [n], "from": {i}})
    lone: list = []                                          # one note whose two readings stood a little apart
    for g in groups:
        a = g["all"][0]
        t = next((o for o in lone if len(o["from"]) == 1 and not o["from"] & g["from"] and abs(o["all"][0]["y"] - a["y"]) < 0.12 and abs(o["all"][0]["x"] - a["x"]) < 2.2
                  and a["ft"] and (o["all"][0]["ft"], o["all"][0]["size"]) == (a["ft"], a["size"])), None) if len(g["from"]) == 1 else None
        if t:
            t["all"] += g["all"]
            t["from"] |= g["from"]
        else:
            lone.append(g)
    groups, out = lone, []
    for g in groups:
        votes = Counter((n["ft"], n["size"], n["box"]) for n in g["all"] if n["ft"] is not None)
        if look and (not votes or votes.most_common(1)[0][1] < 2):
            for n in look(g["all"][0]):
                if n["ft"] is not None and any(n["size"] == a["size"] and n["box"] == a["box"] for a in g["all"]):
                    votes[(n["ft"], n["size"], n["box"])] += 1
        base = {k: next((n[k] for n in g["all"] if n[k]), None) for k in ("material", "slope", "name", "pipe")}
        first = g["all"][0]
        top = votes.most_common(2)
        best = top[0][0] if top else (None, first["size"], first["box"])
        out.append({"ft": best[0], "size": best[1], "box": best[2], **base, "old": any(n["old"] for n in g["all"]),
                    "x": round(first["x"], 2), "y": round(first["y"], 2), "bbox": [round(min(n["x0"] for n in g["all"]), 2), round(first["y"] - 0.7 * first["h"], 2),
                                                                                       round(max(n["x1"] for n in g["all"]), 2), round(first["y"] + 0.7 * first["h"], 2)],
                    "sure": bool(top) and top[0][1] >= 2 and (len(top) == 1 or top[0][1] >= 2 * top[1][1])})
    return out


# ---------------------------------------------------------------- which line it belongs to, and does it add up?

def line_names(title: str | None) -> list[str]:
    """[G1, G2, G2.1, G3] of "STORM SEWER PROFILE - LINE G1, G2, G2.1, G3"."""
    m = re.search(r"\bLINES?\s+(.+)$", (title or "").upper())
    return [x for x in re.split(r"\s*(?:,|&|\bAND\b)\s*", m.group(1).strip()) if re.fullmatch(r"[A-Z0-9][A-Z0-9.\-]{0,9}", x)] if m else []


def stations(lines, axes: list[dict]) -> list[tuple[str, float]]:
    """(line's name, feet) of every structure's station: "G2-S2 STA:1+45.80", "LINE G2 STA: 0+18.41". One that stands nowhere near its place
    along the profile's own stations was misread (14+34 for 1+34)."""
    out = []
    for ln in lines:
        t = clean(ln.text).upper()
        m = _STA.search(t) or _STA4.search(t)
        n = m and (re.search(r"\bLINE\W+([A-Z0-9.]{1,8})\s*$", t[:m.start()].strip()) or re.search(r"([A-Z0-9]{1,3}(?:\.\d{1,2}){0,3})\s?-+\s?[S5]\W?\w{1,2}\s*$", t[:m.start()].strip()))
        if n:
            ft = (0 if re.match(r"0\d", m.group(1)) else int(m.group(1))) * 100 + int(m.group(2)) + float("0." + (m.group(3) or "0"))
            under = [a for a in axes if a["x0"] - 2 <= ln.cx <= a["x1"] + 4 and a["top"] > ln.top]
            if any(abs(ft - (a["pts"][0][1] + a["feet"] * (ln.cx - a["pts"][0][0]))) <= 8 * a["feet"] for a in under):
                out.append((n.group(1), ft))
    return out


def _alike(a: str, b: str) -> bool:
    return len(a) == len(b) and all(x == y or {x, y} <= {"S", "3", "5", "8"} or {x, y} <= {"1", "7", "I", "L"} for x, y in zip(a, b))


def assign(notes: list[dict], names: list[str], views: list[dict], axes: list[dict]) -> None:
    """notes[i]["line"]: the pipe's own name when it's one of the sheet's lines, else the drawing it stands in, else the sheet's only line."""
    known = {fold(n): n for n in names}
    for n in notes:
        ax = [a for a in axes if a["x0"] - 1.7 <= n["x"] <= a["x1"] + 2.5 and a["top"] > n["y"]]
        n["axis"] = min(ax, key=lambda a: a["top"] - n["y"]) if ax else None
        n["box_"] = next((i for i, v in enumerate(views) if v.get("label") and v.get("bbox") and v["bbox"][0] <= n["x"] <= v["bbox"][2] and v["bbox"][1] <= n["y"] <= v["bbox"][3]), None)
    odd = []
    for i, v in enumerate(views):
        m = re.search(r"\bLINE\s+(.+?)\s*(?:PROFILE|PLAN)?\s*$", (v.get("label") or "").upper())
        said = re.sub(r"\s+", "", m.group(1)) if m else None
        inside = Counter(n["name"] for n in notes if n["box_"] == i and n.get("name"))
        v["line"] = known.get(fold(said)) if said else None
        if said and not v["line"]:                           # "LINE DS" over pipes named D5: the pipes know better
            v["line"] = next((n for n, _c in inside.most_common() if fold(n) == fold(said)), None)
            if v["line"]:
                known.setdefault(fold(v["line"]), v["line"])
            else:
                odd.append((v, said))
    for v, said in odd:                                      # "LINE FS" on a sheet of F1, F2, F3, F4, where only F3 is still without a drawing
        free = [n for n in names if all(o["line"] != n for o in views)]
        left = [n for n in free if _alike(n, said)] or [n for n in free if any(fold(said[:i] + said[i + 1:]) == fold(n) for i, c in enumerate(said) if c in "17IL|")]      # E71 for E1
        v["line"] = left[0] if len(left) == 1 else said
        known.setdefault(fold(v["line"]), v["line"])
    for n in notes:
        own = known.get(fold(n["name"])) if n.get("name") else None
        n["line"] = own or (views[n["box_"]]["line"] if n["box_"] is not None else None) or (names[0] if len(names) == 1 else None)
    for n in notes:                                          # one with no name of its own: its neighbours in the same profile have one
        if not n["line"] and n["axis"]:
            near = Counter(o["line"] for o in notes if o["line"] and o["axis"] is n["axis"])
            n["line"] = near.most_common(1)[0][0] if near else None


def settle(sheets: list[dict]) -> dict:
    """The whole project's sheets together ([{"notes", "marks"}], as read_pdf gives them, in the order of the set). A pipe drawn on two sheets
    is counted once: notes[i]["out"] says why one isn't. Returns {line: {"feet", "by_stations", "ok": True | False | None}}; None: its stations
    couldn't tell."""
    seen: dict = {}
    for si, s in enumerate(sheets):
        for n in s["notes"]:
            n["out"] = "existing pipe, or marked to remove" if n["old"] else None
            if n["out"] or n["ft"] is None:
                continue
            what = (n["ft"], n["size"], n["box"])
            key = ("pipe", fold(n["line"]), n["pipe"], *what) if n["line"] and n["pipe"] else ("long", *what) if not n["line"] and n["ft"] >= 20 and n["ft"] % 1 else None
            if key and seen.get(key, si) != si:              # the same pipe on the next sheet, or the same 162.12 ft where two plans meet
                n["out"] = f"the same pipe is on sheet {sheets[seen[key]].get('no') or seen[key] + 1} too"
            elif key:
                seen[key] = si
    out: dict = {}
    for f in dict.fromkeys(fold(n["line"]) for s in sheets for n in s["notes"] if n["line"]):
        def mine():
            return [(si, n) for si, s in enumerate(sheets) for n in s["notes"] if n["line"] and fold(n["line"]) == f and not n["out"]]
        marks = [m for s in sheets for m in s["marks"] if fold(m[0]) == f]
        if not mine() or not marks:
            continue
        name = mine()[0][1]["line"]
        starts = [s["starts"][k] for s in sheets for k in s.get("starts", {}) if fold(k) == f]
        most = 1.3 * float(sum(n["ft"] or 0 for _si, n in mine())) + 60
        begin = 0 if starts and min(starts) <= 0 else min(ft for _n, ft in marks)
        at = [ft for _n, ft in marks if ft - begin <= most] or [ft for _n, ft in marks]      # 24+92 for 2+92: far past all its pipe
        span = max(at) - (0 if starts and min(starts) <= 0 else min(at))
        near = 4 + 0.012 * span

        def total():
            return float(sum(n["ft"] or 0 for _si, n in mine()))
        if span < 5:
            continue
        if total() - span > near:                            # too long: a pipe that runs over onto the next sheet, or a piece of a note
            pipes = mine()
            for i, (si, n) in enumerate(pipes):
                twin = next((o for sj, o in pipes[:i] if sj != si and (o["ft"], o["size"]) == (n["ft"], n["size"])), None)
                if n["ft"] and (twin or not n["sure"]) and abs(total() - float(n["ft"]) - span) <= near:
                    n["out"] = "the same pipe is on the sheet before it too" if twin else "a piece of another note, misread"
                    break
        full = all(n["ft"] for _si, n in mine())
        ok = True if full and abs(total() - span) <= near else False
        if not ok and total() > span:                        # its last structure's station wasn't read: right as far as the stations go
            run = 0.0
            for _si, n in sorted(mine(), key=lambda p: (p[0], p[1]["x"])):
                run += float(n["ft"] or 0)
                if abs(run - span) <= near:
                    ok = None
        nos = {int(n["pipe"]) for _si, n in mine() if n["pipe"] and len(n["pipe"]) < 3}
        gone = [f"{name}-P{i}" for i in range(1, max(nos) + 1) if i not in nos] if nos and all(n["pipe"] for _si, n in mine()) else []
        out[name] = {"feet": round(total(), 2), "by_stations": round(span, 2), "ok": ok, "missing": gone if ok is False and total() < span else []}
    return out


# ---------------------------------------------------------------- a whole sheet

def _turn(img, how: int):
    from PIL import Image
    return img if how == 0 else img.transpose(Image.Transpose.ROTATE_270 if how == 90 else Image.Transpose.ROTATE_90)


def _looker(img, dpi):
    """A note cut out of the picture and read by itself at three sizes."""
    def look(n):
        import pytesseract
        from PIL import Image, ImageOps
        h = n["h"]
        box = [max(0, n["x0"] - 9 * h), max(0, n["y"] - 0.95 * h), n["x1"] + 1.5 * h, n["y"] + 0.95 * h]
        cut, got = img.crop(tuple(int(v * dpi) for v in box)), []
        for tall in (30, 40, 52):
            k = tall / max(1, h * dpi)
            im = ImageOps.expand(cut.resize((max(1, int(cut.size[0] * k)), max(1, int(cut.size[1] * k))), Image.Resampling.LANCZOS), 20, 255)
            try:
                got += notes_in(pytesseract.image_to_string(im, config="--oem 1 --psm 7", timeout=30).replace("\n", " "))
            except RuntimeError:
                continue
        return got
    return look


def read_pdf(pdf_path, page_no: int, title: str | None = None, views: list[dict] | None = None, turned: bool | None = None) -> dict:
    """{"notes": [{ft, size, box, material, slope, line, x, y, bbox, sure, old}], "marks", "starts", "how"}. turned: read the notes written up and down
    the sheet too (on by itself for a plan; a profile has none). Raises RuntimeError in plain words when it can't be read."""
    from estimator.plan_engine import ocr, pdf_pages, scale_text
    from estimator.plan_engine.pdf_pages import Line

    page = pdf_pages.read_one(pdf_path, page_no)
    names, views = line_names(title), [dict(v) for v in views or []]
    if page.words and any(notes_in(ln.text) for ln in page.lines):
        notes = merge([_found(page.lines)])
        for n in notes:
            n["sure"] = n["ft"] is not None                  # the PDF's own text, not a reading of its picture
        return _done(notes, page.lines, names, views, "text", title)
    if not ocr.available():
        raise RuntimeError(ocr.status_note())
    import pypdfium2 as pdfium
    from PIL import Image
    turned = not re.search(r"\bPROFILES?\b", (title or "").upper()) if turned is None else turned
    small = min(DPIS[0], 11000 / max(page.width, page.height, 1))
    with pdf_pages.PDFIUM_LOCK:                              # drawn once: on a busy plan that takes longer than reading it
        doc = pdfium.PdfDocument(str(pdf_path))
        try:
            p = doc[page_no - 1]
            try:
                full = p.render(scale=small / 72).to_pil().convert("L")
            finally:
                p.close()
        finally:
            doc.close()
    full = full.point(lambda v: 255 if v > 225 else v)
    k = DPIS[1] / DPIS[0]
    pictures = [(small, full), (small * k, full.resize((round(full.size[0] * k), round(full.size[1] * k)), Image.Resampling.LANCZOS))]
    notes, every = [], []
    for how in (0, 90, 270) if turned else (0,):
        reads, look = [], None
        for dpi, img in pictures[:1] if how else pictures:   # the few written up and down are read once, then each by itself
            img = _turn(img, how)
            try:
                lines = [Line(r) for r in scale_text._words(img, dpi)]
            except RuntimeError:
                if reads or how:
                    break
                raise RuntimeError("this sheet is so busy that reading it took too long; measure it by hand") from None
            found = _found(lines)
            if how:
                found = [n for n in found if n["size"] or n["box"]]
            reads.append(found)
            look = _looker(img, dpi)
            if not how:
                every += lines
        got = merge(reads, look) if reads else []
        for n in got if how else []:                         # back to where it stands on the sheet
            x, y, (x0, y0, x1, y1) = n["x"], n["y"], n["bbox"]
            W, H = page.width, page.height
            n.update(x=round(y, 2), y=round(H - x, 2), bbox=[y0, round(H - x1, 2), y1, round(H - x0, 2)]) if how == 90 else \
                n.update(x=round(W - y, 2), y=round(x, 2), bbox=[round(W - y1, 2), x0, round(W - y0, 2), x1])
        notes += [n for n in got if not how or n["ft"] is not None]
    return _done(notes, every, names, views, "picture", title)


def _done(notes, lines, names, views, how, title=None) -> dict:
    from estimator.plan_engine import scale_text, structure_notes
    axes = scale_text._runs(lines)
    assign(notes, names, views, axes)
    starts: dict = {}
    for n in notes:
        if n["line"] and n["axis"]:
            starts[n["line"]] = min(starts.get(n["line"], 10 ** 6), n["axis"]["pts"][0][1])
        for k in ("axis", "box_"):
            n.pop(k, None)
    return {"notes": sorted(notes, key=lambda n: (n["line"] or "~", n["x"])), "marks": sorted(set(stations(lines, axes))), "starts": starts, "how": how,
            "names": names, "structures": structure_notes.on_sheet(lines, system_of_title(title))}
