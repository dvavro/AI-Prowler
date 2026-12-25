"""
doc_compare_media.py
====================
Tables and pictures for compare_documents (2026-12-23, David). Used by doc_compare.py.

Tables are compared cell by cell ("row Corners, column Spacing: 6 in -> 4 in") instead of as a
jumble of words. PDF tables with ruled lines are read with pdfplumber; Word tables come straight
from the file. A table without lines in a PDF is still compared as text.

Pictures (photos, details, whole drawing pages) are rendered and compared by eye-like matching:
the same, changed (with the changed areas boxed in red on a side-by-side picture), added or removed.
What a changed picture MEANS is for the person, or the AI looking at the side-by-side picture.
"""
from __future__ import annotations

import io
import re
import zipfile
from difflib import SequenceMatcher
from pathlib import Path

import doc_compare as dc

MIN_RULES = 6                 # drawn lines on a page before a table is looked for
DRAWING = 120                 # drawn lines that make a page a drawing (when it isn't a table)
MAX_TABLE_PAGES = 700
MAX_PICTURES = 400
SIDE = 900                    # pixels, long side


# ══════════════════════════════════════════════════════════════════════════════
# Reading
# ══════════════════════════════════════════════════════════════════════════════
def read_pdf(path: Path, doc: dc.Doc, other: dc.Doc, folder: Path, tag: str, say) -> None:
    """Fill doc.tables and doc.pictures."""
    import pdfplumber
    theirs = set(other.page_keys.values())
    want = [p for p, n in doc.rules.items() if MIN_RULES <= n <= 3000
            and (doc.page_keys.get(p) not in theirs or n >= DRAWING)]
    if len(want) > MAX_TABLE_PAGES:
        doc.notes.append(f"{doc.name}: tables were compared cell by cell on the first {MAX_TABLE_PAGES} pages that have them; "
                         "the rest were compared as text.")
        want = want[:MAX_TABLE_PAGES]
    covered = {}
    if want:
        with pdfplumber.open(str(path)) as pdf:
            for i, n in enumerate(want):
                if i % 10 == 0:
                    say(f"reading tables of {doc.name}: page {n:,}")
                page = pdf.pages[n - 1]
                try:
                    found = page.find_tables()
                except Exception:  # noqa: BLE001 - this page stays compared as text
                    found = []
                area = 0.0
                for t in found:
                    x0, y0, x1, y1 = t.bbox
                    rows = _clean(t.extract())
                    if not rows:
                        continue
                    area += max(0, x1 - x0) * max(0, y1 - y0)
                    title = ""
                    try:
                        above = page.crop((0, max(0, y0 - 48), page.width, max(1, y0))).extract_text() or ""
                        title = dc._tidy(above.strip().splitlines()[-1])[:90] if above.strip() else ""
                    except Exception:  # noqa: BLE001
                        pass
                    _add_table(doc.tables, {"pages": [n], "title": title, "rows": rows,
                                            "top": y0 < page.height * 0.25})
                covered[n] = area / max(1.0, float(page.width * page.height))
                page.close()
    _pictures_pdf(path, doc, covered, folder, tag, say)


def _clean(raw) -> list:
    rows = [[dc._tidy((c or "").replace("\n", " ")) for c in r] for r in raw or []]
    rows = [r for r in rows if any(r)]
    if len(rows) < 2 or max(len(r) for r in rows) < 2 or sum(1 for r in rows for c in r if c) < 4:
        return []
    keep = [i for i in range(max(len(r) for r in rows)) if any(i < len(r) and r[i] for r in rows)]
    return [[r[i] if i < len(r) else "" for i in keep] for r in rows]


def _add_table(tables: list, t: dict) -> None:
    """A table that goes on over the page is one table."""
    last = tables[-1] if tables else None
    if last and t["top"] and t["pages"][0] == last["pages"][-1] + 1 and len(last["rows"][0]) == len(t["rows"][0]) and \
            (t["rows"][0] == last["rows"][0] or not t["title"] or t["title"] == last["title"]):
        last["rows"] += t["rows"][1:] if t["rows"][0] == last["rows"][0] else t["rows"]
        last["pages"].append(t["pages"][0])
        return
    tables.append(t)


def _pictures_pdf(path: Path, doc: dc.Doc, covered: dict, folder: Path, tag: str, say) -> None:
    import pypdfium2 as pdfium
    pages = {}
    words = {}
    for t, p, _s in doc.lines:
        words[p] = words.get(p, 0) + len(t.split())
    for p, n in doc.rules.items():
        if n >= DRAWING and covered.get(p, 0) < 0.35 and words.get(p, 0) < 450:
            pages[p] = "drawing"
    for p in doc.images:
        pages.setdefault(p, "")
    if not pages:
        return
    pdf = pdfium.PdfDocument(str(path))
    try:
        for i, p in enumerate(sorted(pages)):
            if len(doc.pictures) >= MAX_PICTURES:
                doc.notes.append(f"{doc.name}: only the first {MAX_PICTURES} pictures were compared.")
                break
            if i % 10 == 0:
                say(f"looking at pictures of {doc.name}: page {p:,}")
            page = pdf[p - 1]
            w, h = page.get_size()
            boxes = [("drawing", (w * 0.04, h * 0.06, w * 0.96, h * 0.94))] if pages[p] == "drawing" else \
                [("picture", b) for b in _merge(doc.images[p])]
            for kind, (x0, y0, x1, y1) in boxes:
                x0, y0, x1, y1 = max(0, x0), max(0, y0), min(w, x1), min(h, y1)
                if x1 - x0 < 50 or y1 - y0 < 50:
                    continue
                full = (x1 - x0) * (y1 - y0) > 0.6 * w * h
                if kind == "picture" and full and words.get(p, 0) > 120:
                    continue                                   # a scanned page of text: compared as text
                scale = min(3.0, SIDE / max(x1 - x0, y1 - y0))
                im = page.render(scale=scale, crop=(x0, y0, w - x1, h - y1)).to_pil().convert("RGB")
                _keep(doc, im, p, kind, folder, tag)
            page.close()
    finally:
        pdf.close()


def _merge(boxes: list) -> list:
    """Pictures cut into strips or tiles are one picture."""
    out = [list(b) for b in boxes]
    again = True
    while again:
        again = False
        for i in range(len(out)):
            for j in range(i + 1, len(out)):
                a, b = out[i], out[j]
                if a[0] - 4 <= b[2] and b[0] - 4 <= a[2] and a[1] - 4 <= b[3] and b[1] - 4 <= a[3]:
                    out[i] = [min(a[0], b[0]), min(a[1], b[1]), max(a[2], b[2]), max(a[3], b[3])]
                    del out[j]
                    again = True
                    break
            if again:
                break
    return [tuple(b) for b in out]


def _keep(doc: dc.Doc, im, page: int, kind: str, folder: Path, tag: str) -> None:
    import numpy as np
    g = im.convert("L")
    if np.asarray(g).std() < 3:                                 # blank
        return
    v = np.asarray(g.resize((32, 32)), dtype="float32").ravel()
    v = (v - v.mean()) / (v.std() + 1e-6)
    same = [x for x in doc.pictures if x["size"] == im.size and float((x["v"] @ v) / 1024) > 0.9995]
    if same and kind == "picture":                              # a logo on every page counts once
        same[0]["pages"].append(page)
        return
    folder.mkdir(parents=True, exist_ok=True)
    f = folder / f"{tag}{len(doc.pictures) + 1}.png"
    im.save(f)
    doc.pictures.append({"pages": [page], "kind": kind, "file": str(f), "v": v, "size": im.size})


def read_docx(path: Path, doc: dc.Doc, folder: Path, tag: str) -> None:
    """Pictures of a Word file (its tables are read with the text)."""
    from PIL import Image
    skipped = 0
    with zipfile.ZipFile(path) as z:
        names = sorted((n for n in z.namelist() if n.startswith("word/media/")),
                       key=lambda n: [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", n)])
        for n in names[:MAX_PICTURES]:
            try:
                im = Image.open(io.BytesIO(z.read(n)))
                im = im.convert("RGBA")
                back = Image.new("RGB", im.size, "white")
                back.paste(im, mask=im.split()[3])
            except Exception:  # noqa: BLE001 - EMF / WMF drawings
                skipped += 1
                continue
            if min(back.size) < 60:
                continue
            back.thumbnail((SIDE, SIDE))
            _keep(doc, back, 0, "picture", folder, tag)
    if skipped:
        doc.notes.append(f"{doc.name}: {skipped} picture(s) in a format that can't be opened (EMF / WMF) were NOT compared.")


# ══════════════════════════════════════════════════════════════════════════════
# Tables
# ══════════════════════════════════════════════════════════════════════════════
def _rk(row: list) -> str:
    return "|".join(dc.key(c) for c in row)


def _alike(a: dict, b: dict) -> float:
    ka, kb = {_rk(r) for r in a["rows"]}, {_rk(r) for r in b["rows"]}
    first = {dc.soft_key(r[0]) for r in a["rows"] if r[0]} & {dc.soft_key(r[0]) for r in b["rows"] if r[0]}
    s = len(ka & kb) / max(1, min(len(ka), len(kb)))
    s = max(s, 0.8 * len(first) / max(1, min(len(ka), len(kb))))
    if a["title"] and dc.soft_key(a["title"]) == dc.soft_key(b["title"]):
        s += 0.25
    return s if len(a["rows"][0]) == len(b["rows"][0]) else s * 0.8


def compare_tables(old: list, new: list) -> list:
    pairs, free = [], list(range(len(new)))
    scored = sorted(((_alike(a, b), -abs(i - j), i, j) for i, a in enumerate(old) for j, b in enumerate(new)), reverse=True) \
        if len(old) * len(new) <= 250_000 else []
    used = set()
    for s, _d, i, j in scored:
        if s < 0.3:
            break
        if i in used or j not in free:
            continue
        used.add(i)
        free.remove(j)
        pairs.append((j, old[i], new[j]))
    out = []
    for j, a, b in sorted(pairs, key=lambda p: p[0]):
        d = _table_diff(a, b)
        out.append({"status": "changed" if d["cells"] or d["rows_added"] or d["rows_removed"] else "same",
                    "title": b["title"] or a["title"], "old_pages": a["pages"], "new_pages": b["pages"], **d, "_o": a, "_n": b})
    for i, a in enumerate(old):
        if i not in used:
            out.append({"status": "removed", "title": a["title"], "old_pages": a["pages"], "new_pages": [], "cells": [],
                        "rows_added": [], "rows_removed": a["rows"][:40], "_o": a, "_n": None})
    for j in free:
        b = new[j]
        out.append({"status": "added", "title": b["title"], "old_pages": [], "new_pages": b["pages"], "cells": [],
                    "rows_added": b["rows"][:40], "rows_removed": [], "_o": None, "_n": b})
    return out


def _table_diff(a: dict, b: dict) -> dict:
    ra, rb = a["rows"], b["rows"]
    head = rb[0] if sum(1 for c in rb[0] if c and not re.match(r"^[\d$.,%/ \"'-]+$", c)) >= max(1, len(rb[0]) // 2) else []
    cells, added, removed = [], [], []

    def cell_changes(x, y):
        name = next((c for c in y if c), "") or "row"
        for k in range(max(len(x), len(y))):
            p, q = x[k] if k < len(x) else "", y[k] if k < len(y) else ""
            if dc.key(p) != dc.key(q):
                cells.append({"row": name[:80], "col": (head[k] if k < len(head) and head[k] else f"column {k + 1}")[:60],
                              "old": p[:300], "new": q[:300]})
    for op, i1, i2, j1, j2 in SequenceMatcher(None, [_rk(r) for r in ra], [_rk(r) for r in rb], autojunk=False).get_opcodes():
        if op == "equal":
            continue
        A, B = ra[i1:i2], list(rb[j1:j2])
        for x in A:
            best = max(B, key=lambda y: _row_alike(x, y), default=None)
            if best is not None and _row_alike(x, best) >= 0.45:
                cell_changes(x, best)
                B.remove(best)
            else:
                removed.append(x)
        added += B
    return {"cells": cells, "rows_added": added, "rows_removed": removed}


def _row_alike(x: list, y: list) -> float:
    n = max(len(x), len(y))
    s = sum(1 for p, q in zip(x, y) if dc.key(p) == dc.key(q)) / n
    if x and y and x[0] and dc.soft_key(x[0]) == dc.soft_key(y[0]):
        s = max(s, 0.6)
    return s


def _words(rows) -> set:
    return {dc.key(w).strip(".,;:") for r in rows for c in r for w in c.split()}


def fold(changes: list, tables: list, same_scans: tuple = (set(), set())) -> int:
    """Sentences that are only table cells are already covered by the cell-by-cell list. They stay in the report,
    under their own heading. Returns how many."""
    spans = []
    for t in tables:
        o, n = t["_o"], t["_n"]
        title = [[t["title"]]]                                  # the line above often runs into the first row
        spans.append((set(t["old_pages"]), set(t["new_pages"]), _words(o["rows"] + title) if o else set(),
                      _words(n["rows"] + title) if n else set(),
                      _words([[c["old"]] for c in t["cells"]] + t["rows_removed"]), _words([[c["new"]] for c in t["cells"]] + t["rows_added"])))
    n = 0
    for c in changes:
        if c["kind"] in ("moved",):
            continue
        ow = [w for w in (dc.key(x).strip(".,;:") for x in (c.get("old") or "").split()) if re.search(r"\w", w)]
        nw = [w for w in (dc.key(x).strip(".,;:") for x in (c.get("new") or "").split()) if re.search(r"\w", w)]
        if (not ow or c.get("old_page") in same_scans[0]) and (not nw or c.get("new_page") in same_scans[1]):
            c["was"], c["kind"] = c["kind"], "picture_text"
            continue
        # a sentence that runs from the text into the table: only the words that changed have to be the table's
        cut, put = ([dc.key(x).strip(".,;:") for o, w in c.get("marked") or [] if o == op for x in w.split()] for op in "-+")
        for po, pn, wo, wn, co, cn in spans:
            here = (not ow or c.get("old_page") in po) and (not nw or c.get("new_page") in pn)
            if here and (all(w in wo for w in ow) and all(w in wn for w in nw) or
                         c["kind"] == "changed" and all(w in co for w in cut) and all(w in cn for w in put)):
                c["was"], c["kind"] = c["kind"], "table_text"
                n += 1
                break
    return n


# ══════════════════════════════════════════════════════════════════════════════
# Pictures
# ══════════════════════════════════════════════════════════════════════════════
def _diff(a: dict, b: dict):
    """(share of the picture that differs, mask) at the same size."""
    import numpy as np
    from PIL import Image, ImageFilter
    A, B = Image.open(a["file"]).convert("L"), Image.open(b["file"]).convert("L")
    if A.size != B.size:
        A = A.resize(B.size)
    x = np.asarray(A.filter(ImageFilter.BoxBlur(1)), dtype="int16")
    y = np.asarray(B.filter(ImageFilter.BoxBlur(1)), dtype="int16")
    m = np.abs(x - y) > 45
    return float(m.mean()), m


def compare_pictures(old: list, new: list, folder: Path, say=lambda s: None) -> list:
    left_o, left_n, out = list(old), list(new), []

    def corr(a, b):
        return float((a["v"] @ b["v"]) / 1024)

    def shape_ok(a, b):
        r = (a["size"][0] / a["size"][1]) / (b["size"][0] / b["size"][1])
        return 0.85 < r < 1.18
    same_pages = []
    for a in list(left_o):
        for b in sorted(left_n, key=lambda b: -corr(a, b))[:3]:
            if corr(a, b) > 0.99 and shape_ok(a, b) and _diff(a, b)[0] < 0.0006:
                left_o.remove(a)
                left_n.remove(b)
                same_pages.append((a, b))
                break
    ranked = sorted(((corr(a, b), i, j) for i, a in enumerate(left_o) for j, b in enumerate(left_n)
                     if shape_ok(a, b) and a["kind"] == b["kind"]), reverse=True)
    uo, un = set(), set()
    for s, i, j in ranked:
        if s < 0.55:
            break
        if i in uo or j in un:
            continue
        uo.add(i)
        un.add(j)
        a, b = left_o[i], left_n[j]
        share, mask = _diff(a, b)
        n = len(out) + 1
        out.append({"n": n, "status": "changed", "kind": b["kind"], "old_page": a["pages"][0], "new_page": b["pages"][0],
                    "share": round(share * 100, 1), "file": _side(a, b, mask, folder / f"change{n}.jpg")})
    for i, a in enumerate(left_o):
        if i not in uo:
            n = len(out) + 1
            out.append({"n": n, "status": "removed", "kind": a["kind"], "old_page": a["pages"][0], "new_page": None,
                        "file": _side(a, None, None, folder / f"change{n}.jpg")})
    for j, b in enumerate(left_n):
        if j not in un:
            n = len(out) + 1
            out.append({"n": n, "status": "added", "kind": b["kind"], "old_page": None, "new_page": b["pages"][0],
                        "file": _side(None, b, None, folder / f"change{n}.jpg")})
    return out, same_pages


def _side(a, b, mask, path: Path) -> str:
    """Old and new next to each other; what differs is boxed in red on the new one."""
    from PIL import Image, ImageDraw, ImageFont
    ims = [Image.open(x["file"]).convert("RGB") if x else None for x in (a, b)]
    w = max(i.size[0] for i in ims if i)
    h = max(i.size[1] for i in ims if i)
    if mask is not None and ims[1] is not None:
        d = ImageDraw.Draw(ims[1])
        step = 18
        cells = {(r // step, c // step) for r, c in zip(*mask.nonzero())}
        while cells:                                            # join touching cells into one box
            todo, box = [cells.pop()], []
            while todo:
                r, c = todo.pop()
                box.append((r, c))
                for near in ((r + dr, c + dc_) for dr in (-1, 0, 1) for dc_ in (-1, 0, 1)):
                    if near in cells:
                        cells.remove(near)
                        todo.append(near)
            rs, cs = [r for r, _c in box], [c for _r, c in box]
            d.rectangle((min(cs) * step - 3, min(rs) * step - 3, (max(cs) + 1) * step + 3, (max(rs) + 1) * step + 3),
                        outline=(214, 32, 32), width=3)
    sheet = Image.new("RGB", (w * 2 + 30, h + 40), "white")
    d = ImageDraw.Draw(sheet)
    try:
        f = ImageFont.load_default(size=20)
    except TypeError:
        f = ImageFont.load_default()
    for k, (im, label) in enumerate(zip(ims, ("OLD", "NEW"))):
        x = 10 + k * (w + 10)
        d.text((x, 8), label + ("" if im else ": not there"), font=f, fill=(20, 40, 46))
        if im:
            sheet.paste(im, (x, 36))
    path.parent.mkdir(parents=True, exist_ok=True)
    sheet.save(path, quality=82)
    return str(path)
