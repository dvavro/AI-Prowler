"""Takeoff import: bring in the measuring a contractor already did in Bluebeam, PlanSwift or zzTakeoff (takeoff_import).

2026-12-03 (David, takeoff parity with zzTakeoff, F6): "why are the import from Bluebeam and PlanSwift just simple plans
and texts?" - they are:

* Bluebeam keeps its measurements inside the PDF itself, as markups (annotations) with the item's name (Subject), the
  measured value as text ("1,234.56 sf", "45'-7\"", "12") and the kind of measurement. Uploading the PDF is enough:
  this reads the markups from the plan set's own file (or any PDF on this PC).
* PlanSwift, zzTakeoff and Bluebeam's Markups Summary export plain spreadsheets (CSV or Excel): an item name, a
  quantity, a unit and a page or sheet. Columns are found by name, or by a mapping.

Every item name is matched to a trade question (module_id + feeds): first a mapping given in the call, then names a
person confirmed before (remembered per company), then a guess from the trade's keywords and the unit. Names that can't
be matched are listed, never guessed at blindly. Imported quantities become PROPOSED measurements - nothing is priced
until a person approves them (takeoff_confirm), exactly like the AI's measurements. Asks first.
"""
from __future__ import annotations

import json
import re
from datetime import datetime, timezone
from decimal import Decimal, InvalidOperation
from pathlib import Path

from estimator.context import RequestContext
from estimator.errors import ConfirmationRequired, InvalidInput, NotFound, PermissionDenied

MAX_ITEMS = 5000
MAX_PDF_BYTES = 300 * 1024 * 1024
SHOW = 40                                   # rows listed in the preview
TABLE_SUFFIXES = (".csv", ".txt", ".xlsx", ".xlsm")
COLUMNS = {
    # 2026-12-03: the names real exports use - PlanSwift "Export by Page" (Page, Digitizer Item, Item Number, value,
    # Units), Bluebeam's Markups list / CSV Summary (Subject, Label, Page Label, Page Index, Measurement, Length, Area,
    # Count), zzTakeoff reports (Name, Qty, Unit, Measurement 1, Measurement 2 ...).
    "name": ("name", "item", "item name", "digitizer item", "takeoff name", "condition", "condition name", "subject",
             "description", "label", "takeoff item", "takeoff", "part"),
    "qty": ("quantity", "qty", "measurement", "measurement 1", "takeoff value", "measured", "total", "amount", "value",
            "quantity 1", "qty 1", "result", "length", "area", "count"),
    "unit": ("unit", "units", "uom", "qty uom", "measurement unit", "unit of measure", "qty unit", "quantity unit"),
    "page": ("page", "page label", "page number", "page index", "sheet", "sheet number", "sheet no", "page no",
             "drawing"),
}
# Bluebeam keeps the material in Label ("Tile 1", "Carpet 3") and the tool in Subject ("Area Measurement"): a row's
# Label wins when it has one. Separate Length / Area / Count / Volume columns fill in when the main value is blank.
LABEL_OVER = {"subject": "label"}
SIDE_QTY = {"area": "sqft", "length": "ft", "count": "ea", "volume": "cuyd", "perimeter": "ft"}
_TOTAL_ROW = re.compile(r"^\s*(grand\s+|sub\s*)?totals?\b|\btotals?\s*:?\s*$", re.I)
UNIT_WORDS = {
    "sf": "sqft", "sq ft": "sqft", "sq. ft.": "sqft", "sqft": "sqft", "ft²": "sqft", "ft2": "sqft", "square feet": "sqft",
    "sy": "sqyd", "sq yd": "sqyd", "yd²": "sqyd", "yd2": "sqyd",
    "lf": "ft", "ft": "ft", "feet": "ft", "foot": "ft", "lin ft": "ft", "'": "ft",
    "in": "in", "inch": "in", "inches": "in", '"': "in",
    "yd": "yd", "cy": "cuyd", "cu yd": "cuyd", "yd³": "cuyd", "yd3": "cuyd", "cf": "cuft", "cu ft": "cuft",
    "ft³": "cuft", "ft3": "cuft",
    "ea": "ea", "each": "ea", "count": "ea", "pcs": "ea", "pc": "ea", "qty": "ea",
}
KIND_OF_UNIT = {"sqft": "area", "sqyd": "area", "ft": "length", "in": "length", "yd": "length", "ea": "count",
                "cuyd": "volume", "cuft": "volume"}
_NUM_UNIT = re.compile(r"^\s*(-?[\d,]*\.?\d+)\s*([a-zA-Z²³'\".\s]*?)\s*$")


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _norm(text) -> str:
    return re.sub(r"\s+", " ", str(text or "").strip().lower())


def name_key(name: str) -> str:
    """The remembered-name key: lower case, punctuation as spaces ("2x4 Ext. Wall" == "2x4 ext wall")."""
    return re.sub(r"[^a-z0-9]+", " ", _norm(name)).strip()[:120]


# ---------------------------------------------------------------- reading values

def parse_value(text, unit_text: str = "") -> tuple[Decimal, str] | None:
    """A measured value as (qty, unit code): "1,234.56 sf", "45'-7\"", "12", "3.5 cy". None when it isn't one."""
    raw = str(text or "").strip()
    if not raw:
        return None
    raw = raw.replace("’", "'").replace("”", '"').replace("″", '"').replace("′", "'")
    if "'" in raw:                                            # feet and inches: 45'-7", 12' 6 1/2"
        from estimator.takeoff.slab_find import parse_feet_inches
        inches = parse_feet_inches(raw)
        if inches:
            return (Decimal(str(inches)) / Decimal(12)).quantize(Decimal("0.0001")), "ft"
    m = _NUM_UNIT.match(raw)
    if not m:
        return None
    try:
        qty = Decimal(m.group(1).replace(",", ""))
    except InvalidOperation:
        return None
    word = _norm(m.group(2) or unit_text).rstrip(".")
    if not word:
        return qty, ""
    unit = UNIT_WORDS.get(word) or UNIT_WORDS.get(word.replace(".", ""))
    if unit is None:
        from estimator.core.units.units import normalize_unit
        try:
            unit = normalize_unit(word)
        except Exception:  # noqa: BLE001
            return None
    return qty, unit


# ---------------------------------------------------------------- Bluebeam markups inside a PDF

def _pdf_text(v) -> str:
    from pdfminer.pdftypes import resolve1
    v = resolve1(v)
    if isinstance(v, bytes):
        from pdfminer.utils import decode_text
        try:
            return decode_text(v).strip()
        except Exception:  # noqa: BLE001
            return v.decode("latin-1", "replace").strip()
    return str(v).strip() if v is not None else ""


def _pdf_name(v) -> str:
    from pdfminer.pdftypes import resolve1
    v = resolve1(v)
    name = getattr(v, "name", v)
    if isinstance(name, bytes):
        name = name.decode("latin-1", "replace")
    return str(name or "").strip("/")


MEASURE_IT = {"PolygonDimension": "area", "PolyLineDimension": "length", "LineDimension": "length"}
SUBJECT_KIND = (("volume", "volume"), ("perimeter", "perimeter"), ("area", "area"), ("count", "count"),
                ("length", "length"), ("polylength", "length"), ("dimension", "length"))


def read_pdf_markups(path) -> dict:
    """Bluebeam (and other PDF) measurement markups: {"items": [...], "pages": n, "skipped": n}. Each item is one
    markup: name (its Subject, else Contents), kind, qty, unit, page_no. Markups that aren't measurements (clouds,
    text, highlights) are counted as skipped."""
    p = Path(str(path).strip().strip('"'))
    if not p.is_file():
        raise InvalidInput(f"can't find {p}", file=str(p))
    if p.stat().st_size > MAX_PDF_BYTES:
        raise InvalidInput("the PDF is over 300 MB", file=str(p))
    import pdfplumber
    items, skipped, pages = [], 0, 0
    try:
        pdf = pdfplumber.open(str(p))
    except Exception as exc:  # noqa: BLE001
        raise InvalidInput("that PDF could not be read; check it opens and isn't password protected") from exc
    with pdf:
        pages = len(pdf.pages)
        for page in pdf.pages:
            try:
                annots = page.annots or []
            except Exception:  # noqa: BLE001 - a page with broken annotations is skipped, not fatal
                continue
            for a in annots:
                data = a.get("data") or {}
                subtype = _pdf_name(data.get("Subtype"))
                if subtype in ("Link", "Popup", "Widget"):
                    continue
                it = _pdf_name(data.get("IT"))
                subj = _pdf_text(data.get("Subj"))
                contents = _pdf_text(data.get("Contents")) or (a.get("contents") or "").strip()
                kind = MEASURE_IT.get(it)
                if kind is None:
                    low = subj.lower()
                    kind = next((k for word, k in SUBJECT_KIND if word in low), None)
                if kind is None and "Measure" not in data:
                    skipped += 1
                    continue
                value = parse_value(contents.splitlines()[0] if contents else "")
                if kind == "count" and (value is None or value[1] not in ("", "ea")):
                    value = (Decimal(1), "ea")                # a count markup with no number counts one
                if value is None:
                    skipped += 1
                    continue
                qty, unit = value
                if not unit:
                    unit = {"area": "sqft", "length": "ft", "perimeter": "ft", "count": "ea",
                            "volume": "cuyd"}.get(kind or "", "ea")
                kind = kind or KIND_OF_UNIT.get(unit, "other")
                name = subj or (contents.splitlines()[0] if contents else "") or kind.title()
                items.append({"name": name[:200], "kind": kind, "qty": qty, "unit": unit,
                              "page_no": int(page.page_number), "page": str(page.page_number), "source": "bluebeam"})
                if len(items) > MAX_ITEMS:
                    raise InvalidInput(f"the PDF has more than {MAX_ITEMS:,} measurement markups; import part of it")
    return {"items": items, "pages": pages, "skipped": skipped}


# ---------------------------------------------------------------- spreadsheets (PlanSwift, zzTakeoff, Bluebeam summary)

def _find_columns(headers: list[str], columns: dict | None) -> dict:
    cols = dict(columns or {})
    unknown = set(cols) - set(COLUMNS)
    if unknown:
        raise InvalidInput(f"columns can name {', '.join(COLUMNS)}; not {', '.join(sorted(unknown))}")
    for field, col in cols.items():
        if col not in headers:
            raise InvalidInput(f"columns says {field} is '{col}', but the columns are: {', '.join(headers)}",
                               columns=headers)
    used = set(cols.values())
    by_norm = {_norm(h): h for h in headers}
    for field, names in COLUMNS.items():
        if field in cols:
            continue
        for n in names:
            if n in by_norm and by_norm[n] not in used:
                cols[field] = by_norm[n]
                used.add(by_norm[n])
                break
    return cols


def read_table(file_path, sheet: str | None = None) -> tuple[list, list]:
    """A CSV or Excel takeoff export's (headers, rows), lines above a CSV's real header row dropped. Also used by the
    web app's upload step (2026-12-04, human-style import walk-through: the upload step read a zzTakeoff CSV report
    with the pricing importer, which took its title line for the header, so the person was asked to pick columns)."""
    from estimator.pricing import importer
    p = Path(str(file_path).strip().strip('"'))
    if p.suffix.lower() not in TABLE_SUFFIXES:
        raise InvalidInput("a takeoff export must be a .pdf, .csv or .xlsx file", file=str(p))
    if not p.is_file():
        raise InvalidInput(f"can't find {p}", file=str(p))
    if p.stat().st_size > importer.MAX_BYTES:
        raise InvalidInput("the file is over 5 MB; export just the takeoff items", file=str(p))
    if p.suffix.lower() in (".xlsx", ".xlsm"):
        return importer._from_excel(p, sheet)
    data = p.read_bytes()
    for enc in ("utf-8-sig", "cp1252"):
        try:
            return _csv_table(data.decode(enc))
        except UnicodeDecodeError:
            continue
    raise InvalidInput("couldn't read the file's text; save it as CSV (UTF-8)", file=str(p))


def read_spreadsheet(*, file_path: str | None = None, csv_text: str | None = None, sheet: str | None = None,
                     columns: dict | None = None) -> dict:
    """Rows of a takeoff export: {"items": [...], "columns": {...}, "skipped": [...]}."""
    from estimator.pricing import importer
    headers, rows = _csv_table(csv_text) if csv_text else read_table(file_path, sheet)
    first_row = 2
    cols = _find_columns(headers, columns)
    if not columns and ("name" not in cols or "qty" not in cols):
        # Report exports (zzTakeoff, Excel reports) often start with a title, project name or date above the real
        # header row: look for it in the first rows.
        found = _header_lower_down(headers, rows)
        if found:
            headers, rows, skip = found
            first_row += skip
            cols = _find_columns(headers, None)
    if "name" not in cols or "qty" not in cols:
        raise InvalidInput('which columns hold the item name and the quantity? Give columns, e.g. {"name": "Item", '
                           '"qty": "Quantity", "unit": "Units", "page": "Page"}', columns=headers)
    by_norm = {_norm(h): h for h in headers}
    label_col = by_norm.get(LABEL_OVER.get(_norm(cols["name"]), ""))          # Bluebeam: Label over Subject
    side = [(by_norm[k], u) for k, u in SIDE_QTY.items() if k in by_norm and by_norm[k] != cols["qty"]]
    items, skipped = [], []
    for n, r in enumerate(rows, start=first_row):
        name = ((r.get(label_col) or "").strip() if label_col else "") or (r.get(cols["name"]) or "").strip()
        unit_text = r.get(cols["unit"], "") if "unit" in cols else ""
        raw_qty = r.get(cols["qty"])
        value = parse_value(raw_qty, unit_text)
        if value is None and not str(raw_qty or "").strip():
            for col, unit in side:                                              # Bluebeam's Length / Area / Count
                v = parse_value(r.get(col), "")
                if v is not None:
                    value = (v[0], v[1] or unit)
                    break
        if not name and value is None:
            continue
        if name and _TOTAL_ROW.search(name):
            skipped.append({"row": n, "name": name, "qty": raw_qty, "reason": "a total row (its items are counted)"})
            continue
        if not name or value is None:
            skipped.append({"row": n, "name": name or None, "qty": raw_qty,
                            "reason": "no item name" if not name else "the quantity isn't a number with a unit"})
            continue
        qty, unit = value
        tool_name = (r.get(cols["name"]) or "") + " " + name                  # Bluebeam: "Count Measurement" subject
        if not unit and qty == qty.to_integral_value() and re.search(r"\bcounts?\b", tool_name, re.I):
            unit = "ea"                                       # a Bluebeam / zzTakeoff count with no unit: each
        if not unit:
            skipped.append({"row": n, "name": name, "qty": str(qty), "reason": "no unit (add a unit column)"})
            continue
        page = (r.get(cols["page"]) or "").strip() if "page" in cols else ""
        items.append({"row": n, "name": name[:200], "kind": KIND_OF_UNIT.get(unit, "other"), "qty": qty, "unit": unit,
                      "page": page, "page_no": int(page) if page.isdigit() else None, "source": "spreadsheet"})
    items, group_rows = _drop_group_rows(items)
    skipped.extend(group_rows)
    if len(items) > MAX_ITEMS:
        raise InvalidInput(f"more than {MAX_ITEMS:,} takeoff rows; split the file")
    return {"items": items, "columns": cols, "skipped": skipped}


def _csv_table(text: str) -> tuple[list, list]:
    """A CSV export as (headers, rows). 2026-12-04 (human-style fixtures, step 4): a zzTakeoff report saved as CSV starts
    with a one-cell title line; read as the header, it cut every row down to its first column, so the import couldn't
    find the item and quantity columns (the Excel version was fine). Lines above the real header row are dropped."""
    import csv
    import io
    from estimator.pricing import importer
    lines = text.splitlines()
    raw = [r for r in csv.reader(io.StringIO(text)) if any(c.strip() for c in r)]
    for i, r in enumerate(raw[:10]):
        try:
            cols = _find_columns([c.strip() for c in r if c.strip()], None)
        except InvalidInput:
            continue
        if "name" in cols and "qty" in cols:
            if i:
                # keep the text from the header line on, so the importer's own reader (and its dialect sniffing) is used
                head = next((k for k, ln in enumerate(lines) if ln.strip() and next(csv.reader([ln])) == r), None)
                if head is not None:
                    text = "\n".join(lines[head:])
            break
    return importer._from_csv(text)


def _header_lower_down(headers: list, rows: list, look: int = 10):
    """(headers, rows, rows skipped) when a row near the top names the item and quantity columns, else None."""
    for i, r in enumerate(rows[:look]):
        values = [str(v or "").strip() for v in (r.get(h) for h in headers)]
        try:
            cols = _find_columns([v for v in values if v], None)
        except InvalidInput:
            continue
        if "name" in cols and "qty" in cols:
            new = [v or f"column {k + 1}" for k, v in enumerate(values)]
            body = [{new[k]: (rr.get(h) or "") for k, h in enumerate(headers)} for rr in rows[i + 1:]]
            return new, body, i + 1
    return None


def _drop_group_rows(items: list) -> tuple[list, list]:
    """A report grouped by folder (PlanSwift) or expanded a level (zzTakeoff) puts a group row above its items with
    their sum: counting both would double the quantity. A row whose quantity is the sum of the next two or more rows of
    the same unit is that group row, and is left out. Small counts are left alone: 2 outlets followed by 1 and 1 is
    more likely three real rows than a group - unless the row names no page while the rows under it do (2026-12-04,
    F6: zzTakeoff's "Plumbing 7 ea" over its fixtures), which is how a group row looks at any size."""
    keep, dropped = [], []
    for i, it in enumerate(items):
        under = items[i + 1:i + 3]
        pageless_group = (not (it.get("page") or "").strip() and len(under) == 2
                          and all((u.get("page") or "").strip() for u in under))
        if it["unit"] == "ea" and it["qty"] < 10 and not pageless_group:
            keep.append(it)
            continue
        total, k = Decimal(0), i + 1
        while k < len(items) and items[k]["unit"] == it["unit"] and total < it["qty"]:
            total += items[k]["qty"]
            k += 1
        if k - i - 1 >= 2 and total == it["qty"] and it["qty"] > 0:
            dropped.append({"row": it.get("row"), "name": it["name"], "qty": str(it["qty"]),
                            "reason": f"a group total of the {k - i - 1} rows under it (they're counted instead)"})
            continue
        keep.append(it)
    return keep, dropped


# ---------------------------------------------------------------- matching names to trade questions

def remembered(conn, company_id: str) -> dict:
    try:
        return {r["name_key"]: dict(r) for r in conn.execute(
            "SELECT * FROM takeoff_import_names WHERE company_id = ?", (company_id,))}
    except Exception:  # noqa: BLE001 - a database older than migration 34
        return {}


def _numeric_questions(mod) -> list:
    """Questions a quantity can feed: numbers with a unit, and whole-number counts (outlets, fixtures) with none."""
    return [q for q in mod.questions if (q.type == "number" and q.unit) or q.type == "integer"]


def _fits(unit: str, question) -> bool:
    from estimator.core.units.units import convert
    if not question.unit:
        return unit == "ea"
    try:
        convert(Decimal(1), unit, question.unit)
        return True
    except Exception:  # noqa: BLE001
        return False


# 2026-12-04 (human-style fixtures F5): the names takeoff programs and estimators commonly give their items, and the
# trade question each one is. Checked first, in order (the first that takes the unit wins: a return register is a
# return, a GFCI receptacle a GFCI). A name none of these fits goes to the trades' own keywords below.
COMMON_NAMES = tuple((re.compile(rx, re.I), mod, q) for rx, mod, q in (
    (r"\bgfci?\b|\bground\s*fault", "electrical", "gfci"),
    (r"\bweather\s*proof\b|\bwp\b", "electrical", "wp_outlets"),
    (r"\bquad\b|\bfour\s*plex|\b4\s*plex", "electrical", "quad_outlets"),
    (r"\busb\b", "electrical", "usb_outlets"),
    (r"\bdata\b|\btv\b|\bcat\s*[56]e?\b|\bcoax\b|\blow\s*voltage\b", "electrical", "low_voltage"),
    (r"\bfloor\s+(boxes|box|outlets?|receptacles?)\b", "electrical", "floor_boxes"),
    (r"\b(duplex|convenience)\b|\breceptacles?\b|\boutlets?\b|\brecepts?\b", "electrical", "outlets"),
    (r"\b3\s*-?\s*way\b|\bthree\s*way\b", "electrical", "switches_3way"),
    (r"\b4\s*-?\s*way\b|\bfour\s*way\b", "electrical", "switches_4way"),
    (r"\bdimmers?\b", "electrical", "dimmers"),
    (r"\bswitch(es)?\b", "electrical", "switches"),
    (r"\brecessed\b|\bcan\s+lights?\b|\bdown\s*lights?\b", "electrical", "recessed_lights"),
    (r"\bsmoke\s+(detectors?|alarms?)\b", "electrical", "smoke_detectors"),
    (r"\blight\s+fixtures?\b|\bceiling\s+lights?\b|\blighting\s+fixtures?\b", "electrical", "lights"),
    (r"\btoilets?\b|\bwater\s*closets?\b|\bw\s*c\b", "plumbing", "toilets"),
    (r"\b(kitchen|bar|prep)\s+sinks?\b", "plumbing", "kitchen_sinks"),
    (r"\b(bath(room)?|vanity|lav)\s+sinks?\b|\blavator(y|ies)\b|\blavs?\b", "plumbing", "sinks"),
    (r"\bshowers?\b|\bbath\s*tubs?\b|\btubs?\b", "plumbing", "showers"),
    (r"\bhose\s*bibb?s?\b|\bsill\s*cocks?\b|\bspigots?\b", "plumbing", "hose_bibs"),
    (r"\breturns?\b", "hvac", "returns"),
    (r"\bregisters?\b|\bdiffusers?\b|\bsupply\s+grilles?\b", "hvac", "registers"),
    (r"\bthermostats?\b", "hvac", "thermostats"),
    (r"\bfloor(ing)?\s+area\b|\bflooring\b", "flooring", "area_sqft"),
    (r"\bbase\s*boards?\b", "flooring", "baseboard_lf"),
    (r"\b(exterior|interior|partition|bearing|stud)\s+walls?\b", "framing", "wall_lf"),
))


def _common(name: str, unit: str, reg) -> dict | None:
    for rx, mid, qid in COMMON_NAMES:
        if not rx.search(name or ""):
            continue
        try:
            mod = reg.get(mid)
        except Exception:  # noqa: BLE001 - a registry without that trade
            continue
        q = next((q for q in _numeric_questions(mod) if q.id == qid), None) if mod else None
        if q is not None and _fits(unit, q):
            return {"module_id": mid, "feeds": qid}
    return None


def guess(name: str, unit: str, reg) -> dict | None:
    """A best guess at the trade question for an item name and unit, from the common names above, then each trade's
    keywords and question words. None unless one trade clearly wins and one of its questions takes the unit."""
    common = _common(name, unit, reg)
    if common:
        return common
    low = " " + name_key(name) + " "
    scored = []
    for mod in reg.list():
        words = {name_key(w) for w in (list(mod.keywords or ()) + [mod.name, mod.id.replace("_", " ")])}
        hits = [w for w in words if w and f" {w} " in low]
        if hits:
            scored.append((max(len(w) for w in hits), len(hits), mod))
    if not scored:
        return None
    scored.sort(key=lambda s: (s[0], s[1]), reverse=True)
    if len(scored) > 1 and scored[0][:2] == scored[1][:2]:
        return None                                           # two trades tie: ask
    mod = scored[0][2]
    fits = [q for q in _numeric_questions(mod) if _fits(unit, q)]
    if len(fits) > 1:
        tokens = set(low.split())

        def score(q):
            # more words shared with the id and label, then the id with the fewest extra words ("outlets" beats
            # "usb outlets" for "Count - Outlets")
            ids = set(name_key(q.id.replace("_", " ")).split())
            hit = len(tokens & (ids | set(name_key(q.label).split())))
            return (hit, len(tokens & ids) / len(ids) if ids else 0)
        ranked = sorted(fits, key=score, reverse=True)
        fits = [ranked[0]] if score(ranked[0])[0] and score(ranked[0]) > score(ranked[1]) else []
    if len(fits) != 1:
        return None
    return {"module_id": mod.id, "feeds": fits[0].id}


def _resolve(name: str, unit: str, given: dict, saved: dict, reg) -> dict:
    """{"module_id", "feeds", "how"} or {"skip": True, "how"} or {"how": "unmapped"}."""
    key = name_key(name)
    by_key = {name_key(k): v for k, v in given.items()}
    if key in by_key:
        v = by_key[key]
        if v in ("skip", None, "") or (isinstance(v, dict) and v.get("skip")):
            return {"skip": True, "how": "given"}
        if isinstance(v, str) and "." in v:
            m, f = v.split(".", 1)
            v = {"module_id": m, "feeds": f}
        if not isinstance(v, dict) or not v.get("module_id") or not v.get("feeds"):
            raise InvalidInput(f'mapping for "{name}" must be {{"module_id": "drywall", "feeds": "wall_sqft"}}, '
                               '"drywall.wall_sqft" or "skip"')
        return {"module_id": v["module_id"], "feeds": v["feeds"], "how": "given"}
    if key in saved:
        s = saved[key]
        if s["skip"]:
            return {"skip": True, "how": "remembered"}
        return {"module_id": s["module_id"], "feeds": s["feeds"], "how": "remembered"}
    g = guess(name, unit, reg)
    return {**g, "how": "guess"} if g else {"how": "unmapped"}


def _sheets(conn, ctx, plan_set_id: int | None) -> tuple[dict, dict]:
    if not plan_set_id:
        return {}, {}
    by_page, by_no = {}, {}
    for s in conn.execute("SELECT id, page_no, sheet_no FROM sheets WHERE plan_set_id = ? AND company_id = ?",
                          (int(plan_set_id), ctx.company_id)):
        by_page[int(s["page_no"])] = s["id"]
        if s["sheet_no"]:
            by_no[_norm(s["sheet_no"])] = s["id"]
    return by_page, by_no


# ---------------------------------------------------------------- the import

def import_takeoff(conn, ctx: RequestContext, estimate_id: int, *, plan_set_id: int | None = None,
                   file_path: str | None = None, csv_text: str | None = None, sheet: str | None = None,
                   columns: dict | None = None, mapping: dict | None = None, remember: bool = True,
                   confirm: bool = False, registry=None) -> dict:
    """Preview (confirm=false) or import (confirm=true) a takeoff as proposed measurements."""
    from estimator.estimating import service
    from estimator.takeoff import measurements as ms
    if ctx.role not in ms.PROPOSE_ROLES:
        raise PermissionDenied(f"only {', '.join(ms.PROPOSE_ROLES)} can import takeoffs", role=ctx.role)
    est = service._load_row(conn, ctx, int(estimate_id))
    reg = ms._registry(registry)
    given = dict(mapping or {})
    ps = None
    if plan_set_id:
        from estimator.drawing_model import store
        ps = store.load_plan_set(conn, ctx, int(plan_set_id))
        if ps["estimate_id"] != est["id"]:
            raise InvalidInput(f"plan set {plan_set_id} belongs to another estimate", plan_set_id=plan_set_id)
    sources = [x for x in (file_path, csv_text) if x]
    if len(sources) > 1:
        raise InvalidInput("give file_path or csv_text, not both")
    if not sources and ps is None:
        raise InvalidInput("give plan_set_id (read the Bluebeam markups in its PDF), file_path (a .pdf, .csv or .xlsx "
                           "on this PC) or csv_text (pasted rows)")
    skipped_rows, columns_used, read = [], None, {}
    if csv_text or (file_path and not str(file_path).strip().strip('"').lower().endswith(".pdf")):
        read = read_spreadsheet(file_path=file_path, csv_text=csv_text, sheet=sheet, columns=columns)
        items, skipped_rows, columns_used, what = read["items"], read["skipped"], read["columns"], "spreadsheet"
    else:
        path = file_path or (ps["file_path"] if ps else None)
        if ps is not None and not file_path and (ps["file_type"] or "").lower() != "pdf":
            raise InvalidInput(f"plan set {ps['id']} is a {ps['file_type']} file; Bluebeam markups are read from PDFs")
        read = read_pdf_markups(path)
        items, what = read["items"], "Bluebeam markups"
    if not items:
        return {"ok": True, "imported": 0, "found": 0, "source": what,
                "message": f"No measurements were found in the {what}"
                           + (f" ({read.get('skipped')} other markups were skipped)" if read.get("skipped") else "")
                           + ".", "skipped_rows": skipped_rows[:SHOW]}
    by_page, by_no = _sheets(conn, ctx, ps["id"] if ps else None)
    saved = remembered(conn, ctx.company_id)

    # Group the same item on the same page and unit (Bluebeam makes one markup per count or area).
    groups: dict[tuple, dict] = {}
    for it in items:
        sid = None
        if it.get("page") and _norm(it["page"]) in by_no:
            sid = by_no[_norm(it["page"])]
        elif it.get("page_no") is not None:
            sid = by_page.get(int(it["page_no"]))
        elif it.get("page"):
            # PlanSwift names pages "A-101 First Floor" and zzTakeoff "A-101 - FLOOR PLAN": the sheet number is the
            # first word.
            first = _norm(re.split(r"\s+[-–:]\s+|\s+", it["page"].strip(), maxsplit=1)[0])
            sid = by_no.get(first)
        k = (name_key(it["name"]), it.get("page") or "", it["unit"], it["kind"])
        g = groups.setdefault(k, {"name": it["name"], "kind": it["kind"], "unit": it["unit"], "qty": Decimal(0),
                                  "page": it.get("page") or "", "sheet_id": sid, "markups": 0,
                                  "source": it["source"]})
        g["qty"] += it["qty"]
        g["markups"] += 1

    rows, unmapped, problems, skipped_names = [], {}, [], set()
    for g in groups.values():
        r = _resolve(g["name"], g["unit"], given, saved, reg)
        if r.get("skip"):
            skipped_names.add(g["name"])
            continue
        if r["how"] == "unmapped":
            u = unmapped.setdefault(name_key(g["name"]), {"name": g["name"], "unit": g["unit"], "qty": Decimal(0),
                                                          "rows": 0})
            u["qty"] += g["qty"]
            u["rows"] += 1
            continue
        try:
            mod, q = ms._feed(reg, r["module_id"], r["feeds"])
            ms._in_question_unit(g["qty"], g["unit"], q)
        except InvalidInput as exc:
            problems.append({"name": g["name"], "module_id": r["module_id"], "feeds": r["feeds"],
                             "unit": g["unit"], "reason": exc.message})
            continue
        rows.append({**g, "module_id": mod.id, "trade": mod.name, "feeds": q.id, "question": q.label,
                     "question_unit": q.unit, "how": r["how"]})

    def show(r):
        return {"name": r["name"], "qty": ms._q(r["qty"]), "unit": r["unit"], "page": r["page"] or None,
                "sheet_id": r["sheet_id"], "trade": r["module_id"], "feeds": r["feeds"], "matched_by": r["how"],
                "markups": r["markups"]}

    preview = {
        "source": what, "found": len(items), "items": len(groups),
        "to_import": [show(r) for r in rows[:SHOW]], "more": max(0, len(rows) - SHOW),
        "unmapped": [{"name": u["name"], "qty": ms._q(u["qty"]), "unit": u["unit"]} for u in unmapped.values()][:SHOW],
        "problems": problems[:SHOW], "skipped_names": sorted(skipped_names)[:SHOW],
        "skipped_rows": skipped_rows[:SHOW], "columns": columns_used,
        "guesses": sum(1 for r in rows if r["how"] == "guess"),
    }
    if not rows:
        return {"ok": True, "imported": 0, **preview,
                "message": "Nothing matched a trade question yet. Give mapping, e.g. "
                           '{"Drywall Type A": "drywall.wall_sqft", "Old notes": "skip"}.'}
    if not confirm:
        guessed = preview["guesses"]
        raise ConfirmationRequired(
            f"Import {len(rows)} item(s) from the {what} into estimate {est['id']} as proposed measurements"
            + (f" ({guessed} matched by a guess - check them)" if guessed else "")
            + (f"; {len(unmapped)} name(s) aren't matched and will be left out" if unmapped else "")
            + "? Nothing is priced until a person approves them. Call again with confirm=true (add mapping to fix or "
              "match names).", **preview)
    now = _now()
    made = []
    with service.transaction(conn):
        for r in rows:
            calc = {"how": f"imported from {what}: \"{r['name']}\"" + (f" on page {r['page']}" if r["page"] else "")
                    + (f" ({r['markups']} markups)" if r["markups"] > 1 else ""),
                    "qty": ms._q(r["qty"]), "import": {"source": r["source"], "name": r["name"], "page": r["page"],
                                                       "markups": r["markups"], "matched_by": r["how"]}}
            if ps:
                calc["sheets"] = [{"plan_set_id": ps["id"], "sheet_id": r["sheet_id"]}] if r["sheet_id"] else []
            mid = conn.execute(
                "INSERT INTO measurements (company_id, estimate_id, module_id, feeds, sheet_id, kind, label, qty, unit,"
                " calc_json, method, confidence, status, proposed_by, created_at, updated_at)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,'typed',?,'proposed',?,?,?)",
                (ctx.company_id, est["id"], r["module_id"], r["feeds"], r["sheet_id"],
                 r["kind"] if r["kind"] in ms.KINDS else "other", r["name"], ms._q(r["qty"]), r["unit"],
                 json.dumps(calc), "0.6" if r["how"] == "guess" else "0.9", ctx.actor, now, now)).lastrowid
            made.append(mid)
        if remember:
            for key, v in {name_key(r["name"]): r for r in rows}.items():
                conn.execute(
                    "INSERT INTO takeoff_import_names (company_id, name_key, name, source, module_id, feeds, skip,"
                    " confirmed_by, confirmed_at) VALUES (?,?,?,?,?,?,0,?,?) ON CONFLICT (company_id, name_key) DO"
                    " UPDATE SET name = excluded.name, source = excluded.source, module_id = excluded.module_id,"
                    " feeds = excluded.feeds, skip = 0, confirmed_by = excluded.confirmed_by,"
                    " confirmed_at = excluded.confirmed_at",
                    (ctx.company_id, key, v["name"], v["source"], v["module_id"], v["feeds"], ctx.actor, now))
            for name in skipped_names:
                if (given.get(name) is not None or name_key(name) in {name_key(k) for k in given}):
                    conn.execute(
                        "INSERT INTO takeoff_import_names (company_id, name_key, name, skip, confirmed_by, confirmed_at)"
                        " VALUES (?,?,?,1,?,?) ON CONFLICT (company_id, name_key) DO UPDATE SET skip = 1,"
                        " module_id = NULL, feeds = NULL, confirmed_by = excluded.confirmed_by,"
                        " confirmed_at = excluded.confirmed_at", (ctx.company_id, name_key(name), name, ctx.actor, now))
        service._log(conn, ctx, est["id"], "takeoff_imported",
                     {"source": what, "measurements": made, "plan_set_id": ps["id"] if ps else None})
    return {"ok": True, "imported": len(made), "measurement_ids": made, **preview,
            "next": "check them and approve with takeoff_confirm - they're not priced until approved"}


def forget_name(conn, ctx: RequestContext, name: str, confirm: bool = False) -> dict:
    """Forget a remembered import name, so the next import asks (or guesses) again."""
    key = name_key(name)
    row = conn.execute("SELECT * FROM takeoff_import_names WHERE company_id = ? AND name_key = ?",
                       (ctx.company_id, key)).fetchone()
    if row is None:
        raise NotFound(f'no remembered import name "{name}"', name=name)
    if not confirm:
        raise ConfirmationRequired(f'Forget that "{row["name"]}" feeds '
                                   + (f'{row["module_id"]}.{row["feeds"]}' if not row["skip"] else "nothing (skip)")
                                   + "? Call again with confirm=true.")
    from estimator.estimating import service
    with service.transaction(conn):
        conn.execute("DELETE FROM takeoff_import_names WHERE company_id = ? AND name_key = ?", (ctx.company_id, key))
    return {"ok": True, "forgot": row["name"]}
