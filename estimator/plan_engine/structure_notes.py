"""The structures written on storm profiles and wastewater plans (2026-12-24, David: "also add the inlet and manhole counts"): "G1-S1 STA:0+75.30 /
1-15' CURB INLET", "LINE E STA:0+21.35 / 1-48" MANHOLE / RIM=936.35", wyes, bends and headwalls.

On wastewater and water plans: the manholes, the connections to buildings and the tie-ins to what's there already.

A manhole where three lines meet is drawn on three profiles: it's known by its line and station, or by its elevations, and counts once.
"B-S7" at the end of Line B says it has 7 structures: the count is held against that. Works on the lines pipe_notes.py has read. No AI.
"""
from __future__ import annotations

import re
from collections import Counter

from estimator.plan_engine.pipe_notes import clean, fold

KINDS = (
    ("inlet", re.compile(r"\b(CURB|GRATE|AREA|DROP|COMBINATION)\s+INLET|\d\W{0,2}X\s?\d+\W{0,3}\s*GRATE\b", re.I)),
    ("manhole", re.compile(r"\bMANHOLE\b|\bJUNCTION BOX\b", re.I)),
    ("headwall", re.compile(r"\bHEADWALL\b|\bEND TREATMENT\b", re.I)),
    ("basin", re.compile(r"\bN\s?YLO\s?PLAST\b|\d\W{0,3}\s*DRAIN BASIN\b", re.I)),      # a plastic drain basin: its label has no name or station
    ("fitting", re.compile(r"\bWYE\b|\d\W{0,3}\s*BEND\b", re.I)),
)
_OWN = re.compile(r"(?<![A-Z0-9])([A-Z0-9]{1,3}(?:\.\d{1,2}){0,3})\s?-+\s?[S5]\s?(\d{1,2})\b")
_LINE = re.compile(r"\bLINE[^A-Z0-9|]{1,3}(?!STA)([A-Z0-9][A-Z0-9.]{0,7}|\|)")
_AT = re.compile(r"\bSTA\w{0,3}\W*(\d{1,3})\s?(?:\+|4)\s?(\d{2})(?:\s?[.\s]\s?(\d{1,2}))?")
_ELEV = re.compile(r"\b(?:RIM|TC|TG|INV(?:\s?IN|\s?OUT|\s?[NSEW]{1,2})?)\s?[=:]\s*(\d{2,4})\s?\.\s?(\d{2})\b")
_SIZE = re.compile(r"1\s?-\s?(\d{1,3}\W{0,2}(?:\s?X\s?\d{1,3}\W?)?)")
_BENT = re.compile(r"(\d{1,2}(?:\.\d+)?)\s?°")


def _kind(t: str) -> str | None:
    return next((k for k, rx in KINDS if rx.search(t)), None)


def _what(kind: str, t: str) -> str:
    """The structure in words: 10 ft curb inlet, 48 in manhole, 45° wye 18x12."""
    s = _SIZE.search(t)
    size = re.sub(r"[^\dX]", "", s.group(1).upper()) if s else ""
    if kind == "inlet":
        name = next((w.lower() for w in ("CURB", "GRATE", "AREA", "DROP") if w in t.upper()), "")
        return f"{size.replace('X', 'x')} {'ft' if name == 'curb' else 'in'} {name} inlet".strip() if size else f"{name} inlet".strip()
    if kind == "manhole":
        return f"{size} in manhole" if size and "X" not in size else "manhole"
    if kind == "headwall":
        return "headwall"
    if kind == "basin":
        d = re.search(r"(\d{1,2})\W{0,3}\s*(?:N\s?YLO|DRAIN)", t.upper())
        return (f"{d.group(1)} in " if d else "") + ("Nyloplast basin" if "PLAST" in t.upper() else "drain basin")
    deg = _BENT.search(t)
    both = re.search(r"(\d{1,2})\W{0,3}X\s?(\d{1,2})", t.upper())
    word = "wye" if "WYE" in t.upper() else "bend"
    return ((f"{deg.group(1)}° " if deg else "") + word + (f" {both.group(1)}x{both.group(2)}" if both else "")).strip()


def find(lines) -> list[dict]:
    """The structures of one storm sheet, from all its readings: [{kind, what, line, no, ft, elev, x, y}]. no: 7 of B-S7."""
    got: list = []
    for ln in lines:
        t = clean(ln.text)
        kind = _kind(t)
        h = min(max(ln.bottom - ln.top, 0.08), 0.16)
        if not kind or len(t) > 70:
            continue
        over = sorted((o for o in lines if o is not ln and o.top < ln.top - 0.45 * h and abs(o.bottom - ln.top) < 0.8 * h and o.bottom - o.top < 3.2 * h and o.x0 < ln.x1 + 1.2 and o.x1 > ln.x0 - 0.7), key=lambda o: o.x0)
        under = [o for o in lines if o is not ln and 0.45 * h < o.top - ln.top < 6.5 * h and o.x0 < ln.x1 + 0.5 and o.x1 > ln.x0 - 0.5]
        head = clean(" ".join(o.text for o in over)).upper().replace("£", "E")
        own, line = _OWN.search(head), _LINE.search(head)
        elev = {f"{m.group(1)}.{m.group(2)}" for o in under for m in _ELEV.finditer(clean(o.text).upper())}
        wings = kind == "headwall" and re.search(r"\bCONCRETE\b", t.upper())
        if not (own or line or elev or "STA" in head or wings or kind == "basin"):       # a word in a legend or a note, not a structure's own label
            continue
        at = _AT.search(head)
        ft = (0 if re.match(r"0\d", at.group(1)) else int(at.group(1))) * 100 + int(at.group(2)) + float("0." + (at.group(3) or "0")) if at else None
        got.append({"kind": kind, "what": _what(kind, t), "line": (own or line).group(1) if own or line else None, "no": int(own.group(2)) if own else None, "ft": ft,
                    "elev": elev, "x": round((ln.x0 + ln.x1) / 2, 2), "y": round((ln.top + ln.bottom) / 2, 2)})
    out: list = []
    for g in got:                                            # the same label in the other reading
        o = next((o for o in out if o["kind"] == g["kind"] and abs(o["x"] - g["x"]) < 0.8 and abs(o["y"] - g["y"]) < 0.16), None)
        if not o:
            out.append(g)
            continue
        if o["no"] is None and g["no"] is not None:
            o["line"], o["no"] = g["line"], g["no"]
        o["line"] = o["line"] or g["line"]
        o["ft"] = g["ft"] if o["ft"] is None else o["ft"]
        o["elev"] |= g["elev"]
        o["what"] = max(o["what"], g["what"], key=len)
    for o in out:
        o["elev"] = sorted(o["elev"])
    return out


def find_ww(lines) -> list[dict]:
    """The wastewater manholes of a plan: each block with a RIM. An existing one that a new pipe runs into is a tie-in; a grease trap is only named."""
    out: list = []
    for ln in lines:
        m = re.search(r"\bRIM\s?[=:]\s*(\d{2,4})\s?\.\s?(\d{2})", clean(ln.text).upper())
        if not m:
            continue
        rim = f"{m.group(1)}.{m.group(2)}"
        near = clean(" ".join(o.text for o in lines if o is not ln and abs(o.top - ln.top) < 1.0 and o.x0 < ln.x1 + 0.6 and o.x1 > ln.x0 - 0.8)).upper()
        kind, what = ("tie_in", "existing manhole") if "XIST" in near else ("grease_trap", "grease trap") if "GREASE" in near else ("ww_mh", "drop manhole" if "DROP" in near else "manhole")
        if kind == "tie_in" and "PROP" not in near:
            continue
        if not any(o["elev"] == [rim] for o in out):
            out.append(_plain(kind, what, ln, [rim]))
    return out


_JOINS = (("ww_service", re.compile(r"^\W*\d{1,2}\W{0,3}\s*(?:WASTE\s?WATER |SEWER |WW )?CONNECTION TO BUILDING\b", re.I)), ("tie_in", re.compile(r"^\W*CONNECT(?:ION)? TO EXIST", re.I)))


def _plain(kind: str, what: str, ln, elev=()) -> dict:
    return {"kind": kind, "what": what, "line": None, "no": None, "ft": None, "elev": list(elev), "x": round((ln.x0 + ln.x1) / 2, 2), "y": round((ln.top + ln.bottom) / 2, 2)}


def on_sheet(lines, system: str | None) -> list[dict]:
    """What there is to count on one sheet; system: storm, ww, water, or None when the title doesn't say."""
    out = find(lines) if system in ("storm", None) else []
    out += find_ww(lines) if system == "ww" else []
    for kind, rx in _JOINS:
        for ln in lines:
            t = clean(ln.text)
            if rx.search(t) and (kind != "ww_service" or system == "ww") and not any(o["kind"] == kind and abs(o["x"] - (ln.x0 + ln.x1) / 2) < 0.8 and abs(o["y"] - (ln.top + ln.bottom) / 2) < 0.16 for o in out):
                out.append(_plain(kind, "connection to a building" if kind == "ww_service" else t.lower().strip(" .,"), ln))
    return out


# ---------------------------------------------------------------- the whole project

def _match(a: dict, b: dict) -> int:
    """How sure it is that two labels are one structure; 0: they aren't."""
    if a["kind"] != b["kind"] or (a["no"] is None) != (b["no"] is None):
        return 0                                             # an inlet's own label stands only on its own profile
    la, lb, both = fold(a["line"] or ""), fold(b["line"] or ""), len(set(a["elev"]) & set(b["elev"]))
    if a["no"] is not None:
        return 9 if la == lb and a["no"] == b["no"] else 0
    near = a["ft"] is not None and b["ft"] is not None and abs(a["ft"] - b["ft"]) <= 0.3
    if la and lb and la != lb:
        return both if near else 0                           # the line's name misread: the same station and elevations
    if a["ft"] is not None and b["ft"] is not None:
        return 5 + both if near and la and lb else both if both > 1 or near else 0      # one elevation can be the same by chance
    return both


def settle(sheets: list[dict]) -> tuple[list[dict], dict]:
    """(every structure once, {line: {"found", "of", "ok"}}). sheets: [{"structures", "names"}] in the order of the set. Each structure is given to the
    sheet of its own line's profile: structure["sheet"] is an index into sheets; ["seen"]: how many times it's drawn."""
    every = [(si, dict(o)) for si, s in enumerate(sheets) for o in s.get("structures") or []]
    for si, o in every:                                      # P3-S2 on Line D3's profile: the first letter was misread
        names = sheets[si].get("names") or []
        if o["line"] == "|":                                 # Line I, or only the edge of a box beside "LINE A"
            o["line"] = "I" if not names or fold("I") in {fold(n) for n in names} else None
        if o["no"] is not None and o["line"] and names and fold(o["line"]) not in {fold(n) for n in names}:
            near = [n for n in names if len(n) > 1 and (fold(n)[1:] == fold(o["line"])[1:] or fold(o["line"])[:-1] == fold(n))]
            o["line"] = near[0] if len(near) == 1 else o["line"]
    every.sort(key=lambda e: (e[1]["ft"] is None or not e[1]["line"], not e[1]["line"], e[0], e[1]["x"]))      # the best read first: the others are held against them
    groups: list = []
    for si, o in every:
        best = max(groups, key=lambda g: max(_match(o, p) for i, p in g), default=None)
        if best and max(_match(o, p) for _i, p in best) > 0 and not any(i == si and abs(p["x"] - o["x"]) < 0.8 for i, p in best):
            best.append((si, o))
        else:
            groups.append([(si, o)])
    out = []
    for g in groups:
        line = Counter(o["line"] for _i, o in g if o["line"]).most_common(1)
        line = line[0][0] if line else None
        home = next(((i, o) for i, o in g if line and fold(line) in {fold(n) for n in sheets[i].get("names") or []}), g[0])
        fts = [o["ft"] for _i, o in g if o["ft"] is not None]
        out.append({**home[1], "sheet": home[0], "line": line, "no": next((o["no"] for _i, o in g if o["no"] is not None), None), "ft": Counter(fts).most_common(1)[0][0] if fts else None,
                    "what": max((o["what"] for _i, o in g), key=len), "seen": len(g), "sure": bool(line or home[1]["no"])})
    checks: dict = {}
    for f in dict.fromkeys(fold(o["line"]) for o in out if o["line"] and o["no"] is not None):
        mine = [o for o in out if o["line"] and fold(o["line"]) == f and o["kind"] in ("inlet", "manhole", "headwall", "fitting")]
        of = max(o["no"] for o in mine if o["no"] is not None)
        checks[next(o["line"] for o in mine)] = {"found": len(mine), "of": of, "ok": len(mine) == of}
    return out, checks
