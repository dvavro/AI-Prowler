"""Civil takeoff: every pipe, inlet, manhole and fitting on the storm, wastewater and water sheets, by size and length (2026-12-24, David: "I want AI to do the
measurements for pipe sizes and length but the AI Measure is not light up").

The length and size of every pipe are written on the sheets ("127 LF OF 12" HDPE"), so they're read, not scaled: plan_engine/pipe_notes.py
reads them on this PC, without AI, adds each line up and holds it against its stations. When AI measuring is on, the AI looks at the few
notes this PC isn't sure of. The inlets, manholes, headwalls, wyes, bends and tie-ins are counted in the same reading (structure_notes.py). One run reads every sheet switched on for Civil, or only the open one. One proposed measurement for each
line and size on a sheet; a person approves them.
"""
from __future__ import annotations

import json
import os
import re
from collections import Counter
from concurrent.futures import BrokenExecutor, ProcessPoolExecutor, as_completed
from dataclasses import replace
from decimal import Decimal, InvalidOperation
from pathlib import Path

from estimator.context import RequestContext
from estimator.estimating import service
from estimator.takeoff import llm_takeoff as lt

MODULE_ID = "civil"
LABEL = "Civil Construction"
PLASTIC = ("HDPE", "PP", "PVC")
MAX_AI_NOTES = 8                     # on one sheet
STORM, WATER, SEWER = (10, 12, 18, 24, 30, 36, 42, 48, 60), (4, 6, 8, 10, 12, 16), (6, 8, 10, 12)
SYSTEMS = {"storm": "storm drain", "ww": "wastewater", "water": "water main"}

ASK_SYSTEM = ("You read small notes on civil construction drawings. Copy what is written exactly; use null for what you can't read, never guess. "
              "Reply with ONLY one JSON object, nothing else.")
ASK = ("Each of these {n} pictures shows one pipe note in its middle, such as 127 LF OF 12\" HDPE or 43.37' LF of 4\" PVC @ -0.30%. For each picture, in "
       "order, give the length in feet and the pipe's size in inches exactly as written. Reply with ONLY: {{\"notes\": [{{\"picture\": 1, \"length_ft\": \"127\", "
       "\"size_in\": 12}}]}}, with one entry for each picture; null for what you can't read.")


# ---------------------------------------------------------------- what a pipe is priced as

def system_of(title: str | None, material: str | None) -> str | None:
    from estimator.plan_engine.pipe_notes import system_of_title
    return system_of_title(title) or ("water" if material == "DIP" else "storm" if material in ("HDPE", "RCP", "CMP", "PP") else None)


def feeds_of(system: str | None, size: int | None, box: str | None, plastic: bool) -> tuple[str | None, int | None]:
    """(the Civil question this pipe answers, the size it's priced as): the same size, or the next one up."""
    if box:
        return ("box_lf", None) if system in ("storm", None) else (None, None)
    sizes = {"storm": STORM, "water": WATER, "ww": SEWER}.get(system or "", ())
    up = next((s for s in sizes if s >= (size or 0)), None)
    if up is None:
        return None, None
    return f"{system}_{up}_{'pl_' if system == 'storm' and plastic else ''}lf", up


# ---------------------------------------------------------------- the sheets

def sheets_to_read(conn, ctx: RequestContext, run: dict, everything: bool) -> list[dict]:
    from estimator.takeoff import sheet_trades
    sql = ("SELECT s.*, p.file_path, p.file_type FROM sheets s JOIN plan_sets p ON p.id = s.plan_set_id WHERE s.company_id = ? AND p.estimate_id = ?"
           " AND p.status = 'processed' AND p.id NOT IN (SELECT supersedes_plan_set_id FROM plan_sets WHERE supersedes_plan_set_id IS NOT NULL AND company_id = ?)")
    rows = [dict(r) for r in conn.execute(sql, (ctx.company_id, run["estimate_id"], ctx.company_id))]
    rows = [r for r in rows if (everything or r["id"] == run["sheet_id"]) and sheet_trades.is_active(conn, ctx.company_id, r["id"], MODULE_ID)]
    for r in rows:
        r["views"] = [{"id": v["id"], "label": v["label"], "bbox": json.loads(v["bbox_json"]) if v["bbox_json"] else None}
                      for v in conn.execute("SELECT id, label, bbox_json FROM viewports WHERE sheet_id = ? ORDER BY id", (r["id"],))]
    return sorted(rows, key=lambda r: ([int(x) if x.isdigit() else x for x in re.split(r"(\d+)", r["sheet_no"] or "~")][1:2] or [10 ** 6], r["sheet_no"] or "", r["page_no"]))


def _read_one(job: tuple) -> dict:
    """One sheet, in a process of its own: drawing a PDF can't be shared by threads."""
    path, page_no, title, views = job
    os.environ["OMP_THREAD_LIMIT"] = "1"                     # one processor for each sheet: Tesseract's own threads only get in each other's way
    from estimator.plan_engine import pipe_notes
    try:
        return pipe_notes.read_pdf(Path(path), page_no, title, views)
    except Exception as exc:  # noqa: BLE001 - one bad sheet doesn't stop the others; it's named in the results
        return {"notes": [], "marks": [], "starts": {}, "how": "", "structures": [], "error": str(exc)[:200]}


def read_sheets(sheets: list[dict], step) -> None:
    """Every sheet's notes, several sheets at once."""
    jobs = [(s["file_path"], s["page_no"], s["title"], s["views"]) for s in sheets]
    todo, many = list(range(len(sheets))), min(len(sheets), 8, max(1, (os.cpu_count() or 2) // 2))
    step(f"reading the pipe notes: 0 of {len(sheets)} sheets")
    if many > 1:
        try:
            with ProcessPoolExecutor(many) as pool:
                running = {pool.submit(_read_one, jobs[i]): i for i in todo}
                for f in as_completed(running):
                    sheets[running[f]].update(f.result())
                    todo.remove(running[f])
                    step(f"reading the pipe notes: {len(sheets) - len(todo)} of {len(sheets)} sheets")
        except (BrokenExecutor, OSError):                    # no more processes to be had: the rest one after another
            pass
    for i in list(todo):
        sheets[i].update(_read_one(jobs[i]))
        todo.remove(i)
        step(f"reading the pipe notes: {len(sheets) - len(todo)} of {len(sheets)} sheets")


def _profiles_only(sheets: list[dict]) -> None:
    """A pipe on both a plan and its profile is one pipe: where a system has profiles, its plans are left out."""
    has = {system_of(s["title"], None) for s in sheets if "PROFILE" in (s["title"] or "").upper() and any(n["ft"] for n in s["notes"])}
    for s in sheets:
        if "PROFILE" not in (s["title"] or "").upper() and system_of(s["title"], None) in has - {None}:
            for n in s["notes"]:
                n["out"] = n["out"] or "this pipe is measured on its profile"
            s["structures"] = []
            s["skipped"] = "its pipes are measured on their profiles"


# ---------------------------------------------------------------- the AI, for the few this PC isn't sure of

def _ask_ai(conn, ctx: RequestContext, run: dict, cfg: dict, s: dict, unsure: list[dict]) -> None:
    from estimator.agents import ai_log
    from estimator.drawing_model import crops
    person, w, h = replace(ctx, agent=None), float(s["width"] or 0) or 1e6, float(s["height"] or 0) or 1e6
    purpose = f"AI measuring: check {len(unsure)} pipe note(s) on sheet {s['sheet_no'] or s['page_no']}"
    preps = []
    for n in unsure:
        x0, y0, x1, y1 = n["bbox"]
        preps.append(crops.prepare(conn, person, s["id"], bbox=[round(v, 3) for v in (max(0, x0 - 0.8), max(0, y0 - 0.35), min(w, x1 + 0.4), min(h, y1 + 0.35))],
                                   purpose=purpose, provider=cfg["provider"], user_asked=True))
    text, _p, _m, log_id = lt._call(conn, ctx, cfg, run, ASK_SYSTEM, ASK.format(n=len(unsure)), [lt._image_payload(Path(p["file_path"])) for p in preps],
                                    purpose=purpose, images_refs=[lt._image_ref(p) for p in preps])
    obj = lt._parse_json_object(text)
    ai_log.set_parsed(conn, ctx.company_id, log_id, obj)
    for a in obj.get("notes") or []:
        try:
            n = unsure[int(a["picture"]) - 1]
            ft, size = Decimal(re.sub(r"[^\d.]", "", str(a["length_ft"]))), int(a["size_in"])
        except (KeyError, TypeError, ValueError, IndexError, InvalidOperation):
            continue
        if not 0 < ft <= 3000 or (n["size"] and size != n["size"]):
            continue
        n["sure"] = n["ft"] == ft                            # both read the same; else the AI's, for a person to look at
        n["ft"], n["ai"] = ft, True


# ---------------------------------------------------------------- the measurements

def _num(v) -> str:
    d = Decimal(str(v)).quantize(Decimal("0.01"))
    return f"{d.normalize():,f}"


def group(sheets: list[dict], checks: dict) -> tuple[list[dict], list[str]]:
    """(one measurement for each line and size on a sheet, what a person should know)."""
    out, lost = [], []
    for s in sheets:
        kinds = Counter((n["line"], n["material"]) for n in s["notes"] if n["material"])
        by: dict = {}
        for n in s["notes"]:
            if n["out"]:
                continue
            if n["ft"] is None:
                lost.append(f"sheet {s['sheet_no'] or s['page_no']}: a {n['size'] or n['box']} in pipe" + (f" on Line {n['line']}" if n["line"] else ""))
                continue
            mat, guessed = n["material"], False
            if not mat:                                      # not readable on this one: what the rest of its line is made of
                near = [(c, m) for (ln, m), c in kinds.items() if ln == n["line"]] or [(c, m) for (_l, m), c in kinds.items()]
                mat, guessed = (max(near)[1] if near else None), True
            by.setdefault((n["line"], n["size"], n["box"], mat), []).append((n, guessed))
        for (line, size, box, mat), ns in by.items():
            system = system_of(s["title"], mat)
            feeds, priced = feeds_of(system, size, box, mat in PLASTIC)
            ok = (checks.get(line) or {}).get("ok", "none") if line else "none"
            conf = {True: 0.97, None: 0.92, "none": 0.9, False: 0.6}[ok]
            if any(g for _n, g in ns):
                conf = min(conf, 0.75)
            if not all(n["sure"] for n, _g in ns):
                conf = min(conf, 0.85 if ok is True else 0.5)
            total = sum((n["ft"] for n, _g in ns), Decimal(0))
            what = f"{box.replace('x', ' x ')} ft box culvert" if box else f"{size} in {mat or 'pipe'}"
            how = " + ".join(_num(n["ft"]) + ("" if n["sure"] else " (?)") for n, _g in ns) + f" ft, as written on sheet {s['sheet_no'] or s['page_no']}"
            c = checks.get(line) if line else None
            if c and c["ok"] is not False:
                how += f". Line {line} adds up to {_num(c['feet'])} ft; its stations say {_num(c['by_stations'])}" + (" ✓" if c["ok"] else ", but the last one couldn't be read. The pipes before it agree")
            elif c:
                how += f". ⚠ Line {line} adds up to {_num(c['feet'])} ft but its stations say {_num(c['by_stations'])}: please check it on the drawing" \
                    + (f". No label was read for {', '.join(c['missing'])}: it may be on the drawing without one" if c.get("missing") else "")
            if any(g for _n, g in ns):
                how += f". ⚠ What some of it is made of wasn't readable; taken as {mat or 'unknown'}"
            if not all(n["sure"] for n, _g in ns):
                how += ". ⚠ (?) wasn't read for sure: please look at it"
            if priced and priced != size:
                how += f". Priced as {priced} in, the next size there's a price for"
            if not feeds:
                how += ". There's no price line for this kind and size, so it isn't in the price: add a line for it on the estimate"
            out.append({"sheet": s, "line": line, "feeds": feeds, "system": system, "size": size, "box": box, "material": mat, "qty": total, "confidence": conf, "how": how,
                        "label": (f"Line {line}: " if line else "") + what + (f" {SYSTEMS[system]}" if system and not box else ""),
                        "points": [[n["x"], n["y"]] for n, _g in ns], "ai": any(n.get("ai") for n, _g in ns)})
    return out, lost


COUNTS = {"inlet": ("inlets", "Storm inlets"), "manhole": ("storm_mh", "Storm manholes"), "headwall": ("headwalls", "Headwalls"), "fitting": ("storm_fittings", "Storm wyes and bends"),
          "basin": ("drain_basins", "Plastic drain basins"),
          "ww_mh": ("ww_mh", "Wastewater manholes"), "ww_service": ("ww_services", "Wastewater connections to buildings"), "tie_in": ("tie_ins", "Tie-ins to existing")}


def unlabelled(sheets: list[dict], found: list[dict]) -> dict:
    """{a sheet's index: its lines that have pipe but no structure whose label was read}. Each most likely ends in an inlet that isn't in the count."""
    from estimator.plan_engine.pipe_notes import fold
    has, out = {fold(o["line"]) for o in found if o["line"]}, {}
    for i, s in enumerate(sheets):
        bare = [ln for ln in dict.fromkeys(n["line"] for n in s["notes"] if n["line"] and not n["out"]) if fold(ln) not in has]
        loose = sum(1 for o in found if o["sheet"] == i and not o["line"] and o["kind"] in ("inlet", "manhole", "headwall", "basin"))      # counted, only their names weren't readable
        if s.get("structures") and len(bare) > loose:
            out[i] = bare
    return out


def count_items(sheets: list[dict], found: list[dict], checks: dict) -> list[dict]:
    """One count for each kind on a sheet, with a dot on every one."""
    from estimator.plan_engine.pipe_notes import fold
    ok, by, out, bare = {fold(k): c for k, c in checks.items()}, {}, [], unlabelled(sheets, found)
    for o in found:
        if o["kind"] in COUNTS:
            by.setdefault((o["sheet"], o["kind"]), []).append(o)
    for (si, kind), all_ in sorted(by.items(), key=lambda kv: (kv[0][0], list(COUNTS).index(kv[0][1]))):
        s, (feeds, label) = sheets[si], COUNTS[kind]
        no = s["sheet_no"] or s["page_no"]
        off = list(dict.fromkeys(o["line"] for o in all_ if o["line"] and not (ok.get(fold(o["line"])) or {"ok": True})["ok"]))
        loose = sum(1 for o in all_ if kind in ("inlet", "manhole", "headwall", "fitting") and not o["line"])
        how = ", ".join(f"{n} x {w}" for w, n in Counter(o["what"] for o in all_).most_common()) + f", as labelled on sheet {no}"
        names = list(dict.fromkeys(o["line"] for o in all_ if o["line"]))
        how += ". On Line " + ", ".join(names) if names else ""
        again = sum(1 for o in all_ if o["seen"] > 1)
        how += f". {again} of them also on another line's profile, counted once" if again else ""
        if off:
            how += ". ⚠ The numbering of " + ", ".join(f"Line {k} goes to S{ok[fold(k)]['of']} but {ok[fold(k)]['found']} were found" for k in off) + ": please check it on the drawing"
        if loose:
            how += f". ⚠ {loose} with a label that wasn't fully readable: please look at it"
        miss = bare.get(si) if kind == "inlet" else None
        if miss:
            how += f". ⚠ No structure's label was read on Line {', '.join(miss)}: if an inlet is at its end, add it to this number"
        out.append({"sheet": s, "line": None, "feeds": feeds, "system": None, "size": None, "box": None, "material": None, "qty": Decimal(len(all_)), "kind": "count", "unit": "ea",
                    "confidence": 0.6 if off or miss else 0.8 if loose else 0.95 if names else 0.88, "how": how, "label": label, "points": [[o["x"], o["y"]] for o in all_], "ai": False})
    return out


def _view_at(s: dict, points: list) -> int | None:
    x, y = points[0]
    inside = [v for v in s["views"] if v["label"] and v["bbox"] and v["bbox"][0] <= x <= v["bbox"][2] and v["bbox"][1] <= y <= v["bbox"][3]]
    return (inside or s["views"] or [{"id": None}])[0]["id"]


def propose(conn, ctx: RequestContext, run: dict, sheets: list[dict], items: list[dict]) -> list[int]:
    """The proposals, in one go: a rerun replaces this trade's earlier ones on the sheets it read; what a person approved stays when they asked for that."""
    keep, made, now = bool(run.get("keep_approved", 1)), [], lt._now()
    with service.transaction(conn):
        kept = set()
        for s in sheets:
            for r in conn.execute("SELECT id, label, feeds, qty, unit, status FROM measurements WHERE company_id = ? AND estimate_id = ? AND module_id = ? AND sheet_id = ?"
                                  " AND proposed_by = ?", (ctx.company_id, run["estimate_id"], MODULE_ID, s["id"], lt.PROPOSED_BY)).fetchall():
                if keep and r["status"] == "approved":
                    kept.add((s["id"], r["label"]))
                    continue
                conn.execute("DELETE FROM measurements WHERE id = ?", (r["id"],))
                service._log(conn, ctx, run["estimate_id"], "measurement_deleted", {"measurement_id": r["id"], "qty": r["qty"], "unit": r["unit"], "feeds": r["feeds"],
                                                                                    "status": r["status"], "reason": f"replaced by AI Auto Measure/Count #{run['id']}"})
        for m in items:
            s = m["sheet"]
            if (s["id"], m["label"]) in kept:                # approved before, and it stays
                continue
            calc = {"source": "llm" if m["ai"] else "plan_text", "auto_run_id": run["id"], "candidate_id": lt.CANDIDATE_ID, "how": m["how"], "qty": str(m["qty"]),
                    "civil_sheet_id": s["id"], "line": m["line"], "size_in": m["size"], "material": m["material"]}
            mid = conn.execute(
                "INSERT INTO measurements (company_id, estimate_id, module_id, feeds, sheet_id, viewport_id, kind, label, room, qty, unit, source_object_ids, calc_json,"
                " geometry_json, method, confidence, status, locked, proposed_by, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,'[]',?,?,'ai',?,'proposed',0,?,?,?)",
                (ctx.company_id, run["estimate_id"], MODULE_ID, m["feeds"], s["id"], _view_at(s, m["points"]), m.get("kind", "length"), m["label"], f"Sheet {s['sheet_no'] or s['page_no']}",
                 str(m["qty"] if m.get("unit") == "ea" else m["qty"].quantize(Decimal("0.01"))), m.get("unit", "lf"), json.dumps(calc), json.dumps({"type": "point", "points": m["points"]}), str(m["confidence"]), lt.PROPOSED_BY, now, now)).lastrowid
            service._log(conn, ctx, run["estimate_id"], "measurement_proposed", {"measurement_id": mid, "qty": str(m["qty"]), "unit": m.get("unit", "lf"), "feeds": m["feeds"]})
            made.append(mid)
    return made


def _remarks(sheets: list[dict], checks: dict, lost: list[str], ai_say: str, found: list[dict] = (), numbered: dict | None = None) -> list[str]:
    out = []
    if found:
        n = Counter(o["kind"] for o in found)
        out.append("Counted: " + ", ".join(f"{n[k]} {label[0].lower() + label[1:]}" for k, (_f, label) in COUNTS.items() if n[k]))
        wrong, right = [k for k, c in (numbered or {}).items() if not c["ok"]], sum(1 for c in (numbered or {}).values() if c["ok"])
        if right:
            out.append(f"✅ The count matches the structure numbers (S1, S2, ...) on {right} line(s)")
        if wrong:
            out.append("⚠ The count doesn't match the structure numbers, please check: " + ", ".join(f"Line {k} (goes to S{numbered[k]['of']}, {numbered[k]['found']} found)" for k in wrong))
        bare = unlabelled(sheets, found)
        if bare:
            out.append("⚠ Pipe, but no inlet or other structure read, so most likely one is missing on each: " + ", ".join(f"Line {', '.join(v)} (sheet {sheets[i]['sheet_no'] or sheets[i]['page_no']})" for i, v in bare.items()))
        if n["grease_trap"]:
            out.append(f"{n['grease_trap']} grease trap(s) on the plans, not in the count: add a line for it if it's yours")
    if any(system_of(s["title"], None) == "water" for s in sheets):
        out.append("Valves, hydrants, bends and tees on water plans are drawn as symbols, so they aren't counted: use ✳ Add symbol, or type them in")
    off = [k for k, c in checks.items() if c["ok"] is False]
    if off:
        out.append("⚠ Doesn't add up with its stations, please check: " + ", ".join(f"Line {k} ({_num(checks[k]['feet'])} ft, stations {_num(checks[k]['by_stations'])}" + (f"; no note read for {', '.join(checks[k]['missing'])}" if checks[k].get("missing") else "") + ")" for k in off))
    good = sum(1 for c in checks.values() if c["ok"])
    if good:
        out.append(f"✅ {good} line(s) add up with the stations on their profiles")
    if lost:
        out.append("⚠ A note is there but its length wasn't readable: " + "; ".join(lost[:12]))
    twice = [f"{_num(n['ft'])} ft of {n['size'] or n['box']} in on sheet {s['sheet_no']}" for s in sheets for n in s["notes"] if n["out"] and "the same pipe" in n["out"]]
    if twice:
        out.append("Counted once, though it's on two sheets: " + "; ".join(twice[:12]))
    old = sum(1 for s in sheets for n in s["notes"] if n["out"] and "existing" in n["out"])
    if old:
        out.append(f"{old} note(s) of existing pipe left out")
    if any(s.get("skipped") for s in sheets):
        out.append("Left out, " + "; ".join(f"sheet {s['sheet_no']}: {s['skipped']}" for s in sheets if s.get("skipped")))
    none = [s["sheet_no"] or str(s["page_no"]) for s in sheets if not s["notes"] and not s.get("error")]
    if none:
        out.append("No pipe notes found on sheet " + ", ".join(none))
    out += [f"⚠ Sheet {s['sheet_no'] or s['page_no']} couldn't be read: {s['error']}" for s in sheets if s.get("error")]
    if any("PROFILE" not in (s["title"] or "").upper() and s["notes"] and s.get("how") == "picture" for s in sheets):
        out.append("On plans (not profiles), a note written at a slant can be missed: compare the count with the drawing")
    return out + ([ai_say] if ai_say else [])


# ---------------------------------------------------------------- the whole run

def run_llm_civil(conn, ctx: RequestContext, run: dict, on_step=None) -> dict:
    """run is the auto_runs row. Its candidates say how much to read: {"id": "scope", "all_sheets": true}, or only its own sheet."""
    from estimator.agents import roles
    from estimator.plan_engine import pipe_notes, structure_notes

    def step(text):
        if on_step:
            on_step(text)
    step("finding the sheets")
    scope = json.loads(run.get("candidates_json") or "[]") if not isinstance(run.get("candidates"), list) else run["candidates"]
    everything = any(isinstance(c, dict) and c.get("all_sheets") for c in scope)
    sheets = sheets_to_read(conn, ctx, run, everything)
    readable = [s for s in sheets if s["file_type"] == "pdf" and Path(s["file_path"]).is_file()]
    if not readable:
        raise lt.LlmTakeoffError("there's no PDF sheet switched on for Civil to read - switch the sheets on from the Plans screen, or upload the plans again")

    read_sheets(readable, step)
    for s in readable:
        s["no"] = s["sheet_no"]
        # the structures' own stations too ("D5-S3 STA:1+59.73"): a line's last one is often read only with its inlet
        s["marks"] = sorted({*map(tuple, s["marks"]), *((o["line"], o["ft"]) for o in s.get("structures") or [] if o["line"] and o["no"] is not None and o["ft"])})
    checks = pipe_notes.settle(readable)

    unsure = [(s, [n for n in s["notes"] if not n["sure"] and not n["out"]][:MAX_AI_NOTES]) for s in readable]
    unsure = [(s, ns) for s, ns in unsure if ns]
    ai_say, provider, model = "", None, None
    if unsure:
        cfg, setting = roles.get_role(conn, ctx.company_id, lt.ROLE), lt.llm_setting(conn, ctx.company_id)
        if setting["enabled"] and setting["ready"]:
            step(f"the AI is checking {sum(len(ns) for _s, ns in unsure)} notes")
            provider, model = setting["provider"], setting["model"]
            for s, ns in unsure:
                try:
                    _ask_ai(conn, ctx, run, cfg, s, ns)
                except Exception as exc:  # noqa: BLE001 - what this PC read stands
                    ai_say = f"The AI didn't check the rest of the notes: {str(exc)[:200]}"
                    break
            checks = pipe_notes.settle(readable)
        else:
            ai_say = f"{sum(len(ns) for _s, ns in unsure)} note(s) weren't read for sure. With AI measuring on, the AI checks them"
    _profiles_only(readable)
    step("counting the inlets and manholes")
    found, numbered = structure_notes.settle(readable)
    step("working out the quantities")
    items, lost = group(readable, checks)
    items += count_items(readable, found, numbered)
    if not items:
        raise lt.LlmTakeoffError(f"no pipe notes such as 127 LF OF 12\" HDPE were found on the {len(readable)} sheet(s) read - measure the pipe with the Length tool"
                                 + (f" ({readable[0]['error']})" if readable[0].get("error") else ""))
    ids = propose(conn, ctx, run, readable, items)
    values: dict = {}
    for m in items:
        k = m["feeds"] or "not_priced"
        values[k] = str(Decimal(values.get(k, "0")) + m["qty"])
    remarks = _remarks(readable, checks, lost, ai_say, found, numbered)
    candidate = {"id": lt.CANDIDATE_ID, "source": "llm", "values": values, "evidence": {}, "confidence": None, "notes": ". ".join(remarks), "remarks": remarks,
                 "sheet_id": run["sheet_id"], "provider": provider, "model": model, "all_sheets": everything, "sheets": len(readable)}
    return {"measurement_ids": ids, "candidate": candidate, "sheet_id": run["sheet_id"], "provider": provider, "model": model,
            "summary": f"read {len(readable)} sheet(s): {len(items)} measurement(s), {_num(sum(m['qty'] for m in items if m.get('unit') != 'ea'))} ft of pipe, {sum(int(m['qty']) for m in items if m.get('unit') == 'ea')} counted; " + ". ".join(remarks)}


def civil_results(conn, ctx, row: dict) -> dict | None:
    """What a finished run read: the feet by size, and what a person should look at. Nothing here is approved."""
    from estimator.modules import get_registry
    cand = next((c for c in json.loads(row.get("candidates_json") or "[]") if isinstance(c, dict) and c.get("id") == lt.CANDIDATE_ID), None)
    ids = json.loads(row.get("measurement_ids_json") or "[]")
    if not cand:
        return None
    labels = {q.id: q.label for q in get_registry().get(MODULE_ID).questions}
    lines, sheets = [], {}
    for i in range(0, len(ids), 500):
        part = ids[i:i + 500]
        for r in conn.execute(f"SELECT m.id, m.label, m.feeds, m.qty, m.unit, m.status, m.calc_json, s.sheet_no FROM measurements m LEFT JOIN sheets s ON s.id = m.sheet_id"
                              f" WHERE m.company_id = ? AND m.id IN ({','.join('?' * len(part))}) ORDER BY m.id", (ctx.company_id, *part)):
            lines.append({"id": r["id"], "label": r["label"], "feeds": r["feeds"], "qty": r["qty"], "unit": r["unit"], "status": r["status"],
                          "how": json.loads(r["calc_json"] or "{}").get("how")})
            sheets.setdefault(r["feeds"] or "not_priced", []).append(r["sheet_no"] or "?")
    order, units = {q: i for i, q in enumerate(labels)}, {x["feeds"]: x["unit"] for x in lines}
    items = [{"feeds": f, "label": labels.get(f, "Pipe with no price line"), "qty": q, "unit": units.get(f, "lf"),
              "evidence": "on sheet " + ", ".join(dict.fromkeys(sheets.get(f, []))) if sheets.get(f) else ""}
             for f, q in sorted((cand.get("values") or {}).items(), key=lambda kv: order.get(kv[0], 999))]
    return {"lines": lines, "quantities": {"trade": MODULE_ID, "label": LABEL, "items": items, "sheet_id": cand.get("sheet_id"), "confidence": None,
                                           "notes": cand.get("notes") or "", "remarks": cand.get("remarks") or []}}
