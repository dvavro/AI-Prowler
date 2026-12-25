"""AI Auto Measure/Count for Civil (2026-12-24, David: "the AI Measure is not light up and it says to set the trade, but the trade is already set")."""
import json
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plan_engine"))
from pdfmaker import make_pdf
from test_pipe_notes import profile

from estimator.agents import ai_log
from estimator.context import personal_context
from estimator.drawing_model import crops, store
from estimator.estimating import quick, service
from estimator.modules import get_registry
from estimator.takeoff import llm_civil, llm_takeoff as lt, measurements as ms

CTX = personal_context()
WATER = [(4, 5, 9, "162.12' LF of 8\" PVC @ 0.00%"), (12, 5, 9, "17.08' LF of 6\" DIP @ 0.00%"), (4, 9, 9, "20.50' LF of 10\" PVC @ 0.00%"), (12, 9, 9, "99.00' LF of 30\" PVC @ 0.00%")]


@pytest.fixture
def job(db, tmp_path):
    est = service.create_estimate(db, CTX, "School drainage")["id"]
    ids = {}
    for no, title, texts in (("85", "STORM SEWER PROFILE - LINE G", profile("G", [(80, 12, "HDPE"), (127, 18, "RCP")])), ("86", "STORM SEWER PROFILE - LINE H", profile("H", [(60, 12, "HDPE")])),
                             ("40", "STORM SEWER PLAN", [(4, 5, 9, '80 LF OF 12" HDPE')]), ("114", "WATER PLAN 5 OF 6", WATER)):
        f = make_pdf(tmp_path / f"{no}.pdf", [{"w": 36, "h": 24, "texts": texts}])
        ps = store.upload(db, CTX, est, str(f), confirm=True)["plan_set_id"]
        store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": no, "title": title, "discipline": "civil", "units": "paper_in", "width": 36, "height": 24,
                                                     "viewports": [{"key": "p"}], "objects": []}]}, "fake")
        ids[no] = db.execute("SELECT id FROM sheets WHERE plan_set_id = ?", (ps,)).fetchone()[0]
    db.commit()
    return {"est": est, "ids": ids}


def go(db, job, all_sheets=True, no="85", keep=1, rid=1):
    run = {"id": rid, "company_id": CTX.company_id, "estimate_id": job["est"], "sheet_id": job["ids"][no], "viewport_id": 1, "module_id": "civil", "keep_approved": keep,
           "candidates_json": json.dumps([{"id": "scope", "all_sheets": all_sheets}])}
    steps = []
    return llm_civil.run_llm_civil(db, CTX, run, on_step=steps.append), steps


def rows(db):
    return [tuple(r) for r in db.execute("SELECT room, label, qty, feeds, status FROM measurements ORDER BY id")]


def test_every_pipe_by_size_and_length(db, job):
    got, steps = go(db, job)
    assert {r[:4] for r in rows(db)} == {
        ("Sheet 85", "Line G: 12 in HDPE storm drain", "80.00", "storm_12_pl_lf"), ("Sheet 85", "Line G: 18 in RCP storm drain", "127.00", "storm_18_lf"),
        ("Sheet 86", "Line H: 12 in HDPE storm drain", "60.00", "storm_12_pl_lf"),
        ("Sheet 114", "8 in PVC water main", "162.12", "water_8_lf"), ("Sheet 114", "10 in PVC water main", "20.50", "water_10_lf"),
        ("Sheet 114", "30 in PVC water main", "99.00", None), ("Sheet 114", "6 in DIP water main", "17.08", "water_6_lf")} and len(rows(db)) == 7
    said = " ".join(got["candidate"]["remarks"])
    assert "2 line(s) add up" in said and "sheet 40: its pipes are measured on their profiles" in said            # a pipe on the plan and its profile is one pipe
    how = json.loads(db.execute("SELECT calc_json FROM measurements WHERE feeds = 'storm_18_lf'").fetchone()[0])["how"]
    assert "its stations say 207 ✓" in how
    assert "no price line" in json.loads(db.execute("SELECT calc_json FROM measurements WHERE feeds IS NULL").fetchone()[0])["how"]
    assert "reading the pipe notes: 4 of 4 sheets" in steps
    # approved, they price: concrete and plastic side by side
    ids = [r[0] for r in db.execute("SELECT id FROM measurements WHERE feeds IS NOT NULL")]
    ms.confirm_measurements(db, CTX, ids, confirm=True)
    ans = {r["feeds"]: 0 for r in db.execute("SELECT feeds FROM measurements WHERE feeds IS NOT NULL")}
    for r in db.execute("SELECT feeds, qty FROM measurements WHERE feeds IS NOT NULL"):
        ans[r["feeds"]] += float(r["qty"])
    assert ans["storm_12_pl_lf"] == 140
    e = service.get_estimate(db, CTX, job["est"])
    e = quick.answer(db, CTX, job["est"], "civil", ans, e["rev"], get_registry())
    lines = {li["description"] for s in e["sections"] for li in s["line_items"]} if "line_items" in e["sections"][0] else str(e)
    assert "Storm drain, 18 in RCP" in lines and "Storm drain, 12 or 15 in HDPE or PP" in lines and "Water main, 10 in C900 or ductile iron" in lines


def with_structures(tmp_path, db, job):
    """Line J: two pipes, a wye, a manhole and two inlets; the manhole again on Line K's profile."""
    mh = lambda x: [(x, 1.0, 9, "LINE J STA:0+80.00"), (x, 1.18, 9, '1-48" MANHOLE'), (x, 1.36, 9, "RIM=938.98"), (x, 1.54, 9, 'INV OUT=931.41 18" (SE)')]      # noqa: E731
    j = profile("J", [(80, 12, "HDPE"), (127, 18, "RCP")]) + mh(6) + [(10, 1, 9, "LINE J STA:1+20.00"), (10, 1.18, 9, '1-45° WYE 18"x12"'), (10, 1.36, 9, 'INV IN=932.91 18"'),
                                                                      (14, 1, 9, "J-S4 STA:2+07.00"), (14, 1.18, 9, "1-10' CURB INLET"), (14, 1.36, 9, "TC=939.92")]
    k = profile("K", [(60, 12, "HDPE")]) + mh(6) + [(10, 1, 9, "K-S1 STA:0+60.00"), (10, 1.18, 9, '1-24"x24" GRATE INLET'), (10, 1.36, 9, "TG=938.75")]
    for no, texts in (("87", j), ("88", k)):
        f = make_pdf(tmp_path / f"{no}.pdf", [{"w": 36, "h": 24, "texts": texts}])
        ps = store.upload(db, CTX, job["est"], str(f), confirm=True)["plan_set_id"]
        store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": no, "title": f"STORM SEWER PROFILE - LINE {'J' if no == '87' else 'K'}", "discipline": "civil", "units": "paper_in",
                                                     "width": 36, "height": 24, "viewports": [{"key": "p"}], "objects": []}]}, "fake")
    db.commit()


def test_the_inlets_and_manholes_in_the_same_run(db, job, tmp_path):
    with_structures(tmp_path, db, job)
    got, steps = go(db, job)
    counts = [tuple(r) for r in db.execute("SELECT room, label, qty, unit, feeds, kind FROM measurements WHERE unit = 'ea' ORDER BY id")]
    assert counts == [("Sheet 87", "Storm inlets", "1", "ea", "inlets", "count"), ("Sheet 87", "Storm manholes", "1", "ea", "storm_mh", "count"),
                      ("Sheet 87", "Storm wyes and bends", "1", "ea", "storm_fittings", "count"), ("Sheet 88", "Storm inlets", "1", "ea", "inlets", "count")]
    assert any(r[1] == "Line J: 18 in RCP storm drain" for r in rows(db)) and "counting the inlets and manholes" in steps
    said = " ".join(got["candidate"]["remarks"])
    assert "2 storm inlets, 1 storm manholes" in said and "Line J (goes to S4, 3 found)" in said and "structure numbers (S1, S2, ...) on 1 line(s)" in said
    m = db.execute("SELECT calc_json, geometry_json, confidence FROM measurements WHERE feeds = 'storm_mh'").fetchone()
    assert "1 x 48 in manhole" in m[0] and "counted once" in m[0] and "Line J goes to S4 but 3 were found" in m[0] and len(json.loads(m[1])["points"]) == 1 and float(m[2]) == 0.6
    seen = llm_civil.civil_results(db, CTX, {"candidates_json": json.dumps([got["candidate"]]), "measurement_ids_json": json.dumps(got["measurement_ids"])})
    assert ("Curb and area inlets", "2", "ea") in [(i["label"], i["qty"], i["unit"]) for i in seen["quantities"]["items"]]
    # a line with pipe whose inlet's label wasn't read is named, not passed over
    sheets = [{"sheet_no": "64", "notes": [{"line": "A3", "out": None}, {"line": "A4", "out": None}], "structures": [1]}]
    found = [{"kind": "inlet", "sheet": 0, "line": "A3", "no": 1, "seen": 1, "what": "10 ft curb inlet", "x": 5, "y": 5}]
    assert "add it to this number" in llm_civil.count_items(sheets, found, {})[0]["how"] and llm_civil.unlabelled(sheets, found) == {0: ["A4"]}
    assert not llm_civil.unlabelled(sheets, found + [{**found[0], "line": None}])                                    # there, only its name wasn't readable
    # approved, it stays and isn't counted twice; and it prices
    ids = [r[0] for r in db.execute("SELECT id FROM measurements WHERE unit = 'ea'")]
    ms.confirm_measurements(db, CTX, ids, confirm=True)
    go(db, job, rid=2)
    assert db.execute("SELECT COUNT(*), SUM(status = 'approved') FROM measurements WHERE unit = 'ea'").fetchone()[:] == (4, 4)
    e = service.get_estimate(db, CTX, job["est"])
    e = quick.answer(db, CTX, job["est"], "civil", {"inlets": 2, "storm_mh": 1, "storm_fittings": 1}, e["rev"], get_registry())
    assert "Storm drain wyes and bends" in str(e)


def test_a_last_station_read_only_with_its_inlet_counts(db, job, tmp_path):
    """Line D5 (2026-12-24): "adds up to 160 ft but its stations say 110.44" though its last inlet, D5-S3, stands at 1+59.73. And a basin is priced as a basin."""
    texts = [t for t in profile("M", [(110, 18, "HDPE"), (50, 18, "HDPE")]) if "1+60" not in t[3]]
    texts += [(18, 1.0, 9, "M-S2 STA:1+59.73"), (18, 1.18, 9, '1-36"x36" GRATE INLET'), (18, 1.36, 9, "TG=941.43"), (24, 1.0, 9, '24" NYLOPLAST BASIN')]
    f = make_pdf(tmp_path / "89.pdf", [{"w": 36, "h": 24, "texts": texts}])
    ps = store.upload(db, CTX, job["est"], str(f), confirm=True)["plan_set_id"]
    store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": "89", "title": "STORM SEWER PROFILE - LINE M", "discipline": "civil", "units": "paper_in", "width": 36, "height": 24,
                                                 "viewports": [{"key": "p"}], "objects": []}]}, "fake")
    db.commit()
    go(db, job)
    how = json.loads(db.execute("SELECT calc_json FROM measurements WHERE label LIKE 'Line M:%'").fetchone()[0])["how"]
    assert "Line M adds up to 160 ft; its stations say 159.73 ✓" in how
    assert db.execute("SELECT qty, unit, label FROM measurements WHERE feeds = 'drain_basins'").fetchone()[:] == ("1", "ea", "Plastic drain basins")
    e = service.get_estimate(db, CTX, job["est"])
    assert "Plastic drain basins" in str(quick.answer(db, CTX, job["est"], "civil", {"drain_basins": 4}, e["rev"], get_registry()))


def test_only_this_sheet_and_a_rerun_keeps_what_was_approved(db, job):
    go(db, job, all_sheets=False)
    assert {r[0] for r in rows(db)} == {"Sheet 85"}
    mid = db.execute("SELECT id FROM measurements WHERE feeds = 'storm_12_pl_lf'").fetchone()[0]
    ms.confirm_measurements(db, CTX, [mid], confirm=True)
    go(db, job, rid=2)
    got = rows(db)
    assert sum(r[1] == "Line G: 12 in HDPE storm drain" for r in got) == 1 and (got[0][4], len(got)) == ("approved", 7)      # neither doubled nor asked again
    go(db, job, keep=0, rid=3)
    assert len(rows(db)) == 7 and all(r[4] == "proposed" for r in rows(db))


def test_the_ai_checks_only_what_was_not_read_for_sure(db, job, monkeypatch):
    from estimator.plan_engine import pipe_notes
    real, asked = pipe_notes.read_pdf, []

    def shaky(path, *a, **k):
        got = real(path, *a, **k)
        if "85" in str(a[1]) or "LINE G" in str(a[1]):
            got["notes"][0].update(ft=None, sure=False)
        return got
    monkeypatch.setattr(pipe_notes, "read_pdf", shaky)
    monkeypatch.setattr(llm_civil.os, "cpu_count", lambda: 1)                            # in this process, so the reader above is used
    go(db, job)
    assert "wasn't readable" in str(llm_civil._remarks([], {}, ["x"], "")) and not any(r[2] == "80.00" for r in rows(db))
    monkeypatch.setattr(lt, "llm_setting", lambda *a: {"enabled": True, "ready": True, "provider": "claude_api", "model": "m"})
    monkeypatch.setattr(crops, "prepare", lambda *a, **k: asked.append(k["bbox"]) or {"file_path": "x.png"})
    monkeypatch.setattr(lt, "_image_payload", lambda *a: {})
    monkeypatch.setattr(lt, "_image_ref", lambda *a: {})
    monkeypatch.setattr(ai_log, "set_parsed", lambda *a: None)
    monkeypatch.setattr(lt, "_call", lambda *a, **k: ('{"notes": [{"picture": 1, "length_ft": "80", "size_in": 12}]}', "claude_api", "m", 1))
    got, steps = go(db, job, rid=2)
    assert len(asked) == 1 and any(r[2] == "80.00" for r in rows(db)) and "the AI is checking 1 notes" in steps and "2 line(s) add up" in " ".join(got["candidate"]["remarks"])


def test_nothing_written_on_the_sheets_says_so(db, job):
    db.execute("UPDATE plan_sets SET status = 'uploaded' WHERE id != (SELECT plan_set_id FROM sheets WHERE sheet_no = '40')")
    db.execute("UPDATE sheets SET title = 'EROSION PLAN' WHERE sheet_no = '40'")
    from estimator.plan_engine import pipe_notes
    old = pipe_notes.read_pdf
    pipe_notes.read_pdf = lambda *a, **k: {"notes": [], "marks": [], "starts": {}, "how": "picture"}
    try:
        with pytest.raises(lt.LlmTakeoffError, match="no pipe notes"):
            go(db, job)
    finally:
        pipe_notes.read_pdf = old
