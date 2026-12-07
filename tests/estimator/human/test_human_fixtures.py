"""The human-style tests' fixtures (spec §5.5, build step 4) still read the way their expected.json says.

* Each multi-sheet plan set (fixtures/smith_set_<group>.pdf, made by fixtures/plans.py) goes through the real plan
  engine: every sheet's number, title, discipline and scale, and the drawing model's totals per kind (rooms, walls,
  symbols, dimensions...) must match what was recorded.
* Each takeoff export (fixtures/*.csv, made by fixtures/takeoff_exports.py) goes through the importer: every row's name,
  quantity, unit and sheet, and which trade question it lands on, must match.

To (re)make the fixtures and record what the engine reads now:
    python tests\\estimator\\human\\fixtures\\make_fixtures.py
    set HUMAN_FIXTURES_RECORD=1 && run_tests_estimator.bat -k human_fixtures
A recorded change is a change to how the engine reads plans: look at the diff of expected.json before committing it.

These run on every Estimator track (no browser), so a plan-engine change that moves them shows up straight away.
"""
import json
import os
from decimal import Decimal
from pathlib import Path

import pytest

from estimator.context import personal_context
from estimator.drawing_model import engine, store
from estimator.errors import ConfirmationRequired
from estimator.estimating import service
from estimator.takeoff import takeoff_import as ti

FIX = Path(__file__).resolve().parent / "fixtures"
EXPECTED = FIX / "expected.json"
RECORD = os.environ.get("HUMAN_FIXTURES_RECORD") == "1"
CTX = personal_context()
GROUPS = ["A", "S", "E", "P", "M", "CL", "D"]
EXPORTS = ["bluebeam_summary.csv", "planswift_export_by_page.csv", "zztakeoff_report.csv"]


def _expected():
    return json.loads(EXPECTED.read_text(encoding="utf-8")) if EXPECTED.exists() else {"plans": {}, "imports": {}}


def _record(section, key, value):
    data = _expected()
    data.setdefault(section, {})[key] = value
    EXPECTED.write_text(json.dumps(data, indent=2, sort_keys=True) + "\n", encoding="utf-8")


@pytest.fixture
def real_engine(monkeypatch):
    engine.clear_engine()
    monkeypatch.setattr(engine, "RUN_INLINE", True)
    yield
    engine.clear_engine()


def _read_plans(db, group):
    est = service.create_estimate(db, CTX, f"Smith set {group}")
    ps = store.upload(db, CTX, est["id"], str(FIX / f"smith_set_{group}.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    out = []
    for s in store.sheets(db, CTX, ps)["sheets"]:
        objs = store.objects(db, CTX, sheet_id=s["id"], limit=1000)
        labels = {}
        for o in objs["objects"]:
            if o["kind"] == "symbol":
                key = o["label"] or o["block_name"] or o["tag"] or "?"
                labels[key] = labels.get(key, 0) + 1
        out.append({"sheet_no": s["sheet_no"], "title": s["title"], "discipline": s["discipline"],
                    "scale": [v["scale_note"] for v in s["viewports"] if v["scale_note"]],
                    "totals": {k: {"count": v["count"], "area_sqft": str(v["area_sqft"]), "length_ft": str(v["length_ft"])}
                               for k, v in sorted(objs["totals"].items())},
                    "symbols": dict(sorted(labels.items()))})
    return out, est["id"], ps


def _close(a, b, rel=Decimal("0.01")):
    a, b = Decimal(str(a)), Decimal(str(b))
    return abs(a - b) <= max(Decimal("0.5"), abs(b) * rel)


@pytest.mark.parametrize("group", GROUPS)
def test_plan_set_reads_as_recorded(db, real_engine, group):
    pytest.importorskip("shapely")
    got, _, _ = _read_plans(db, group)
    if RECORD:
        _record("plans", group, got)
        return
    want = _expected()["plans"].get(group)
    assert want is not None, f"no expected reading for set {group}: record it (see this file's docstring)"
    assert [s["sheet_no"] for s in got] == [s["sheet_no"] for s in want]
    for g, w in zip(got, want):
        where = f"{group} {w['sheet_no']}"
        assert (g["title"], g["discipline"], g["scale"]) == (w["title"], w["discipline"], w["scale"]), where
        assert set(g["totals"]) == set(w["totals"]), where
        for kind, t in w["totals"].items():
            gt = g["totals"][kind]
            assert gt["count"] == t["count"], f"{where} {kind} count"
            assert _close(gt["area_sqft"], t["area_sqft"]) and _close(gt["length_ft"], t["length_ft"]), f"{where} {kind}"
        assert g["symbols"] == w["symbols"], where


def _import_preview(db, est, ps, name):
    try:     # it asks first; with nothing it can place it answers straight away (nothing to ask about)
        d = ti.import_takeoff(db, CTX, est, plan_set_id=ps, file_path=str(FIX / name), remember=False)
    except ConfirmationRequired as ask:
        d = ask.details
    sheet_no = {s["id"]: s["sheet_no"] for s in store.sheets(db, CTX, ps)["sheets"]}
    return {"to_import": sorted([r["name"], r["qty"], r.get("unit"), r.get("trade"), r.get("feeds"),
                                 sheet_no.get(r.get("sheet_id"))] for r in d.get("to_import") or []),
            "unmapped": sorted(r["name"] for r in d.get("unmapped") or [])}


@pytest.mark.parametrize("name", EXPORTS)
def test_takeoff_export_imports_as_recorded(db, real_engine, name):
    pytest.importorskip("shapely")
    read = ti.read_spreadsheet(file_path=str(FIX / name))
    rows = [[i["name"], str(i["qty"]), i["unit"], i.get("page")] for i in read["items"]]
    _, est, ps = _read_plans(db, "A")                       # a plan set to land the rows on (A-101, A-201, A-301)
    got = {"columns": read["columns"], "rows": rows, "skipped": [s.get("name") for s in read["skipped"]],
           **_import_preview(db, est, ps, name)}
    if RECORD:
        _record("imports", name, got)
        return
    want = _expected()["imports"].get(name)
    assert want is not None, f"no expected import for {name}: record it (see this file's docstring)"
    assert got == want


def test_every_fixture_has_an_expected_reading():
    """A new set or export can't be added without its expected reading beside it."""
    want = _expected()
    for g in GROUPS:
        assert (FIX / f"smith_set_{g}.pdf").exists() and g in want["plans"], g
    for n in EXPORTS:
        assert (FIX / n).exists() and n in want["imports"], n
