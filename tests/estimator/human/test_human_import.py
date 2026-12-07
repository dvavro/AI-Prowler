"""§5.3 Takeoff import (build step 5): 📥 Import a takeoff… with the three fixture exports, done the way a person would.

The Smith house plan set (fixtures/smith_set_A.pdf) is read, then each export (Bluebeam Markups Summary CSV, PlanSwift
Export by Page, zzTakeoff report CSV with a title line, group rows and a total) is chosen in the dialog. Checks:
* every row is either placed on a trade question or listed under "Not matched yet" - the same split the importer's
  own reading records in fixtures/expected.json;
* group and total rows are left out, with the reason under "row(s) left out — why";
* nothing is priced before approval: the import makes proposed measurements only, and the estimate's total stays put;
* the names are remembered: a second import of the same export matches every row by "remembered".
"""
import json
from pathlib import Path

import pytest

from human import Walk

from estimator.context import personal_context
from estimator.drawing_model import engine, store
from estimator.estimating import service

FIX = Path(__file__).resolve().parent / "fixtures"
CTX = personal_context()
EXPORTS = ["bluebeam_summary.csv", "planswift_export_by_page.csv", "zztakeoff_report.csv"]
EXPECTED = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))["imports"]


@pytest.fixture
def smith(db, monkeypatch):
    """The Smith house estimate with its architectural set read (A-101, A-201, A-301)."""
    pytest.importorskip("shapely")
    monkeypatch.setattr(engine, "RUN_INLINE", True)
    est = service.create_estimate(db, CTX, "Smith residence")
    ps = store.upload(db, CTX, est["id"], str(FIX / "smith_set_A.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    db.commit()
    return {"estimate_id": est["id"], "plan_set_id": ps}


def _total(db, est):
    db.rollback()
    return (service.get_estimate(db, CTX, est).get("totals") or {}).get("total_cents")


def _measurements(db, est):
    db.rollback()
    return [dict(r) for r in db.execute("SELECT label, module_id, feeds, status FROM measurements WHERE estimate_id = ?",
                                        (est,))]


def _open_import(w, job, name):
    w.goto(f"#/projects/{job['estimate_id']}", f"#main a[href='#/plan-sets/{job['plan_set_id']}']", "open the project")
    w.click(f"#main a[href='#/plan-sets/{job['plan_set_id']}']", "#plan-import-takeoff", "open the plan set",
            "Project, its plan set")
    w.click("#plan-import-takeoff", "#import-takeoff-box", "press 📥 Import a takeoff…", "Project, import a takeoff")
    w.page.set_input_files("#import-takeoff-file", str(FIX / name))
    w.clicks += 2                                            # Choose file, pick it
    w.click("#import-takeoff-read-file", "#import-confirm, #import-unmapped, #import-takeoff-preview .error",
            "press Read the export…", "Import a takeoff, read the export")


def _rows(page, table):
    return sorted(page.locator(f"#{table} tbody tr").evaluate_all("rows => rows.map(r => r.dataset.name)"))


@pytest.mark.parametrize("name", EXPORTS)
def test_human_import_a_takeoff_export(page, db, smith, name):
    est = smith["estimate_id"]
    want = EXPECTED[name]
    before = _total(db, est)
    w = Walk(page, "takeoff_import", "Takeoff import", "feature", name)
    _open_import(w, smith, name)
    assert not page.locator("#import-takeoff-preview .error").count(), page.inner_text("#import-takeoff-preview")
    placed = sorted(r[0] for r in want["to_import"])
    assert _rows(page, "import-to-import") == placed
    assert (_rows(page, "import-unmapped") if want["unmapped"] else []) == sorted(want["unmapped"])
    if want["skipped"]:                                      # group, total and note rows, each with its reason
        why = page.locator("#import-skipped")
        why.locator("summary").click()
        w.clicks += 1
        text = why.inner_text()
        for s in want["skipped"]:
            assert (s or "(no name)") in text, (s, text)
    # Unmatched names are left out (the default); import the rest as proposed.
    w.click("#import-confirm", "#import-open-takeoff, #import-takeoff-preview .error", "press Import as proposed",
            "Import a takeoff, confirm")
    assert f"Imported {len(placed)} measurement" in page.inner_text("#import-takeoff-preview")
    got = _measurements(db, est)
    assert sorted(m["label"].split(" (")[0] for m in got) == placed
    assert {m["status"] for m in got} == {"proposed"}         # waiting for a person: nothing is priced yet
    assert _total(db, est) == before
    w.reached("takeoff imported as proposed")


def test_human_import_remembers_the_names(page, db, smith):
    est = smith["estimate_id"]
    name = "planswift_export_by_page.csv"
    w = Walk(page, "takeoff_import", "Takeoff import", "feature", "remembered names")
    _open_import(w, smith, name)
    first = page.locator("#import-to-import tbody tr td:nth-child(5)").all_inner_texts()
    assert first and all(t.strip() == "guess" for t in first), first
    w.click("#import-confirm", "#import-open-takeoff", "press Import as proposed", "Import a takeoff, confirm")
    # The next takeoff from the same program: the names are matched the way they were imported.
    _open_import(w, smith, name)
    again = page.locator("#import-to-import tbody tr td:nth-child(5)").all_inner_texts()
    assert len(again) == len(first) and all(t.strip() == "remembered" for t in again), again
    page.click("#import-cancel")
    assert "nothing imported" in page.inner_text("#import-takeoff-preview")
    w.reached("names remembered")
