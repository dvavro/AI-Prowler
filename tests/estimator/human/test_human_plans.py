"""§5.3 Plans (build step 5): upload the Smith house plan set, read it, look at the sheets, fix a sheet's name, read
the plans again (the fix stays), open a sheet and remove the plan set - the way a person would.

Folds in the upload pattern of test_e2e_sprint15.py / test_e2e_sprint16.py (one click: added and read), now with the
multi-sheet fixture (fixtures/smith_set_A.pdf: A-101 floor plan, A-201 elevations, A-301 roof plan, all 1/4" = 1'-0").
"""
import pytest

from human import Walk

from estimator.context import personal_context
from estimator.estimating import service
from test_human_fixtures import FIX

CTX = personal_context()
SHEETS = {"A-101": "FIRST FLOOR PLAN", "A-201": "EXTERIOR ELEVATIONS", "A-301": "ROOF PLAN"}
READ = ("() => document.querySelector('#plan-say') && "
        "document.querySelector('#plan-say').innerText.startsWith('Read:')")


@pytest.fixture
def smith(db):
    pytest.importorskip("shapely")
    est = service.create_estimate(db, CTX, "Smith residence")
    db.commit()
    return est["id"]


def _sheet_rows(page):
    rows = {}
    for tr in page.locator("#sheets tbody tr").all():
        cells = tr.locator("td").all_inner_texts()
        rows[cells[1].strip()] = cells[2].strip()
    return rows


def test_human_plans_upload_read_rename_and_remove(page, db, smith):
    w = Walk(page, "plans", "Plans", "feature", "upload, read, rename, remove")
    w.goto(f"#/projects/{smith}", "#plan-file", "open the project")
    page.set_input_files("#plan-file", str(FIX / "smith_set_A.pdf"))
    w.clicks += 2                                                     # Choose file, pick it
    w.click("#plan-upload", "#plans tbody tr", "press 📖 Upload and read", "Project, upload plans")
    assert page.locator("#plan-confirm").count() == 0                 # a clean PDF: nothing to ask
    ps = int(page.locator("#plans tbody tr").first.locator("td").first.inner_text())
    w.click(f"#plans tbody tr[data-id='{ps}'] a[href='#/plan-sets/{ps}'], #plans a[href='#/plan-sets/{ps}']",
            "#plan-say", "open the plan set", "Project, plans")
    page.wait_for_function(READ, timeout=120000)                    # the page updates by itself while it reads
    page.wait_for_selector("#sheets tbody tr")
    assert _sheet_rows(page) == SHEETS

    # A-201's title block was read right, but the office calls it something else: fix it.
    db.rollback()
    sid = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND sheet_no = 'A-201'", (ps,)).fetchone()["id"]
    w.click(f"[data-rename-sheet='{sid}']", "#rename-sheet-title", "press ✏️ on A-201", "Plan set, sheets")
    page.fill("#rename-sheet-title", "ELEVATIONS - ALL FOUR SIDES")
    w.keys += 26
    w.click("#rename-sheet-save", "#rename-confirm", "press Save…", "Plan set, rename a sheet")
    w.click("#rename-confirm", None, "press Yes (rename)", "Plan set, rename a sheet")
    page.wait_for_function("() => [...document.querySelectorAll('#sheets td')].some(td => "
                           "td.innerText.includes('ALL FOUR SIDES'))")

    # Read the plans again: the fix stays.
    w.click("#plan-read", "#plan-confirm, #plan-processing", "press Read the plans again…", "Plan set")
    if page.locator("#plan-confirm").count():
        w.click("#plan-confirm", None, "press Yes (read again)", "Plan set, read again")
    page.wait_for_function(READ, timeout=120000)
    page.wait_for_selector("#sheets tbody tr")
    assert _sheet_rows(page)["A-201"] == "ELEVATIONS - ALL FOUR SIDES"

    # Open the floor plan: its scale is shown.
    sid101 = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND sheet_no = 'A-101'", (ps,)).fetchone()["id"]
    w.click(f"#sheets a[href='#/sheets/{sid101}']", "#sheet-viewer", "open A-101", "Plan set, sheets")
    assert "1/4" in page.inner_text("#main")

    # Remove the plan set (asks first, and says what goes with it).
    w.goto(f"#/plan-sets/{ps}", "#plan-remove", "back to the plan set")
    w.click("#plan-remove", "#plan-remove-confirm", "press 🗑️ Remove this plan set…", "Plan set")
    w.click("#plan-remove-confirm", None, "press Yes (remove)", "Plan set, remove")
    page.wait_for_function("() => /^#.projects.[0-9]+.plans/.test(location.hash)")
    db.rollback()
    assert db.execute("SELECT COUNT(*) FROM plan_sets WHERE id = ?", (ps,)).fetchone()[0] == 0
    w.reached("plans read, renamed and removed")
