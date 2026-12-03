"""2026-12-01 (David): the shutter lists copy the windows from the windows list (only the new ones the second time,
typed rows kept), and the Edit answers form saves by itself a moment after you type ("I just added 10 new windows, and
it did not save any of them, I was expecting it to save in real time").

    browser_upload.bat tests\\estimator\\browser\\test_e2e_window_copy_autosave.py
"""
import json

from browser_helpers import type_in
from e2e_helpers import dismiss_tour

from estimator.context import personal_context
from estimator.estimating import quick, service

CTX = personal_context()


def _row(box, n):
    return f"#q-{box} tr[data-row]:nth-child({n})"


def _fresh(page, url):
    """Open `url` with no drafts left in this browser by an earlier test (the quick form keeps what's typed)."""
    page.goto(page.base + url)
    page.evaluate("Object.keys(localStorage).filter(k => k.startsWith('estimator-draft-')).forEach(k => localStorage.removeItem(k))")
    page.reload()


def _rows(page, box):
    return page.eval_on_selector_all(
        f"#q-{box} tr[data-row]",
        "trs => trs.map(tr => ['location', 'width', 'height', 'qty'].map(c => tr.querySelector(`[data-col=${c}]`).value))")


def test_E2E_shutter_lists_copy_the_windows_incrementally(page, db):
    _fresh(page, "#/quick?module=windows_doors")
    page.wait_for_selector("#q-openings")
    dismiss_tour(page)
    for n, (loc, w, h) in enumerate([("Office", "53", "63"), ("Pool Room", "53", "73")], 1):
        if n > 1:
            page.click("[data-list-add=openings]")
        type_in(page, _row("openings", n) + " [data-col=location]", loc)
        type_in(page, _row("openings", n) + " [data-col=width]", w)
        type_in(page, _row("openings", n) + " [data-col=height]", h)
    assert page.locator("[data-list-copy=openings]").count() == 0          # the windows list doesn't copy itself
    page.click("[data-list-copy=shutters]")
    assert _rows(page, "shutters") == [["Office", "53", "63", "1"], ["Pool Room", "53", "73", "1"]]
    assert "Copied 2 windows" in page.inner_text("[data-list-copy-msg=shutters]")
    # a row typed by hand stays; a window added later is the only one copied the second time
    page.click("[data-list-add=shutters]")
    type_in(page, _row("shutters", 3) + " [data-col=location]", "Garage")
    type_in(page, _row("shutters", 3) + " [data-col=width]", "96")
    type_in(page, _row("shutters", 3) + " [data-col=height]", "84")
    page.click("[data-list-add=openings]")
    type_in(page, _row("openings", 3) + " [data-col=location]", "Kitchen")
    type_in(page, _row("openings", 3) + " [data-col=width]", "74")
    type_in(page, _row("openings", 3) + " [data-col=height]", "60.5")
    page.click("[data-list-copy=shutters]")
    rows = _rows(page, "shutters")
    assert [r[0] for r in rows] == ["Office", "Pool Room", "Garage", "Kitchen"]
    assert "Copied 1 window (2 already here)" in page.inner_text("[data-list-copy-msg=shutters]")
    page.click("[data-list-copy=shutters]")
    assert "Every window is already here" in page.inner_text("[data-list-copy-msg=shutters]")
    # interior shutters copy the same way
    page.click("[data-list-copy=interior_shutters]")
    assert [r[0] for r in _rows(page, "interior_shutters")] == ["Office", "Pool Room", "Kitchen"]


def _saved_locations(db, eid):
    db.rollback()                                                       # read what the server wrote
    row = db.execute("SELECT params_json FROM trade_sections WHERE estimate_id = ? AND module_id = 'windows_doors'",
                     (eid,)).fetchone()
    return [r.get("location") for r in json.loads(row[0])["openings"]] if row else None


def _wait_saved(page, db, eid, want, timeout_ms=15000):
    """Poll the database until the auto-save has written `want` (the status text alone can't tell: "Unsaved changes…"
    contains "saved", and after a second change the old "✓ Saved" is still showing for a moment)."""
    got = None
    for _ in range(timeout_ms // 250):
        got = _saved_locations(db, eid)
        if got == want:
            return
        page.wait_for_timeout(250)
    raise AssertionError(f"auto-save never wrote {want}; the database has {got}")


def test_E2E_edit_answers_saves_by_itself(page, db):
    e = service.create_estimate(db, CTX, "Autosave test")
    e = quick.answer(db, CTX, e["id"], "windows_doors", {"openings": [
        {"location": "Office", "width": 53, "height": 63, "frame": "aluminum"}]}, e["rev"])
    db.commit()
    page.goto(page.base + f"#/estimates/{e['id']}?edit=windows_doors")
    page.wait_for_selector("#edit-answers-form-windows_doors #q-openings")
    dismiss_tour(page)
    page.click("#edit-answers-form-windows_doors [data-list-add=openings]")
    r2 = "#edit-answers-form-windows_doors #q-openings tr[data-row]:nth-child(2)"
    type_in(page, r2 + " [data-col=location]", "Kitchen")
    type_in(page, r2 + " [data-col=width]", "74")
    type_in(page, r2 + " [data-col=height]", "60.5")
    # no button pressed: it saves a moment after the typing stops
    _wait_saved(page, db, e["id"], ["Office", "Kitchen"])
    page.wait_for_selector("#autosave-windows_doors:has-text('✓ Saved')", timeout=15000)
    # removing a row saves too
    page.click(r2 + " button")
    _wait_saved(page, db, e["id"], ["Office"])
    # Close leaves the form, and the page shows the saved lines
    page.click("#edit-answers-close-windows_doors")
    page.wait_for_selector("#edit-answers-form-windows_doors", state="detached")


def test_E2E_quick_form_adding_a_trade_saves_by_itself(page, db):
    """Every trade saves the same way: adding a trade to a project with the quick form saves a moment after you type,
    no Price it needed (2026-12-01, David: "Make sure all trades autosave data the same way")."""
    e = service.create_estimate(db, CTX, "Quick autosave test")
    db.commit()
    _fresh(page, f"#/quick/{e['id']}?module=windows_doors")
    page.wait_for_selector("#quick-form #q-openings")
    dismiss_tour(page)
    type_in(page, _row("openings", 1) + " [data-col=location]", "Office")
    type_in(page, _row("openings", 1) + " [data-col=width]", "53")
    type_in(page, _row("openings", 1) + " [data-col=height]", "63")
    _wait_saved(page, db, e["id"], ["Office"])
    page.wait_for_selector("#autosave-quick-windows_doors:has-text('✓ Saved')", timeout=15000)
    page.click("[data-list-add=openings]")
    type_in(page, _row("openings", 2) + " [data-col=location]", "Kitchen")
    type_in(page, _row("openings", 2) + " [data-col=width]", "74")
    type_in(page, _row("openings", 2) + " [data-col=height]", "60.5")
    _wait_saved(page, db, e["id"], ["Office", "Kitchen"])


def test_E2E_quick_form_new_project_is_kept_until_price_it(page, db):
    """A brand-new quick estimate isn't made until Price it (no stray projects), but what's typed is kept in the browser
    and comes back after the page is reloaded."""
    db.rollback()
    before = db.execute("SELECT COUNT(*) FROM estimates").fetchone()[0]
    _fresh(page, "#/quick?module=windows_doors")
    page.wait_for_selector("#q-openings")
    dismiss_tour(page)
    type_in(page, "#quick-title", "Draft keeper")
    type_in(page, _row("openings", 1) + " [data-col=location]", "Office")
    type_in(page, _row("openings", 1) + " [data-col=width]", "53")
    page.wait_for_selector("#autosave-quick-windows_doors:has-text('Kept in this browser')")
    page.reload()
    page.wait_for_selector("#q-openings")
    assert page.input_value("#quick-title") == "Draft keeper"
    assert page.input_value(_row("openings", 1) + " [data-col=location]") == "Office"
    assert page.input_value(_row("openings", 1) + " [data-col=width]") == "53"
    assert "Restored what you typed" in page.inner_text("#autosave-quick-windows_doors")
    db.rollback()
    assert db.execute("SELECT COUNT(*) FROM estimates").fetchone()[0] == before      # nothing made yet
    # Price it saves the project and clears the draft
    type_in(page, _row("openings", 1) + " [data-col=height]", "63")
    page.click("#quick-price")
    page.wait_for_selector("#quick-total", timeout=15000)
    assert "New project" in page.inner_text("#quick-total")
    assert page.evaluate("Object.keys(localStorage).filter(k => k.startsWith('estimator-draft-new-'))") == []
