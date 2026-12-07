"""§5.3 AI auto-run (no AI) (build step 5, the "off switches"), the off half: AI measuring switched off (how it ships),
a person clicks 🤖 AI Auto Measure/Count on Measure.

* electrical (the AI reads the plan - nothing to fall back on): no red "failed" alarm - a plain note says AI measuring
  is off, what the run would have done, and the one place to turn it on (Au1, I2); nothing is proposed;
* concrete on a sheet with no slab outline: the same plain note.
* every trade's own off message names the switch (`test_web_off_messages.py` checks the server's list).

The on half - a finished run's counts land in the Measure steps, approve, the trade prices - is walked by
`tests\\estimator\\browser\\test_e2e_ai_auto_run.py` (electrical, concrete and a quantity trade).
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "browser"))
from e2e_helpers import dismiss_tour  # noqa: E402
from human import Walk  # noqa: E402
from test_e2e_ai_auto_run import ehouse  # noqa: E402,F401 - the two-sheet house (structural + electrical)

WHERE = "🏗 Estimator tab → 🤖 AI agents and budget"


def _proposed(db, est):
    db.rollback()
    return db.execute("SELECT COUNT(*) FROM measurements WHERE estimate_id = ? AND status = 'proposed'",
                      (est,)).fetchone()[0]


def _run_on(w, sheet, wants):
    page = w.page
    page.select_option("#review-sheet", str(sheet))
    page.wait_for_function(f"() => (document.querySelector('#bp-auto-run').dataset.runs || '').includes({wants!r})")
    w.click("#bp-auto-run", "#bp-auto-status[data-ai-off]", "🤖 AI Auto Measure/Count", "Measure toolbar")
    note = page.inner_text("#bp-auto-status")
    assert "AI measuring is off, so nothing was measured" in note and WHERE in note, note
    assert page.locator("#bp-auto-status.error").count() == 0                # not a red alarm
    assert page.locator("#bp-auto-run").is_enabled()                         # can run again once it's on
    return note


def test_human_auto_run_with_ai_measuring_off(page, db, ehouse):  # noqa: F811
    w = Walk(page, "autorun", "AI Auto Measure/Count (off)", "feature", "off")
    w.goto(f"#/takeoffs/{ehouse['est']}", "#bp-tools", "open Measure")
    dismiss_tour(page)
    note = _run_on(w, ehouse["elec"], "count the outlets")
    assert "Electrical auto-run reads the plan with the AI" in note
    note = _run_on(w, ehouse["struct"], "measure the concrete")
    assert "No slab outline" in note
    assert _proposed(db, ehouse["est"]) == 0
    w.reached("both runs say AI measuring is off and where to turn it on")
