"""Measuring the pipe with one click (2026-12-24, David: "I want AI to do the measurements for pipe sizes and length but the AI Measure is not
light up and it says to set the trade, but the trade is already set").

    run_tests_estimator.bat browser -k civil_measure [--human]
"""
import os
import sys
import threading
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plan_engine"))
from pdfmaker import make_pdf
from test_pipe_notes import profile

from e2e_helpers import CTX
from estimator import config
from estimator.agents.llm_takeoff_runner import LlmTakeoffRun
from estimator.api import autorun_api
from estimator.director import engine
from estimator.drawing_model import store
from estimator.estimating import service

SHOT = os.environ.get("ESTIMATOR_SHOT", "")


INLETS = [t for x, no in ((6, 1), (10, 2)) for t in ((x, 1, 9, f"G-S{no} STA:{no}+0{no}.00"), (x, 1.18, 9, "1-10' CURB INLET"), (x, 1.36, 9, f"TC=93{no}.71"))]


@pytest.fixture
def job(db, tmp_path, monkeypatch):
    est = service.create_estimate(db, CTX, "School drainage")["id"]
    engine.set_project_trades(db, CTX, est, ["civil"])
    ids = []
    for no, title, texts in (("85", "STORM SEWER PROFILE - LINE G", profile("G", [(80, 12, "HDPE"), (127, 18, "RCP")]) + INLETS), ("86", "STORM SEWER PROFILE - LINE H", profile("H", [(60, 12, "HDPE")])[:-1])):
        f = make_pdf(tmp_path / f"{no}.pdf", [{"w": 36, "h": 24, "texts": texts}])
        ps = store.upload(db, CTX, est, str(f), confirm=True)["plan_set_id"]
        store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": no, "title": title, "discipline": "civil", "units": "paper_in", "width": 36, "height": 24,
                                                     "viewports": [{"key": "p", "scale_ratio": 240}], "objects": []}]}, "fake")
        ids.append(db.execute("SELECT id FROM sheets WHERE plan_set_id = ?", (ps,)).fetchone()[0])
    import pypdfium2 as pdfium
    for sid, path in db.execute("SELECT s.id, p.file_path FROM sheets s JOIN plan_sets p ON p.id = s.plan_set_id").fetchall():
        pic = config.data_dir() / "pictures" / f"s{sid}.png"
        pic.parent.mkdir(parents=True, exist_ok=True)
        doc = pdfium.PdfDocument(path)
        doc[0].render(scale=60 / 72).to_pil().save(pic)
        doc.close()
        db.execute("UPDATE sheets SET image_path = ? WHERE id = ?", (str(pic), sid))
    db.commit()
    monkeypatch.setattr(autorun_api, "spawn_llm_agent", lambda run_id, db_path=None: threading.Thread(target=lambda: LlmTakeoffRun(db_path=str(config.db_path()), run_id=run_id).run()).start())
    return {"est": est, "ids": ids}


def test_the_button_works_for_civil(page, db, job):
    page.goto(page.base + f"#/takeoffs/{job['est']}")
    page.wait_for_selector("#bp-auto-run:not([disabled])")
    assert "length and size written on every pipe" in page.locator("#bp-auto-run-help").text_content()
    page.click("#bp-auto-run")
    page.wait_for_selector("#bp-auto-which")
    assert page.inner_text("#bp-auto-all") == "All 2 sheets" and db.execute("SELECT COUNT(*) FROM auto_runs").fetchone()[0] == 0      # nothing starts before the answer
    page.click("#bp-auto-all")
    page.wait_for_function("() => document.querySelectorAll('#bp-rows [data-mid], #bp-rows li').length >= 4", timeout=60000)
    said = page.inner_text("#bp-rows")
    assert "Sheet 85" in said and "Sheet 86" in said and "Line G: 18 in RCP storm drain" in said and "127" in said
    assert "Storm inlets" in said and "2 ea" in said                                               # counted in the same press
    assert "written on the plans" in page.inner_text("#bp-auto-slot")
    if SHOT:
        page.screenshot(path=f"{SHOT}/civil.png")
    page.click("#bp-tab-steps")
    steps = page.inner_text("#bp-pane-steps")
    assert "Curb and area inlets" in steps and "2 storm inlets" in steps and "on 1 line(s)" in steps
    assert "Storm drain, 18 in" in steps and "on sheet 85" in steps and "1 line(s) add up" in steps
    if SHOT:
        page.screenshot(path=f"{SHOT}/civil_steps.png")


def test_a_trade_it_cannot_measure_is_named(page, db, job):
    engine.set_project_trades(db, CTX, job["est"], ["garage_doors"])
    db.commit()
    page.goto(page.base + f"#/takeoffs/{job['est']}")
    page.wait_for_selector("#bp-auto-run")
    said = page.locator("#bp-auto-run-help").text_content()
    assert page.is_disabled("#bp-auto-run") and "can't measure Garage Door" in said and "Add a construction trade" not in said
