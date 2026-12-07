"""§5.3 AI Design (no AI) (build step 5, the "off switches"). `tests\\estimator\\browser\\test_browser_ai_design.py`
already walks describe → view → change → approve and the failed-design path; this walk adds what a person counts on:

* Off (how it ships): ✨ AI design opens, says it's off and where the switch is (I2), and ✨ Design it can't be clicked.
* On, recorded reply (fake provider, no API key): the design is proposed and NOTHING is priced - the estimate's
  electrical lines are the same as before - until ✓ Approve; then the trade is priced from the design.
"""
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("ezdxf")
from human import Walk  # noqa: E402

from estimator.agents import providers, roles  # noqa: E402
from estimator.context import personal_context  # noqa: E402
from estimator.drawing_model import engine, store  # noqa: E402
from estimator.estimating import service  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
from test_ai_design import shed_design  # noqa: E402
from test_ai_design_runs import Fake, _walls_dxf  # noqa: E402

CTX = personal_context()
WHERE = "🏗 Estimator tab → 🤖 AI agents and budget"
ASK = "Add LED shop lighting, 20 A receptacles and a 100 A subpanel."


def _shed(db, tmp_path):
    est = service.create_estimate(db, CTX, "Shed electrical (walk)")
    service.add_trade(db, CTX, est["id"], "electrical", est.get("rev", 1))
    ps = store.upload(db, CTX, est["id"], _walls_dxf(tmp_path / "shed.dxf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    db.commit()
    return est["id"]


def _priced(db, eid):
    db.rollback()
    return [tuple(r) for r in db.execute(
        "SELECT li.description, li.quantity, li.unit_cost_cents FROM line_items li JOIN trade_sections ts"
        " ON ts.id = li.trade_section_id WHERE ts.estimate_id = ? AND ts.module_id = 'electrical' ORDER BY li.id",
        (eid,))]


def _open(w, eid):
    page = w.page
    w.goto(f"#/takeoffs/{eid}", "#bp-ai-design", "open Measure")
    page.wait_for_selector("#bp-viewer [data-oid]", state="attached")
    w.click("#bp-ai-design", "#bp-design-panel #bp-design h4", "open ✨ AI design", "Measure toolbar")


def test_human_ai_design_off_says_where(page, db, tmp_path):
    eid = _shed(db, tmp_path)
    w = Walk(page, "ai_design", "AI design (off)", "feature", "off")
    _open(w, eid)
    assert WHERE in page.inner_text("#bp-design-off")
    assert page.locator("#bp-design-go").is_disabled()
    assert WHERE in page.inner_text("#bp-design-panel")                       # the reason beside the button too
    w.reached("off, with the one place to turn it on")


def test_human_ai_design_nothing_priced_until_approved(page, db, tmp_path):
    fake = Fake()
    providers.set_provider(fake)
    try:
        eid = _shed(db, tmp_path)
        roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)
        db.commit()
        before = _priced(db, eid)
        w = Walk(page, "ai_design", "AI design (recorded reply)", "feature", "on")
        _open(w, eid)
        page.wait_for_selector("#bp-design-go:not([disabled])")
        fake.text = [json.dumps(shed_design())]
        w.type("#bp-design-request", ASK)
        w.click("#bp-design-go", None, "✨ Design it", "AI design")
        page.wait_for_selector("#bp-design-counts", timeout=30000)
        assert "not approved yet" in page.inner_text("#bp-design-proposed")
        assert _priced(db, eid) == before, "a proposed design must not price anything"
        w.click("#bp-design-approve", "#bp-design-confirm-box", "✓ Approve", "AI design")
        w.click("#bp-design-confirm", None, "Yes", "the question")
        page.wait_for_selector("#bp-design-approved", timeout=60000)
        after = _priced(db, eid)
        assert after != before and len(after) > len(before), after
        # every line has a price - except fixtures the owner supplies ($0 material; the labour to hang them is priced)
        unpriced = [r for r in after if not r[2] and "supplied by the owner" not in r[0]]
        assert not unpriced, unpriced
        assert any("Hang and wire light fixtures" in r[0] and r[2] for r in after)
        w.reached("priced only after approval")
    finally:
        providers.set_provider(None)
