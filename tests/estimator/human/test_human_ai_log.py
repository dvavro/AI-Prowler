"""§8 step 8 — the AI Log page (#/agents/ai-log): the call is listed with what was sent and what came back.

One recorded-reply AI call first (the photo fill, exactly as test_human_ai_text_off.py drives it: fake
provider, YARD reply, landscaping maintenance), then the AI Log:
* the call is listed (newest first) naming the photo-fill purpose, the provider and model, ✓ answered,
  its 3400 tokens and its cost;
* opening it shows what was sent (the System prompt and the user Prompt) and what came back (the Response
  and the parsed result);
* the sandbox DB's ai_log row agrees (purpose, role, cost, response).

Cost note: the call is NOT $0.00. The fake reports 3000 tokens in / 400 out and prices them (Fake.cost,
tests/estimator/unit/test_photo_fill.py) at Claude Sonnet rates, so ai_log.record stores cost_micros 15000
and the page shows $0.0150. The fake is free to run; the log still prices its tokens.
"""
import json
import sys
from pathlib import Path

import pytest

pytest.importorskip("PIL")
from human import Walk  # noqa: E402

from estimator.agents import providers, roles  # noqa: E402
from estimator.context import personal_context  # noqa: E402
from estimator.modules import get_registry  # noqa: E402

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "unit"))
from test_photo_fill import YARD, Fake  # noqa: E402

CTX = personal_context()
MID = "landscaping_maintenance"
SUMMARY = YARD["summary"]  # "A back yard with grass, a rock strip and four palms along the back wall."
PURPOSE = "Quick estimate from a drawing: Landscaping Maintenance"
# Fake usage 3000 in / 400 out at $3/$15 per 1M tokens = $0.0150 (see the cost note above).
COST = "$0.0150"
COST_MICROS = 15000


def _photo(tmp_path):
    from PIL import Image, ImageDraw
    p = tmp_path / "back_yard.png"
    im = Image.new("RGB", (400, 300), "white")
    ImageDraw.Draw(im).rectangle((40, 40, 360, 260), outline="green", width=6)
    im.save(p)
    return str(p)


def test_human_ai_log_lists_the_call(page, db, tmp_path):
    fake = Fake()
    providers.set_provider(fake)
    try:
        roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)
        db.commit()
        fake.replies = [json.dumps(YARD)]
        w = Walk(page, "ai_log", "AI Log", "feature", "lists the call")
        w.open_quick()
        w.choose("#quick-module", get_registry().get(MID).name)
        page.wait_for_selector("#quick-price")
        page.wait_for_selector("#quick-drawing-box")
        assert page.locator("#quick-drawing-off").count() == 0
        page.set_input_files("#quick-drawing", _photo(tmp_path))
        page.wait_for_selector(".jp-one img[src]")
        w.click("#quick-drawing-go", None, "✨ Run AI design", "drawing box")
        page.wait_for_function("() => !document.querySelector('#quick-drawing-go').disabled", timeout=30000)
        assert page.locator("#quick-drawing-status .error").count() == 0, page.inner_text("#quick-drawing-status")
        assert "✨" in page.inner_text("#main")                                # the AI's answers are marked
        assert fake.calls and fake.calls[0]["images"]                        # the picture went to the AI

        w.goto("#/agents/ai-log", "#ai-log-list", "open 📋 AI Log")
        page.wait_for_selector("#ai-log-list details[data-entry]")
        assert page.locator("#ai-log-list details").count() == 1             # fresh sandbox: only this call
        entry_id = page.locator("#ai-log-list details").first.get_attribute("data-entry")
        row = page.inner_text(f"#ai-log-{entry_id}")
        assert PURPOSE in row
        assert "✓ answered" in row
        assert "claude_api / claude-sonnet-5-5" in row
        assert "3400 tokens" in row
        assert COST in row
        assert "1 image" in row

        w.click(f"#ai-log-{entry_id} summary", f"#ai-log-{entry_id} .ai-log-detail pre.ai-log-text",
                "open the call", "📋 AI Log, the call")
        detail = page.locator(f"#ai-log-{entry_id} .ai-log-detail")
        assert "What was sent" in detail.inner_text() and "What came back" in detail.inner_text()
        pres = detail.locator("pre.ai-log-text")
        assert pres.count() == 4                                             # system, prompt, response, parsed
        assert "experienced estimator" in pres.nth(0).inner_text()           # the System prompt
        assert "Service: Landscaping Maintenance" in pres.nth(1).inner_text()  # the user Prompt
        assert SUMMARY in pres.nth(2).inner_text()                           # the Response
        assert SUMMARY in pres.nth(3).inner_text()                           # the parsed result

        # The photo was never saved to disk - photo_fill records only {"kind": "photo"} - so the detail
        # shows no picture for it, only one honest line (2026-12-06: ai_log.get_entry gives a URL only
        # to an image with a file, and the page counts only viewable images). No image request is made,
        # so no 404 lands here.
        assert "Images sent" not in detail.inner_text()
        assert "not saved on this PC" in detail.inner_text()
        assert "no longer on this PC" not in detail.inner_text()

        db.rollback()
        log = db.execute("SELECT purpose, role, cost_micros, response_text, system_prompt, user_prompt,"
                         " parsed_json FROM ai_log ORDER BY id DESC LIMIT 1").fetchone()
        assert log["purpose"] == PURPOSE and log["role"] == "llm_takeoff"
        assert log["cost_micros"] == COST_MICROS
        assert SUMMARY in (log["response_text"] or "")
        assert log["system_prompt"] and log["user_prompt"]
        assert "palm_qty" in (log["parsed_json"] or "")
        w.reached("AI Log lists the call with what was sent and what came back")
    finally:
        providers.set_provider(None)
