"""§5.3 AI summaries / AI text (no AI) (build step 5, the "off switches").

📷 Upload your drawing (quick estimate, services):
* off (how it ships): the box says the AI is off and where to turn it on BEFORE a picture is picked, and its button
  can't be clicked (T1 - before, you picked a photo, waited "10 to 30 seconds" and then got a red error);
* on, recorded reply (fake provider, no API key): pick a photo, ✨ Run AI design - the answers fill
  in, marked ✨, and nothing is priced until Price it.

Covered elsewhere: the takeoff report's scope summary is drafted without the AI (`test_human_takeoff.py`), and
"What changed since I left?" with the AI off (`test_human_collab.py`).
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
WHERE = "🏗 Estimator tab → 🤖 AI agents and budget"


def _photo(tmp_path):
    from PIL import Image, ImageDraw
    p = tmp_path / "back_yard.png"
    im = Image.new("RGB", (400, 300), "white")
    ImageDraw.Draw(im).rectangle((40, 40, 360, 260), outline="green", width=6)
    im.save(p)
    return str(p)


def _walk(page):
    w = Walk(page, MID, get_registry().get(MID).name, "service", "drawing")
    w.open_quick()
    w.pick_module()
    page.wait_for_selector("#quick-drawing-box")
    return w


def test_human_drawing_box_says_the_ai_is_off_up_front(page, db):
    w = _walk(page)
    assert WHERE in page.inner_text("#quick-drawing-off")
    assert page.locator("#quick-drawing-go").is_disabled()
    assert page.locator("#quick-drawing-status .error").count() == 0
    w.reached("off, said before any picture")


def test_human_drawing_box_fills_the_answers(page, db, tmp_path):
    fake = Fake()
    providers.set_provider(fake)
    try:
        roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)
        db.commit()
        fake.replies = [json.dumps(YARD)]
        w = _walk(page)
        assert page.locator("#quick-drawing-off").count() == 0
        page.set_input_files("#quick-drawing", _photo(tmp_path))
        page.wait_for_selector(".jp-one img[src]")
        w.click("#quick-drawing-go", None, "✨ Run AI design", "drawing box")
        page.wait_for_function("() => !document.querySelector('#quick-drawing-go').disabled", timeout=30000)
        assert page.locator("#quick-drawing-status .error").count() == 0, page.inner_text("#quick-drawing-status")
        assert "✨" in page.inner_text("#main")                                # the AI's answers are marked
        assert fake.calls and fake.calls[0]["images"]                        # the picture went to the AI
        db.rollback()
        priced = db.execute("SELECT COUNT(*) FROM line_items").fetchone()[0]
        assert priced == 0                                                    # nothing priced before Price it
        w.reached("answers filled from the drawing")
    finally:
        providers.set_provider(None)
