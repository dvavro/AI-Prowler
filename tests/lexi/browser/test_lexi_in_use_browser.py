"""Her popup tells the server at once that it was opened or closed, so her memory is loaded or freed (2026-12-27)."""
import json

ROOT = "#lexiWidget "


def test_popup_opened_and_closed_is_said_at_once(page):
    t = page.context.new_page()
    said = []
    t.on("request", lambda r: said.append(json.loads(r.post_data or "{}")) if r.url.endswith("/lexi-api/surface") else None)
    t.goto(page.base + "/crm/")
    t.wait_for_selector(ROOT + ".lx-bubble", state="visible")
    t.wait_for_timeout(500)
    if t.locator(ROOT + ".lx-panel").is_visible():
        t.click(ROOT + ".lx-minimize")
        t.reload()
        t.wait_for_selector(ROOT + ".lx-bubble", state="visible")
        t.wait_for_timeout(500)
    assert [s for s in said if s["action"] == "register"][-1]["open"] is False          # only her small picture
    for click, is_open in ((".lx-bubble", True), (".lx-minimize", False)):
        said.clear()
        with t.expect_request(lambda r: r.url.endswith("/lexi-api/surface") and json.loads(r.post_data)["open"] is is_open, timeout=2000):
            t.click(ROOT + click)
        assert said[-1]["open"] is is_open
    t.close()
