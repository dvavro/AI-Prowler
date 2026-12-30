"""A waiting Approve card is drawn once, however long it waits, and an old one can't approve a newer action.
David saw "Save image.jpg to the folder ..." 31 times on her full page (2026-12-25)."""
import pytest

from test_lexi_browser import _open_panel, _wait
from test_lexi_side_transcript import _open_widget

PAGE = {"open": _open_panel, "ask": "#transcript .confirm", "all": "#transcript"}
WIDGET = {"open": _open_widget, "ask": "#lexiWidget .lx-card .lx-card-title", "all": "#lexiWidget"}
BOTH = pytest.mark.parametrize("at", [PAGE, WIDGET], ids=["page", "widget"])


def _asks(page, *results):
    s, done, left = page.server.session, [], list(results)

    def resume(session, approved, surface_id=None):
        done.append(approved)
        r = left.pop(0) if left else {"text": "Saved it."}
        return r(session) if callable(r) else r
    s.operate_engine.resume = resume
    return s, done


@BOTH
def test_a_waiting_card_is_drawn_once_and_goes_when_answered(page, at):
    at["open"](page)
    s, done = _asks(page)
    s.create_pending(tool="lexi_save_file", summary="Save image.jpg to the folder Work.")
    asks = page.locator(at["ask"]).filter(has_text="Please check this exact action")
    asks.first.wait_for()
    first = asks.first.element_handle()
    page.wait_for_timeout(6500)                              # four check-ins
    assert asks.count() == 1
    assert first.evaluate("e => e.isConnected")              # not even redrawn under a finger
    page.locator(at["all"]).get_by_role("button", name="Approve").click()
    page.get_by_text("Saved it.").first.wait_for()
    page.wait_for_timeout(3500)
    assert asks.count() == 0 and done == [True]
    assert page.locator(at["all"]).get_by_role("button", name="Approve").count() == 0


@BOTH
def test_the_next_card_takes_the_place_of_the_answered_one(page, at):
    at["open"](page)

    def second(session):
        action = session.create_pending(tool="send_email", summary="Email the picture to Dana.")
        return {"text": "One more thing.", "card": action}
    s, done = _asks(page, second)
    s.create_pending(tool="lexi_save_file", summary="Save image.jpg to the folder Work.")
    asks = page.locator(at["ask"]).filter(has_text="Please check this exact action")
    asks.first.wait_for()
    page.locator(at["all"]).get_by_role("button", name="Approve").click()
    page.get_by_text("Email the picture to Dana.").first.wait_for()
    page.wait_for_timeout(3500)
    assert asks.count() == 1 and done == [True]
    assert s.pending_card()["summary"] == "Email the picture to Dana."
    page.locator(at["all"]).get_by_role("button", name="Hold").click()
    _wait(page, "() => ![].some.call(document.querySelectorAll('button'), b => b.textContent === 'Hold' && b.offsetParent)")
    assert done == [True, False]


@BOTH
def test_a_card_that_ran_out_of_time_goes_away(page, at):
    at["open"](page)
    s, _ = _asks(page)
    s.create_pending(tool="lexi_save_file", summary="Save image.jpg to the folder Work.")
    asks = page.locator(at["ask"]).filter(has_text="Please check this exact action")
    asks.first.wait_for()
    s.pending[0].expires_at = 0
    asks.first.wait_for(state="detached", timeout=8000)


@BOTH
def test_a_plan_is_drawn_once_and_updated_in_place(page, at):
    at["open"](page)
    s = page.server.session

    class Plan:
        status = "running"

        def card(self):
            return {"type": "task_plan", "task_id": "t1", "goal": "Plan the week", "status": self.status, "current": 0, "steps": [
                {"index": 0, "status": self.status, "text": "Look at the jobs", "result": "", "sources": []}],
                "suggestion": "", "actions": []}
    s.task_plan = Plan()
    plans = page.locator(at["all"]).get_by_text("Plan the week")
    plans.first.wait_for()
    page.wait_for_timeout(5000)
    assert plans.count() == 1
    s.task_plan.status = "done"
    page.get_by_text("[done]").first.wait_for()
    assert plans.count() == 1
