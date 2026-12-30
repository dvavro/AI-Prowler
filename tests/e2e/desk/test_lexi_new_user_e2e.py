"""The very first time (2026-12-27): AI-Prowler just installed, no Claude account and no AI key. What a new user sees in Lexi's popup, in the real running app."""
import os

import pytest

from test_lexi_every_page_e2e import _person, own, team  # noqa: F401
from test_lexi_go_anywhere_e2e import BOX, OPEN, ask

pytestmark = pytest.mark.e2e
SHOT = os.environ.get("LEXI_SHOT")


def shot(p, name):
    if SHOT:
        p.page.wait_for_timeout(700)
        p.page.screenshot(path=os.path.join(SHOT, f"new_{name}.jpg"), type="jpeg", quality=70)


@pytest.mark.parametrize("phone", [False, True], ids=["pc", "phone"])
def test_from_the_first_hello_to_the_key(people, own, phone):       # noqa: F811
    p = _person(people, own, phone=phone)
    page = p.page
    page.goto(f"{p.server.base}/jobs/")
    page.wait_for_selector("#lexiWidget .lx-bubble", state="visible", timeout=30000)
    if not page.evaluate(OPEN):
        page.click("#lexiWidget .lx-bubble")
    page.wait_for_selector(BOX, state="visible")
    card, turns = page.locator("#lexiWidget .lx-card"), page.locator("#lexiWidget .lx-turns")
    shot(p, f"0_{phone}")
    if not phone:                                                                          # she says hello and asks, with the buttons in sight
        card.locator("button", has_text="Printed text").click(timeout=15000)                # (the choice holds for the phone too: the same person)
    page.wait_for_timeout(2500)
    assert card.locator("button", has_text="Yes, my AI key first").count() == 0 and "needs no account" not in turns.inner_text()      # an app: nothing about the setup (2026-12-29)
    shot(p, f"1_{phone}")
    ask(p, "Set up my AI key")
    link = card.locator("a", has_text="Get a Claude key")
    link.wait_for(state="visible", timeout=15000)
    assert link.get_attribute("href") == "https://platform.claude.com/settings/keys" and link.get_attribute("target") == "_blank"
    assert "Never tell me the key" in turns.inner_text()
    shot(p, f"2_{phone}")
    ask(p, "What should I charge for a two storey house?")                                # needs an AI
    page.wait_for_function("() => document.querySelector('#lexiWidget .lx-turns').innerText.includes('no AI key is saved yet')", timeout=15000)
    assert "reasoning provider" not in turns.inner_text()
    card.locator("button", has_text="Set up my AI key").click()                            # the button says it for them
    link.wait_for(state="visible", timeout=15000)
    assert card.locator("button", has_text="Help me set up").count() == 0
    ask(p, "Help me set up")                                                               # but asked for, she helps here too
    card.get_by_text("Setup: Your AI key").wait_for(timeout=15000)
    link.wait_for(state="visible")
    shot(p, f"3_{phone}")
