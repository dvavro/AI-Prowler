"""§5.3 Help and tours (build step 5): a new user reads the guides and asks each screen to show itself.

* ❓ Help → every guide in the list opens and has steps (no empty or broken guide);
* on each main screen, with a priced project in place, 🎓 Show me this screen runs a walkthrough whose every step
  points at a control that's visible, numbered 1, 2, 3 … with no gaps (H1), and ← Back goes back one step;
* ❓ Help on a screen opens the help panel with that screen's guides.
"""
import re

import pytest
import yaml

from human import Walk

from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.modules import get_registry

CTX = personal_context()
REG = get_registry()


@pytest.fixture
def floor(db):
    golden = yaml.safe_load((REG.get("flooring").folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]
    est = service.create_estimate(db, CTX, "Nguyen den floor")
    quick.answer(db, CTX, est["id"], "flooring", golden["answers"], service.get_estimate(db, CTX, est["id"])["rev"], REG)
    db.commit()
    return est["id"]


def test_human_every_guide_opens(page, db):
    w = Walk(page, "help", "Help and tours", "feature", "every guide")
    w.goto("#/help", "#help-list", "open ❓ Help")
    links = page.eval_on_selector_all("#help-list a", "as => as.map(a => [a.getAttribute('href'), a.textContent])")
    assert len(links) >= 10
    empty = []
    for href, title in links:
        w.goto(href, "#main h2, #main h1", f"open the guide '{title}'")
        page.wait_for_timeout(150)
        text = page.inner_text("#main")
        if len(text.strip()) < 120 or page.locator("#main .error").count():
            empty.append(title)
    assert not empty, empty
    w.reached("every guide read")


SCREENS = ["#/dashboard", "#/projects", "#/projects/{e}", "#/estimates/{e}", "#/bids", "#/price_book", "#/reports",
           "#/settings", "#/plans", "#/reviews", "#/symbol_library", "#/assemblies", "#/quick"]


def _run_tour(page, where):
    """Step through the running tour: steps numbered 1..N without gaps, each one's control visible; Back works."""
    seen = []
    for _ in range(30):
        page.wait_for_selector("#tour-pop:not([hidden])", timeout=5000)
        m = re.match(r"Step (\d+) of (\d+)", page.inner_text("#tour-count"))
        assert m, (where, page.inner_text("#tour-count"))
        k, n = int(m.group(1)), int(m.group(2))
        seen.append(k)
        mark = page.locator(".tour-mark")
        if mark.count():
            assert mark.first.is_visible(), (where, k, page.inner_text("#tour-title"))
        if k == 2:                                                   # ← Back goes back one step, then on again
            page.click("#tour-back")
            page.wait_for_function("() => /^Step 1 of/.test(document.querySelector('#tour-count').textContent)")
            page.click("#tour-next")
            page.wait_for_function("() => /^Step 2 of/.test(document.querySelector('#tour-count').textContent)")
        if k == n:
            page.click("#tour-next")                                   # Finish
            page.wait_for_selector("#tour-pop", state="hidden")
            break
        page.click("#tour-next")
        page.wait_for_function(f"() => !/^Step {k} of/.test(document.querySelector('#tour-count')?.textContent || '')"
                               " || document.querySelector('#tour-pop')?.hidden")
    assert seen == list(range(1, len(seen) + 1)), (where, seen)        # H1: no gaps
    return len(seen)


def test_human_show_me_every_screen(page, db, floor):
    w = Walk(page, "help", "Help and tours", "feature", "show me each screen")
    shown = {}
    for path in SCREENS:
        route = path.format(e=floor)
        w.goto(route, "#main", f"open {route}")
        page.wait_for_function("() => !/^\\s*Loading…\\s*$/.test(document.querySelector('#main').innerText)", timeout=20000)
        page.wait_for_timeout(300)
        if not page.locator("#show-me-link").count():
            continue
        w.click("#show-me-link", None, "press 🎓 Show me this screen", route)
        page.wait_for_timeout(300)
        if page.locator("#tour-pop:not([hidden])").count():
            shown[route] = _run_tour(page, route)
        else:
            shown[route] = 0
    nothing = [r for r, n in shown.items() if n == 0]
    assert not nothing, f"🎓 Show me this screen showed nothing on {nothing}"
    assert len(shown) >= 10, shown

    # ❓ Help on a screen: the panel with that screen's guides.
    w.goto(f"#/estimates/{floor}", "#help-link", "open the estimate")
    w.click("#help-link", "#help-panel:not([hidden])", "press ❓ Help", "Estimate")
    page.wait_for_function("() => !/Loading the guides/.test(document.querySelector('#help-panel-list').innerText)")
    assert page.locator("#help-panel-list li a").count() >= 1, page.inner_text("#help-panel-list")
    w.click("#help-panel-x", None, "close the help", "Estimate")
    w.reached("every screen shown")
