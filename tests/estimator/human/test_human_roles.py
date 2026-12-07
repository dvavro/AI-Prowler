"""§5.3 Settings and roles (build step 5): each of the four roles signs in and opens every screen in their menu.

* the menu is exactly the role's screens (nav.menu_for) and every one of them opens - no error, no "coming soon",
  no internal words on the screen (the walk scans each one);
* on a priced estimate, the field role sees prices but no costs, margins or edit buttons;
* a forbidden change forced from the page (the field role saving a price) is refused by the server (403) and nothing
  changes.
"""
import pytest
import yaml

from e2e_helpers import nav_ids, sign_in_as
from human import Walk

from estimator.api import nav
from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.modules import get_registry
from estimator.pricing import price_book

CTX = personal_context()
REG = get_registry()


@pytest.fixture
def floor(db):
    golden = yaml.safe_load((REG.get("flooring").folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]
    est = service.create_estimate(db, CTX, "Patel hallway floor")
    quick.answer(db, CTX, est["id"], "flooring", golden["answers"], service.get_estimate(db, CTX, est["id"])["rev"], REG)
    db.commit()
    return est["id"]


def _open_every_screen(w, role):
    page = w.page
    page.goto(page.base + "#/dashboard")
    page.wait_for_selector("#nav a[data-screen]")
    want = [s["id"] for s in nav.menu_for(role)]
    assert nav_ids(page) == want, (role, nav_ids(page), want)
    for sid in want:
        w.click(f"#nav a[data-screen='{sid}']", None, f"open {sid}", f"{role}: menu")
        page.wait_for_function("() => { const m = document.querySelector('#main');"
                               " return m && !/^\\s*Loading…\\s*$/.test(m.innerText); }", timeout=20000)
        page.wait_for_timeout(250)
        text = page.inner_text("#main")
        assert "coming in Sprint" not in text, (role, sid)
        assert page.locator("#main .error").count() == 0, (role, sid, page.inner_text("#main .error"))


@pytest.mark.parametrize("role", nav.ALL)
def test_human_every_role_opens_its_menu(page, db, floor, role):
    with sign_in_as(page, role):
        w = Walk(page, "roles", "Settings and roles", "feature", role)
        _open_every_screen(w, role)
        w.reached(f"{role}: every screen opened")


def test_human_field_on_an_estimate(page, db, floor):
    with sign_in_as(page, "field"):
        page.goto(page.base + f"#/estimates/{floor}")
        page.wait_for_selector("#lines-flooring")
        table = page.inner_text("#lines-flooring")
        assert "Price" in table and "Unit cost" not in table and "Cost" not in table.split("Price")[0]
        assert page.locator("[data-line-edit], #add-line, #estimate-calc").count() == 0
        assert page.locator("[data-line-markup]").count() == 0                  # no cost / markup breakdown
        # A price change forced from the page: refused, nothing saved.
        key = next(s for s in service.get_estimate(db, CTX, floor)["sections"]
                   if s["module_id"] == "flooring")["lines"][0]["price_key"]
        db.rollback()
        before = price_book.get_price(db, CTX.company_id, key)
        status = page.evaluate("k => api('POST', '/price-book', {prices: {[k]: '999'}, confirm: true})"
                               ".then(() => 200).catch(e => e.status)", key)
        assert status == 403, status
        page.wait_for_timeout(500)                                             # the response is logged a moment later
        page.problems[:] = [p for p in page.problems if "403" not in p]   # the refusal was the point
        db.rollback()
        after = price_book.get_price(db, CTX.company_id, key)
        assert (after.cost_cents if after else None) == (before.cost_cents if before else None)

