"""Plan quantities shows only the project's own trades, and the project's steps sit indented under it (2026-12-23, David: "it shows
all the trades, it should only show the selected trade in that project").

    run_tests_estimator.bat browser -k project_trades [--human]
"""
from e2e_helpers import CTX
from estimator.director import engine as director
from estimator.estimating import service


def cards(page):
    return page.eval_on_selector_all("#qty-trades .card", "c => c.map(x => x.dataset.trade)")


def open_page(page, db, title, trades):
    est = service.create_estimate(db, CTX, title)["id"]
    if trades:
        director.set_project_trades(db, CTX, est, trades)
    db.commit()
    page.goto(page.base + f"#/quantities/{est}")
    page.wait_for_selector("#qty-trades")
    return est


def test_an_electrical_project_shows_only_electrical(page, db):
    open_page(page, db, "NSB Shed electrical", ["electrical"])
    assert cards(page) == ["electrical"]
    text = page.inner_text("#main")
    for word in ("Framing", "Drywall", "Ceiling height", "No rooms found", "No measured rooms", "0 room(s)"):
        assert word not in text, word
    assert "Only this project's trades: Electrical" in text and page.locator("#qty-proposed").count() == 1
    page.check("#qty-proposed")                                              # the rest of the page still works
    page.click("#qty-apply")
    page.wait_for_function("() => location.hash.includes('proposed=1')")
    page.wait_for_function("() => document.querySelector('#qty-proposed') && document.querySelector('#qty-proposed').checked"
                           " && document.querySelector('#qty-trades')")
    assert cards(page) == ["electrical"]


def test_several_trades_and_one_the_plans_dont_answer(page, db):
    open_page(page, db, "Lopez addition", ["framing", "concrete"])
    assert cards(page) == ["framing", "concrete"]
    assert page.locator("#qty-height").count() == 1 and page.locator("#qty-empty").count() == 1      # framing needs rooms
    assert "isn't worked out from the plans" in page.inner_text("#qty-trade-concrete")


def test_no_trade_picked_shows_all_and_says_where_to_pick(page, db):
    est = open_page(page, db, "New project", [])
    assert len(cards(page)) == 13 and "No trade is picked" in page.inner_text("#qty-which")
    page.click("#qty-pick-trades")
    page.wait_for_function("e => location.hash === '#/projects/' + e", arg=est)


def test_the_projects_steps_are_indented_under_it(page, db):
    open_page(page, db, "NSB Shed electrical", ["electrical"])
    page.wait_for_selector("#nav a[data-step='home']")
    x = page.evaluate("""() => { const left = s => document.querySelector(s).getBoundingClientRect().left;
      const steps = [...document.querySelectorAll('#nav a.nav-step')];
      return { top: left("#nav a[data-screen='projects']:not([data-step]) span"), help: left("#nav a[data-screen='help'] span"),
               steps: steps.map(a => a.firstElementChild.getBoundingClientRect().left),
               cut: steps.filter(a => a.scrollWidth > a.clientWidth + 1 || a.getBoundingClientRect().height > 48).map(a => a.innerText) }; }""")
    assert len(set(x["steps"])) == 1 and x["steps"][0] >= x["top"] + 16 and x["help"] == x["top"], x
    assert x["cut"] == [], x                                                 # still one line each
