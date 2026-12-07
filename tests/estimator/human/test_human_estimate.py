"""§5.3 Estimates (build step 5): a person works the lines of a priced estimate the way they would before quoting.

A flooring estimate priced from its golden answers. On 🧮 the estimate page the person:
* changes a priced line's quantity (with a reason): it asks first, in words, the total follows, the line says
  "changed by hand" and who and why;
* puts it back with ↩ Put back…: the line and the total are as priced again;
* adds a line by hand from a price book item, then takes it off: the total goes up by it and back;
* presses ✓ Check it;
* once approved, makes a New version…: it opens the new one; the old one can't be edited.
"""
import pytest
import yaml

from human import Walk

from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.modules import get_registry

CTX = personal_context()
REG = get_registry()
RAW = ("unit_cost_cents", "waste_pct", "price_key", "module_id", "_sqft", "{")


@pytest.fixture
def floor(db):
    golden = yaml.safe_load((REG.get("flooring").folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]
    est = service.create_estimate(db, CTX, "Jones kitchen floor")
    quick.answer(db, CTX, est["id"], "flooring", golden["answers"], service.get_estimate(db, CTX, est["id"])["rev"], REG)
    db.commit()
    return est["id"]


def _est(db, eid):
    db.rollback()
    return service.get_estimate(db, CTX, eid)


def _line(est, line_id):
    return next(ln for s in est["sections"] for ln in s["lines"] if ln["id"] == line_id)


def _no_raw(text, where):
    bad = [r for r in RAW if r in text]
    assert not bad, (where, bad, text[:400])


def _yes(w, prefix, where):
    page = w.page
    page.wait_for_selector(f"#{prefix}-confirm-box")
    _no_raw(page.inner_text(f"#{prefix}-confirm-box"), where)
    w.click(f"#{prefix}-confirm", None, "press Yes", where)
    page.wait_for_function(f"() => !document.querySelector('#{prefix}-confirm-box')", timeout=20000)


def test_human_work_the_lines(page, db, floor):
    start = _est(db, floor)
    total0 = start["totals"]["total_cents"]
    first = next(s for s in start["sections"] if s["module_id"] == "flooring")["lines"][0]
    w = Walk(page, "estimates", "Estimates", "feature", "change, put back, add, take off, check, new version")
    w.goto(f"#/estimates/{floor}", "#lines-flooring", "open 🧮 the estimate")

    # Change a priced line's quantity; a priced line needs a reason.
    w.click(f"[data-line-edit='{first['id']}']", "tr.line-edit", "press Edit…", "Estimate, line")
    qty = float(first["quantity"]) + 10
    page.fill("tr.line-edit input[aria-label='Quantity']", str(qty))
    w.type("tr.line-edit input[aria-label='Reason']", "customer added the pantry")
    w.click("tr.line-edit button:has-text('Save the change')", "#line-confirm-box", "press Save the change…", "Estimate, line")
    assert "quantity" in page.inner_text("#line-confirm-box")
    _yes(w, "line", "Estimate, change a line")
    after = _est(db, floor)
    assert float(_line(after, first["id"])["quantity"]) == pytest.approx(qty)
    assert after["totals"]["total_cents"] > total0
    page.wait_for_selector(f"[data-line-override='{first['id']}']")
    assert "customer added the pantry" in page.inner_text(f"[data-line-override='{first['id']}']")

    # Put it back as priced.
    w.click(f"[data-line-revert='{first['id']}']", "#line-revert-confirm-box", "press ↩ Put back…", "Estimate, line")
    _yes(w, "line-revert", "Estimate, put a line back")
    back = _est(db, floor)
    assert float(_line(back, first["id"])["quantity"]) == pytest.approx(float(first["quantity"]))
    assert back["totals"]["total_cents"] == total0
    page.wait_for_function(f"() => !document.querySelector(\"[data-line-override='{first['id']}']\")", timeout=20000)

    # Add a line by hand from a price book item, then take it off.
    w.click("#add-line summary", "#line-pick", "open ＋ Add a line by hand", "Estimate")
    value = page.eval_on_selector("#line-pick", "s => [...s.options].find(o => o.value).value")
    page.select_option("#line-pick", value)
    w.clicks += 1
    assert page.input_value("#line-desc")                         # the item filled in the rest
    page.fill("#line-qty", "2")
    w.click("#line-add", None, "press Add the line", "Estimate, add a line")
    page.wait_for_function(f"() => document.querySelector(\"[data-module='custom'] [data-line-del]\")", timeout=20000)
    added = _est(db, floor)
    hand = next(s for s in added["sections"] if s["module_id"] == "custom")["lines"][0]
    assert added["totals"]["total_cents"] > total0
    w.click(f"[data-line-del='{hand['id']}']", "tr.line-edit", "press Delete…", "Estimate, hand line")
    w.click("tr.line-edit button:has-text('Take this line off')", "#line-confirm-box", "press Take this line off…",
            "Estimate, hand line")
    _yes(w, "line", "Estimate, take a line off")
    assert _est(db, floor)["totals"]["total_cents"] == total0

    # ✓ Check it.
    w.click("#estimate-validate", "#validate-result", "press ✓ Check it", "Estimate")
    _no_raw(page.inner_text("#validate-result"), "Estimate, check it")

    # Approved, then a new version: the new one opens; the old one is kept as it was.
    service.set_status(db, CTX, floor, _est(db, floor)["rev"], "approved")
    db.commit()
    page.reload()                                                  # the same address: a reload shows it approved
    page.wait_for_selector("#estimate-revise")
    w.click("#estimate-revise", "#revise-why", "press New version…", "Estimate")
    w.type("#revise-why", "customer wants the hallway too")
    w.click("#revise-go", "#revise-confirm-box", "press Make the new version…", "Estimate")
    _no_raw(page.inner_text("#revise-confirm-box"), "Estimate, new version")
    w.click("#revise-confirm", None, "press Yes", "Estimate, new version")
    page.wait_for_function(f"() => /#\\/estimates\\/(\\d+)/.test(location.hash) && !location.hash.includes('/{floor}')",
                           timeout=20000)
    new_id = int(page.evaluate("() => location.hash.match(/estimates\\/(\\d+)/)[1]"))
    assert new_id != floor
    page.wait_for_selector("#add-line")                            # the new version can be changed
    w.goto(f"#/estimates/{floor}", "#estimate-actions", "open the old version")
    assert page.locator("#add-line").count() == 0 and page.locator("[data-line-edit]").count() == 0
    assert _est(db, new_id)["totals"]["total_cents"] == total0
    w.reached("worked the lines, new version made")
