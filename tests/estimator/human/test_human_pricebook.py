"""§5.3 Price book (build step 5): a person keeps their prices up to date and re-prices an estimate with them.

* 💲 Price Book, the Flooring trade: ✏️ Edit the flooring item's cost (asks first, old → new); it becomes "yours";
  📈 History shows the old and the new price;
* the estimate priced before keeps the old price until the trade is priced again; the estimate says so (P1:
  "💲 Your Price Book has changed since this was priced", old → new) and ↻ prices it again with the same answers -
  the cost moves by exactly quantity x (1 + waste) x the difference;
* a supplier's list pasted in (their own column names, no item codes): 1. Check the columns, 2. Check the list -
  the matching row updates the item, asked first.
"""
import pytest
import yaml

from human import Walk

from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.modules import get_registry
from estimator.pricing import price_book

CTX = personal_context()
REG = get_registry()


@pytest.fixture
def floor(db):
    golden = yaml.safe_load((REG.get("flooring").folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]
    est = service.create_estimate(db, CTX, "Lee bedroom floor")
    quick.answer(db, CTX, est["id"], "flooring", golden["answers"], service.get_estimate(db, CTX, est["id"])["rev"], REG)
    db.commit()
    return est["id"]


def _est(db, eid):
    db.rollback()
    return service.get_estimate(db, CTX, eid)


def _material_line(est):
    return next(ln for s in est["sections"] if s["module_id"] == "flooring" for ln in s["lines"]
                if ln["kind"] == "material" and ln["price_key"])


def test_human_change_a_price_and_reprice(page, db, floor):
    before = _est(db, floor)
    ln = _material_line(before)
    key, old = ln["price_key"], ln["unit_cost_cents"]
    new = old + 50
    w = Walk(page, "price_book", "Price Book", "feature", "edit a price, history, re-price, supplier list")
    w.goto(f"#/estimates/{floor}", "#lines-flooring", "open the estimate")
    assert page.locator("#estimate-stale-prices").count() == 0               # freshly priced: nothing to say
    w.goto("#/price_book", "#prices", "open 💲 Price Book")
    w.choose("#pb-module", "Flooring")
    page.wait_for_selector(f"#prices tr[data-key='{key}']")

    # ✏️ Edit the cost: it asks, old → new, then it's the company's own price.
    w.click(f"[data-edit='{key}']", "#pb-edit-cost", "press ✏️ Edit", "Price Book")
    page.fill("#pb-edit-cost", f"{new / 100:.2f}")
    assert not page.is_checked("#pb-edit-sample")                       # typing your own cost makes it yours
    w.click("#pb-edit-save", "#pb-confirm-box", "press Save…", "Price Book, edit")
    ask = page.inner_text("#pb-confirm-box")
    assert f"${old / 100:.2f}" in ask and f"${new / 100:.2f}" in ask, ask
    w.click("#pb-confirm", None, "press Yes, save", "Price Book, edit")
    page.wait_for_function(f"() => document.querySelector(\"#prices tr[data-key='{key}'] input.cost\")?.value === '{new / 100:.2f}'",
                           timeout=20000)
    assert "yours" in page.inner_text(f"#prices tr[data-key='{key}']")
    db.rollback()
    assert price_book.get_price(db, CTX.company_id, key).cost_cents == new

    # 📈 History: both prices.
    w.click(f"[data-history='{key}']", f"tr[data-history-for='{key}'] table", "press 📈 History", "Price Book")
    hist = page.inner_text(f"tr[data-history-for='{key}']")
    assert f"${new / 100:.2f}" in hist and f"${old / 100:.2f}" in hist, hist

    # The estimate keeps the old price until the trade is priced again; then the new one, and the total follows.
    assert _material_line(_est(db, floor))["unit_cost_cents"] == old
    w.goto(f"#/estimates/{floor}", "#estimate-stale-prices", "open the estimate")       # P1: it says so
    card = page.inner_text("#estimate-stale-prices")
    assert "Flooring" in card and f"${old / 100:.2f} → ${new / 100:.2f}" in card, card
    w.click("#reprice-flooring", None, "press ↻ Price Flooring with today's prices", "Estimate")
    page.wait_for_function("() => !document.querySelector('#estimate-stale-prices') && document.querySelector('#lines-flooring')",
                           timeout=20000)
    after = _est(db, floor)
    line = _material_line(after)
    assert line["unit_cost_cents"] == new
    q, waste = float(line["quantity"]), float(line["waste_pct"] or 0)
    cost_up = round(q * (1 + waste) * 50)
    assert after["totals"]["cost_cents"] - before["totals"]["cost_cents"] == pytest.approx(cost_up, abs=2)
    assert after["totals"]["total_cents"] > before["totals"]["total_cents"]

    # A supplier's list, with their own column names and no item codes: matched by the item's name.
    desc = price_book.get_price(db, CTX.company_id, key).description.replace(" (sample)", "")
    supplier = new + 25
    w.goto("#/price_book", "#pb-import-box", "open 💲 Price Book")
    w.click("#pb-import-box summary", "#pb-csv", "open Import a supplier price list", "Price Book")
    page.fill("#pb-csv", f"Product,UOM,Price\n\"{desc}\",{line['unit']},{supplier / 100:.2f}\n")
    w.keys += 1
    w.click("#pb-columns", "#pb-mapping select", "press 1. Check the columns…", "Price Book, import")
    w.click("#pb-import", "#pb-confirm-box, #pb-import-message .error, #pb-import-message p", "press 2. Check the list…",
            "Price Book, import")
    w.click("#pb-confirm", None, "press Yes, save", "Price Book, import")
    page.wait_for_timeout(800)
    db.rollback()
    assert price_book.get_price(db, CTX.company_id, key).cost_cents == supplier
    w.reached("prices kept up to date")
