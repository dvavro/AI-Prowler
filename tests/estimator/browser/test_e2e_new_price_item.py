"""2026-12-04 (David): "when I add a new item to the price book, I can immediately add / use it for an estimate. I tried in
HVAC and it did not work." Add an item on the Price Book page (HVAC), then use it straight away on an HVAC estimate.

Human mode: run_tests_estimator.bat browser -k new_price_item --human
"""
from browser_helpers import type_in
from e2e_helpers import dismiss_tour


def _add_item(page, key, desc, unit, cost, kind="material"):
    page.goto(page.base + "#/price_book?module=hvac")
    page.wait_for_selector("#pb-add-key")
    dismiss_tour(page)
    type_in(page, "#pb-add-key", key)
    type_in(page, "#pb-add-desc", desc)
    page.select_option("#pb-add-kind", kind)
    type_in(page, "#pb-add-unit", unit)
    type_in(page, "#pb-add-cost", cost)
    page.click("#pb-add")
    page.wait_for_selector("#pb-confirm")                          # money changes ask first
    page.click("#pb-confirm")
    page.wait_for_selector(f"#prices tr[data-key={key}]")


def _hvac_project(page):
    page.goto(page.base + "#/quick?module=hvac")
    page.wait_for_selector("#q-system")
    page.select_option("#q-system", index=1)
    type_in(page, "#q-conditioned_sqft", "1800")
    page.click("#quick-price")
    page.wait_for_selector("#quick-open")
    eid = page.get_attribute("#quick-open", "href").rsplit("/", 1)[1]
    page.goto(page.base + "#/estimates/" + eid)
    page.wait_for_selector("#add-line")
    return eid


def test_E2E_new_price_item_swapped_onto_an_existing_line(page, db):
    """David's case: a new item typed "per each" (the trade's lines say "ea") couldn't be picked when changing the item on
    an existing HVAC line. The edit dropdown no longer compares units at all: every price book item is offered, whatever
    its unit, and each option shows its unit. Nothing is filtered out, so there is no unit note."""
    _add_item(page, "hvac_smart_tstat_ea", "Smart Wi-Fi thermostat", "Each", "240.00")
    _add_item(page, "hvac_duct_wrap_sqft", "Duct wrap per sq ft", "sqft", "2.50")
    eid = _hvac_project(page)
    ln = db.execute("SELECT li.id, li.unit FROM line_items li JOIN trade_sections s ON s.id = li.trade_section_id"
                    " WHERE s.estimate_id = ? AND li.unit = 'ea' ORDER BY li.id LIMIT 1", (int(eid),)).fetchone()
    assert ln, "the HVAC estimate has no per-each line to change"
    page.click(f"button[data-line-edit='{ln[0]}']")
    pick = f"#line-edit-pick-{ln[0]}"
    page.wait_for_selector(pick)
    values = page.eval_on_selector_all(pick + " option", "os => os.map(o => o.value)")
    assert "hvac_smart_tstat_ea" in values
    assert "hvac_duct_wrap_sqft" in values, "an item priced per sqft is not offered on a per-ea line"
    assert page.locator("[data-line-unit-note]").count() == 0
    page.select_option(pick, "hvac_smart_tstat_ea")
    form = "tr.line-edit"
    page.fill(form + " input[aria-label=Reason]", "customer wants the smart one")
    page.click(form + " button:has-text('Save the change')")
    page.click("#line-confirm")
    page.wait_for_selector("td:has-text('Smart Wi-Fi thermostat')")
    row = db.execute("SELECT price_key, unit_cost_cents FROM line_items WHERE id = ?", (ln[0],)).fetchone()
    assert tuple(row) == ("hvac_smart_tstat_ea", 24000)


def test_E2E_new_price_item_used_on_an_hvac_estimate(page, db):
    _add_item(page, "hvac_uv_light_ea", "UV air purifier light", "ea", "185.00")
    _hvac_project(page)
    page.click("#add-line summary")
    options = page.eval_on_selector_all("#line-pick option", "os => os.map(o => o.value)")
    assert "hvac_uv_light_ea" in options, "the new item isn't offered on the estimate"
    page.select_option("#line-pick", "hvac_uv_light_ea")
    assert page.input_value("#line-cost") in ("185.00", "185")
    page.click("#line-add")
    page.wait_for_selector("td:has-text('UV air purifier light')")


def test_E2E_new_price_item_in_edit_without_reload(page, db):
    """2026-12-06 (David): the Edit form fetches the price book when it opens, so an item added after the estimate page
    loaded is in the dropdown without reloading the page. The item goes straight into the price book (no reload), then
    Edit is opened on a line."""
    from estimator.pricing.price_book import set_price
    eid = _hvac_project(page)
    ln = db.execute("SELECT li.id, li.unit FROM line_items li JOIN trade_sections s ON s.id = li.trade_section_id"
                    " WHERE s.estimate_id = ? AND li.unit = 'ea' ORDER BY li.id LIMIT 1", (int(eid),)).fetchone()
    assert ln, "the HVAC estimate has no per-each line to change"
    set_price(db, "default", "hvac_smart_tstat_ea", description="Smart Wi-Fi thermostat", kind="material",
              unit="Each", cost_cents=24000, actor="owner")
    db.commit()
    page.click(f"button[data-line-edit='{ln[0]}']")
    pick = f"#line-edit-pick-{ln[0]}"
    page.wait_for_selector(pick)
    values = page.eval_on_selector_all(pick + " option", "os => os.map(o => o.value)")
    assert "hvac_smart_tstat_ea" in values, "an item added after the page loaded isn't in the Edit dropdown"
    page.click("tr.line-edit button:has-text('Cancel')")
