"""2026-11-29 (David): Windows and Doors - type the openings as a list (location, width x height, qty, style, glass,
frame) and shutters, then Price it. Human mode: run_tests_estimator.bat browser -k window_list --human
"""
from browser_helpers import type_in
from e2e_helpers import dismiss_tour


def _row(page, box, n):
    return f"#q-{box} tr[data-row]:nth-child({n})"


def test_E2E_lists_scroll_sideways_instead_of_squeezing(page, db):
    """2026-12-01 (David: "make the item entry scrollable as now there are too many columns ... make all the item
    entries like shutters also scrollable"): at a laptop width every list keeps its boxes readable and scrolls; Location
    stays pinned at the left; the hint shows while columns are out of view."""
    page.set_viewport_size({"width": 1280, "height": 900})
    page.goto(page.base + "#/quick?module=windows_doors")
    page.wait_for_selector("#q-openings")
    dismiss_tour(page)
    for box in ("openings", "shutters", "interior_shutters"):
        wrap = f"[data-list-wrap={box}]"
        # no choice box is cut off: each select is at least as wide as its own text
        cut = page.eval_on_selector_all(f"{wrap} select", "ss => ss.filter(s => s.scrollWidth > s.clientWidth + 1).length")
        assert cut == 0, box
    wrap = "[data-list-wrap=openings]"
    sizes = page.eval_on_selector(wrap, "w => [w.scrollWidth, w.clientWidth]")
    assert sizes[0] > sizes[1]                                          # windows and doors: wider than the page - it scrolls
    page.wait_for_selector("[data-scroll-hint=openings]:visible")
    loc = _row(page, "openings", 1) + " [data-col=location]"
    x0 = page.eval_on_selector(loc, "i => i.getBoundingClientRect().left")
    page.eval_on_selector(wrap, "w => { w.scrollLeft = w.scrollWidth; w.dispatchEvent(new Event('scroll')); }")
    page.wait_for_timeout(300)
    assert abs(page.eval_on_selector(loc, "i => i.getBoundingClientRect().left") - x0) < 2   # Location stays put
    assert page.locator(_row(page, "openings", 1) + " [data-col=lites]").is_visible()       # last column reached
    page.wait_for_selector("[data-scroll-hint=openings]", state="hidden")                    # at the end: no hint


def test_E2E_window_list_typed_rows_price(page, db):
    page.goto(page.base + "#/quick?module=windows_doors")
    page.wait_for_selector("#q-openings")
    dismiss_tour(page)
    r1 = _row(page, "openings", 1)
    type_in(page, r1 + " [data-col=location]", "Master bedroom")
    type_in(page, r1 + " [data-col=width]", "36")
    type_in(page, r1 + " [data-col=height]", "60")
    type_in(page, r1 + " [data-col=qty]", "2")
    page.select_option(r1 + " [data-col=glass]", "impact")
    page.click("[data-list-add=openings]")
    r2 = _row(page, "openings", 2)
    type_in(page, r2 + " [data-col=location]", "Back")
    type_in(page, r2 + " [data-col=width]", "72")
    type_in(page, r2 + " [data-col=height]", "80")
    page.select_option(r2 + " [data-col=style]", "patio_slider")
    page.select_option(r2 + " [data-col=glass]", "impact")
    page.select_option(r2 + " [data-col=frame]", "aluminum")
    page.click("[data-list-add=openings]")                     # an extra blank row is skipped
    s1 = _row(page, "shutters", 1)
    type_in(page, s1 + " [data-col=width]", "36")
    type_in(page, s1 + " [data-col=height]", "60")
    page.select_option(s1 + " [data-col=type]", "bahama")
    page.click("#quick-price")
    page.wait_for_selector("#quick-result :text('Single hung impact window')", timeout=15000)
    text = page.inner_text("#quick-result")
    assert "Single hung impact window, vinyl, 36 x 60 in x 2 (Master bedroom)" in text
    assert "Impact sliding patio door, Aluminum frame, 72 x 80 in x 1 (Back)" in text
    assert "Bahama shutter, 36 x 60 in x 1" in text
    assert "Install shutters" in text


def test_E2E_window_list_column_hover_explains_the_choices(page, db):
    """2026-11-30 (David): hover Style, Glass, Frame and the shutter Type for what each choice means, in the same
    pop-up the other questions use. A trade's form no longer shows a stray "null" (no drawing box on trades)."""
    page.goto(page.base + "#/quick?module=windows_doors")
    page.wait_for_selector("#q-openings")
    dismiss_tour(page)
    assert "null" not in page.inner_text("#quick-form").split()
    for box, col, words in [("openings", "Style", "Casement: hinged on the side"),
                            ("openings", "Glass", "Impact (hurricane): laminated glass"),
                            ("openings", "Frame", "Aluminum: strong and slim"),
                            ("shutters", "Type", "Roll-down: slats that roll down")]:
        page.hover(f"#q-{box} th .help-hover:text-is('{col}')")
        tip = page.wait_for_selector(".help-hover-tip")
        assert words in tip.inner_text()
        page.mouse.move(0, 0)
        page.wait_for_selector(".help-hover-tip", state="detached")
    # Width, Height, Style, Glass, Frame + the door order details Ext / Int, Swing / handing, Glass pattern (2026-12-01)
    assert page.locator("#q-openings th .help-hover").count() == 8
    # 2026-11-30 (David): Width and Height say how to measure - each list its own way
    for box, words in [("openings", "Replacement window: inside the old frame"),
                       ("shutters", "How to measure hurricane shutters"),
                       ("interior_shutters", "Inside mount (in the window recess)")]:
        head = f"#q-{box} th .help-hover:text-is('Width (in)')"
        # centre it first: the page scrolls inside its main panel, and a header scrolled to the very top sits under the
        # fixed top bar (the mouse would land on the bar) - more lists below it since the blinds list (2026-12-01)
        page.eval_on_selector(head, "e => e.scrollIntoView({block: 'center'})")
        page.hover(head)
        tip = page.wait_for_selector(".help-hover-tip")
        assert words in tip.inner_text() and "smallest" in tip.inner_text() or box == "shutters"
        page.mouse.move(0, 0)
        page.wait_for_selector(".help-hover-tip", state="detached")
    page.hover("#q-openings th .help-hover:text-is('Height (in)')")
    assert "out of square" in page.wait_for_selector(".help-hover-tip").inner_text()
    page.mouse.move(0, 0)
    page.wait_for_selector(".help-hover-tip", state="detached")
    # 2026-11-30 (David): the install types and the wall explain every choice
    for label, words in [("Type of install", "Full-frame replacement: the old window comes out"),
                         ("Wall type", "Masonry (CBS) with wood buck: concrete block with stucco")]:
        target = page.locator(f"#quick-form .help-hover:text-is('{label}')")
        target.scroll_into_view_if_needed()               # a scroll hides the pop-up, so scroll first, then hover
        page.wait_for_timeout(400)
        target.hover()
        assert words in page.wait_for_selector(".help-hover-tip").inner_text()
        page.mouse.move(0, 0)
        page.wait_for_selector(".help-hover-tip", state="detached")


def test_E2E_window_list_edit_answers_shows_the_saved_rows(page, db):
    from e2e_helpers import CTX
    from estimator.estimating import quick, service
    e = service.create_estimate(db, CTX, "window list edit")
    quick.answer(db, CTX, e["id"], "windows_doors",
                 {"openings": [{"location": "Den", "width": 30, "height": 40, "style": "casement"}]}, e["rev"])
    db.commit()
    page.goto(page.base + f"#/estimates/{e['id']}")
    page.click("#edit-answers-windows_doors")
    row = "#edit-answers-form-windows_doors #q-openings tr[data-row]:nth-child(1)"
    page.wait_for_selector(row)
    assert page.input_value(row + " [data-col=location]") == "Den"
    assert page.input_value(row + " [data-col=style]") == "casement"
    type_in(page, row + " [data-col=width]", "48")
    page.click("#edit-answers-price-windows_doors")
    page.locator("td:visible", has_text="Casement window, vinyl, 48 x 40 in x 1 (Den)").first.wait_for()


def test_E2E_window_list_remove_row_and_bad_row_message(page, db):
    page.goto(page.base + "#/quick?module=windows_doors")
    page.wait_for_selector("#q-openings")
    dismiss_tour(page)
    page.click("[data-list-add=openings]")
    assert page.locator("#q-openings tr[data-row]").count() == 2
    page.click(_row(page, "openings", 2) + " button")
    assert page.locator("#q-openings tr[data-row]").count() == 1
    type_in(page, _row(page, "openings", 1) + " [data-col=width]", "36")   # no height
    page.click("#quick-price")
    page.wait_for_selector("#quick-result .error")
    assert "row 1: please fill in Height" in page.inner_text("#quick-result")
    assert all("400" in p for p in page.problems)              # the refused row is the expected 400
    page.problems.clear()
