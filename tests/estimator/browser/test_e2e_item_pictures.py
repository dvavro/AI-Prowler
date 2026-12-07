"""2026-11-30 (David): example pictures - built-in drawings of each window style and shutter type, your own photo on
any price book material item or choice, shown beside each row of the windows list, in its hover pop-up and on the quote.

Human mode: run_tests_estimator.bat browser -k item_pictures --human
"""
import base64

from browser_helpers import type_in
from e2e_helpers import dismiss_tour

# a real 2 x 2 red PNG, so the browser can draw it (the page shrinks every photo on a canvas before sending)
RED_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAFklEQVR4nGP8z8DAwMDAxMDAwMDAAAANHQEDK+mmyAAAAABJRU5ErkJggg==")


def test_E2E_item_pictures_row_thumbnail_follows_the_style(page, db):
    page.goto(page.base + "#/quick?module=windows_doors")
    page.wait_for_selector("#q-openings")
    dismiss_tour(page)
    thumb = "#q-openings tr[data-row]:nth-child(1) img.choice-thumb"
    page.wait_for_function("s => { const i = document.querySelector(s); return i && i.complete && i.naturalWidth > 0; }",
                           arg=thumb)
    assert "single_hung" in page.get_attribute(thumb, "data-url")
    page.select_option("#q-openings tr[data-row]:nth-child(1) [data-col=style]", "awning")
    assert "awning" in page.get_attribute(thumb, "data-url") and page.get_attribute(thumb, "alt") == "Awning"
    page.click(thumb)                                                   # see it big
    page.wait_for_selector("#picture-viewer img")
    assert "Awning" in page.inner_text("#picture-viewer")
    page.click("#picture-viewer-close")
    page.wait_for_selector("#picture-viewer", state="detached")
    # the shutter list has its own; Glass and Frame have no pictures, so no thumbnail
    assert page.locator("#q-shutters img.choice-thumb").count() == 1
    # 2026-12-01 (David): Swing / handing and Glass pattern have drawings too - hidden while they're at "—"
    row = "#q-openings tr[data-row]:nth-child(1)"
    assert page.locator(row + " img.choice-thumb").count() == 3
    assert page.locator(row + " img.choice-thumb:visible").count() == 1
    page.select_option(row + " [data-col=style]", "french_door")
    page.select_option(row + " [data-col=swing]", "left_out")
    page.select_option(row + " [data-col=lites]", "lite15")
    for col, name, label in (("swing", "swing/left_out", "Left outswing"), ("lites", "lites/lite15", "15-lite")):
        t = f"{row} img.choice-thumb[data-thumb={col}]"
        page.wait_for_function("s => { const i = document.querySelector(s); return i && !i.hidden && i.complete && i.naturalWidth > 0; }",
                               arg=t)
        assert name in page.get_attribute(t, "data-url") and page.get_attribute(t, "alt") == label
    page.click(f"{row} img.choice-thumb[data-thumb=swing]")              # see the swing big
    page.wait_for_selector("#picture-viewer img")
    assert "Left outswing" in page.inner_text("#picture-viewer")
    page.click("#picture-viewer-close")
    page.select_option(row + " [data-col=swing]", "none")                # back to "—": the drawing goes away
    assert page.locator(f"{row} img.choice-thumb[data-thumb=swing]:visible").count() == 0


def test_E2E_item_pictures_interior_shutters_priced_with_their_picture(page, db):
    """2026-11-30 (David): interior shutters - plantation and more, each style with its drawing."""
    page.goto(page.base + "#/quick?module=windows_doors")
    page.wait_for_selector("#q-interior_shutters")
    dismiss_tour(page)
    row = "#q-interior_shutters tr[data-row]:nth-child(1)"
    type_in(page, row + " [data-col=location]", "Office")
    type_in(page, row + " [data-col=width]", "36")
    type_in(page, row + " [data-col=height]", "72")
    page.select_option(row + " [data-col=style]", "tier_on_tier")
    page.select_option(row + " [data-col=material]", "wood")
    assert "tier_on_tier" in page.get_attribute(row + " img.choice-thumb", "data-url")
    page.hover("#q-interior_shutters th .help-hover:text-is('Style')")
    tip = page.wait_for_selector(".help-hover-tip.with-pics")
    assert len(tip.query_selector_all(".tip-choice img")) == 7 and "Bypass / sliding:" in tip.inner_text()
    page.mouse.move(0, 0)
    page.click("#quick-price")
    page.wait_for_selector("#quick-result :text('Tier-on-tier interior shutters, wood')", timeout=15000)
    text = page.inner_text("#quick-result")
    assert "Tier-on-tier rail and hinges x 1 (Office)" in text and "Install interior shutters" in text


def test_E2E_item_pictures_hover_shows_every_choice_with_its_picture(page, db):
    page.goto(page.base + "#/quick?module=windows_doors")
    page.wait_for_selector("#q-openings")
    dismiss_tour(page)
    page.hover("#q-openings th .help-hover:text-is('Style')")
    tip = page.wait_for_selector(".help-hover-tip.with-pics")
    assert tip.query_selector_all(".tip-choice img").__len__() == 17          # + 8 specialty shapes (2026-12-01)
    assert "Casement: hinged on the side" in tip.inner_text()
    assert "Quarter round: a quarter circle" in tip.inner_text()
    page.mouse.move(0, 0)
    page.hover("#q-openings th .help-hover:text-is('Glass')")            # no pictures: the plain pop-up
    tip = page.wait_for_selector(".help-hover-tip")
    assert "with-pics" not in (tip.get_attribute("class") or "") and "Impact (hurricane):" in tip.inner_text()


def test_E2E_item_pictures_price_book_add_and_remove_your_photo(page, db, tmp_path):
    png = tmp_path / "my-crank.png"
    png.write_bytes(RED_PNG)
    page.goto(page.base + "#/price_book?module=windows_doors")
    page.wait_for_selector("#prices")
    dismiss_tour(page)
    # material items show their built-in drawing; every other item can take a picture too (2026-12-04)
    assert page.locator("#prices tr[data-key=wd_shutter_bahama_ea] img.pb-pic").count() == 1
    assert page.locator("#prices tr[data-key=wd_labor_hr] [data-picture-add]").count() == 1
    # the choices panel: every style and shutter type, built-in drawings to start
    assert page.locator("#pb-choice-pictures [data-choice]").count() >= 14
    assert "built-in drawing" in page.inner_text("#pb-choice-pictures [data-choice='choice:windows_doors/openings/style/casement']")
    # add your own photo to the crank hardware item (it has no drawing yet)
    row = "#prices tr[data-key=wd_crank_ea]"
    assert page.locator(row + " img.pb-pic").count() == 0
    page.set_input_files(row + " input[type=file]", str(png))
    page.wait_for_selector(row + " img.pb-pic")
    assert page.locator(row + " [data-picture-remove]").count() == 1
    page.click(row + " img.pb-pic")
    page.wait_for_selector("#picture-viewer img")
    page.click("#picture-viewer-close")
    page.click(row + " [data-picture-remove]")
    page.wait_for_function("s => !document.querySelector(s + ' img.pb-pic')", arg=row)
    assert page.locator(row + " [data-picture-add]").inner_text().strip() == "🖼 Add picture"


PUT_ON_CLIPBOARD = """async () => {          // what a snip (Win+Shift+S) or "Copy image" leaves on the clipboard: a PNG
    const c = document.createElement("canvas");
    c.width = 40; c.height = 30;
    const g = c.getContext("2d"); g.fillStyle = "#c00"; g.fillRect(0, 0, 40, 30);
    const png = await new Promise(ok => c.toBlob(ok, "image/png"));
    await navigator.clipboard.write([new ClipboardItem({"image/png": png})]);
}"""


def test_E2E_item_pictures_paste_a_snipped_picture(page, db):
    """2026-12-04 (David): pictures on any price book item, and Ctrl+V to paste a picture snipped from the web."""
    page.context.grant_permissions(["clipboard-read", "clipboard-write"], origin=page.base.split("/estimator")[0])
    page.goto(page.base + "#/price_book?module=windows_doors")
    page.wait_for_selector("#prices")
    dismiss_tour(page)
    page.evaluate(PUT_ON_CLIPBOARD)
    # Ctrl+V on a labor item: click its picture area (it outlines), then paste
    row = "#prices tr[data-key=wd_labor_hr]"
    page.click(row + " .pic-controls", position={"x": 2, "y": 2})
    page.keyboard.press("Control+V")
    page.wait_for_selector(row + " img.pb-pic")
    assert page.locator(row + " [data-picture-remove]").count() == 1
    # 📋 Paste on a material item does the same without the keyboard
    row = "#prices tr[data-key=wd_crank_ea]"
    page.click(row + " [data-picture-paste]")
    page.wait_for_selector(row + " img.pb-pic")
    assert db.execute("SELECT COUNT(*) FROM item_pictures WHERE ref IN ('price:wd_labor_hr', 'price:wd_crank_ea')"
                      ).fetchone()[0] == 2


def test_E2E_item_pictures_your_style_photo_shows_in_the_list(page, db, tmp_path):
    png = tmp_path / "my-casement.png"
    png.write_bytes(RED_PNG)
    page.goto(page.base + "#/price_book?module=windows_doors")
    page.wait_for_selector("#pb-choice-pictures")
    dismiss_tour(page)
    card = "#pb-choice-pictures [data-choice='choice:windows_doors/openings/style/casement']"
    page.set_input_files(card + " input[type=file]", str(png))
    page.wait_for_selector(card + " :text('your picture')")
    page.goto(page.base + "#/quick?module=windows_doors")
    page.wait_for_selector("#q-openings")
    type_in(page, "#q-openings tr[data-row]:nth-child(1) [data-col=width]", "24")
    page.select_option("#q-openings tr[data-row]:nth-child(1) [data-col=style]", "casement")
    thumb = "#q-openings tr[data-row]:nth-child(1) img.choice-thumb"
    page.wait_for_function("s => { const i = document.querySelector(s); return i && i.complete && i.naturalWidth === 2; }",
                           arg=thumb)                                    # the 2 x 2 photo, not the drawing
