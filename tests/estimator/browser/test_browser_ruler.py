"""📐 The ruler, the boxes in the drawing viewer, and finding the drawings as part of reading the scales (2026-12-23, David).

    run_tests_estimator.bat browser -k ruler [--human]
"""
import os

import pytest
from PIL import Image

from e2e_helpers import CTX, _pdf, sign_in_as
from estimator import config
from estimator.drawing_model import sheet_names, store
from estimator.estimating import service

SHOT = os.environ.get("ESTIMATOR_SHOT", "")
TWO = "HORIZONTAL/VERTICAL = 20'/2'"
D2, G2 = [2.6, 12.6, 16.2, 22.4], [17, 12.6, 33, 22.4]


def add_sheet(db, est, tmp_path, no):
    from PIL import ImageDraw
    ps = store.upload(db, CTX, est, _pdf(tmp_path / f"p{no}.pdf", 1, no), confirm=True)["plan_set_id"]
    store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": no, "title": "STORM SEWER PROFILE", "discipline": "civil", "units": "paper_in", "width": 36, "height": 24,
                                                 "viewports": [{"key": "p", "bbox": [0.25, 0.25, 35.75, 23.75]}], "objects": []}]}, "fake")
    sid = db.execute("SELECT id FROM sheets WHERE plan_set_id = ?", (ps,)).fetchone()[0]
    pic = config.data_dir() / "pictures" / f"s{no}.png"
    pic.parent.mkdir(parents=True, exist_ok=True)
    im = Image.new("RGB", (1800, 1200), "white")
    d = ImageDraw.Draw(im)
    for i in range(13):                                    # a profile's grid: an inch apart
        d.line([(200 + i * 50, 650), (200 + i * 50, 1050)], fill="#bbb")
    for i in range(9):
        d.line([(200, 650 + i * 50), (800, 650 + i * 50)], fill="#bbb")
    im.save(pic)
    db.execute("UPDATE sheets SET image_path = ? WHERE id = ?", (str(pic), sid))
    db.commit()
    return sid


@pytest.fixture
def job(db, tmp_path):
    est = service.create_estimate(db, CTX, "School drainage")["id"]
    sid = add_sheet(db, est, tmp_path, "75")
    for name, box, scale in (("LINE D2", D2, TWO), ("LINE G2", G2, "HORIZONTAL/VERTICAL = 30'/3'")):
        v = store.add_viewport(db, CTX, sid, box, name, confirm=True)["viewport"]["id"]
        store.set_scale(db, CTX, v, scale_note=scale, confirm=True)
    store.set_scale(db, CTX, db.execute("SELECT id FROM viewports WHERE label IS NULL").fetchone()[0], scale_note="NTS", confirm=True)      # the rest: as reading the scales leaves it
    db.commit()
    return {"est": est, "sheet": sid}


def shot(page, name):
    if SHOT:
        page.wait_for_timeout(300)
        page.screenshot(path=f"{SHOT}/{name}.png")


def scales(db):
    return {r[0]: (float(r[1]), float(r[2]) if r[2] else None) for r in db.execute("SELECT label, scale_ratio, scale_ratio_v FROM viewports WHERE label IS NOT NULL AND scale_ratio IS NOT NULL")}


def grip(page, kind):
    b = page.locator(f".ruler-grip.{kind} .dot").bounding_box()
    return b["x"] + b["width"] / 2, b["y"] + b["height"] / 2


def drag(page, kind, dx, dy):
    x, y = grip(page, kind)
    page.mouse.move(x, y)
    page.mouse.down()
    page.mouse.move(x + dx / 2, y + dy / 2, steps=3)
    page.mouse.move(x + dx, y + dy, steps=3)
    page.mouse.up()


def size(page):
    p = page.locator("#ruler-panel")
    return float(p.get_attribute("data-h")), float(p.get_attribute("data-v"))


def view_drawing(page, job):
    page.goto(page.base + f"#/projects/{job['est']}/plans")
    page.click("#drawing-gallery .dg-card .dg-open")
    page.wait_for_selector("#drawing-viewer[data-ready^='s']")


def test_looking_at_a_drawing_shows_its_boxes_and_the_ruler(page, db, job):
    view_drawing(page, job)
    assert page.locator("#dv-stage .vp-box").count() == 2 and "LINE D2 · ↔ 1″ = 20′ · ↕ 1″ = 2′" in page.inner_text("#dv-stage .sheet-stage")
    assert page.locator(".ruler-svg").count() == 0
    page.click("#dv-boxes")
    assert not page.locator("#dv-stage .vp-box").first.is_visible()
    page.click("#dv-boxes")
    page.click("#dv-ruler")
    page.wait_for_selector("#ruler-panel")
    assert page.inner_text("#ruler-view") == "LINE D2" and size(page) == (100, 5)          # round numbers to start with
    shot(page, "ruler_dv")
    before, at = size(page), grip(page, "move")
    drag(page, "move", 30, 20)
    assert size(page) == before and abs(grip(page, "move")[0] - at[0] - 30) < 2                                     # moved, still as long
    inch = page.locator("#dv-stage .sheet-stage").bounding_box()["width"] / 36
    drag(page, "h", inch, 0)
    assert abs(size(page)[0] - 120) < 1                                                                             # an inch more is 20 feet
    drag(page, "v", 0, -inch)
    assert abs(size(page)[1] - before[1] - 2) < 0.1                                                                 # and 2 feet up
    page.click("#ruler-next")
    assert page.inner_text("#ruler-view") == "LINE G2" and "1″ = 30′" in page.inner_text("#ruler-scale")             # its own scale, by itself
    shot(page, "ruler_next")
    page.click("#dv-fit")
    drag(page, "move", -16 * inch, 0)
    assert page.inner_text("#ruler-view") == "LINE D2"                                                              # dragged into the other box
    page.keyboard.press("ArrowRight")                                                                               # a nudge, not the next drawing
    assert page.locator("#ruler-panel").count() == 1
    page.click("#dv-close")
    view_drawing(page, job)
    assert page.locator("#ruler-panel").count() == 1 and page.inner_text("#dv-ruler").endswith("on")                # still on
    page.click("#dv-ruler")
    assert page.locator("#ruler-panel").count() == 0


def test_typing_what_an_arm_really_is_corrects_that_drawing_only(page, db, job):
    view_drawing(page, job)
    page.click("#dv-ruler")
    page.click("#ruler-fix")
    assert "type what it really is" in page.inner_text("#ruler-ask")
    h, v = size(page)
    page.fill("#ruler-h", f"{h * 2}'")
    page.click("#ruler-fix")
    page.wait_for_selector("#ruler-yes")
    q = page.inner_text("#ruler-question")
    assert "LINE D2 on sheet 75" in q and "40 ft across" in q and "2 ft up and down" in q and "other drawings keep their own scale" in q
    page.click("#ruler-no")
    assert scales(db)["LINE D2"] == (240, 24) and page.input_value("#ruler-h") == f"{h:g}′"
    page.fill("#ruler-h", f"{h * 2}'")
    page.fill("#ruler-v", f"{v * 2}'")
    page.keyboard.press("Enter")
    page.click("#ruler-yes")
    page.wait_for_function("() => document.querySelector('#dv-stage .vp-box').innerText.includes('40′')")
    got = scales(db)
    assert abs(got["LINE D2"][0] - 480) < 1 and abs(got["LINE D2"][1] - 48) < 0.2 and got["LINE G2"] == (360, 36)
    page.fill("#ruler-note", "20'/2'")                                                                              # or as it's printed
    page.click("#ruler-fix")
    page.click("#ruler-yes")
    page.wait_for_function("() => document.querySelector('#ruler-scale').textContent.includes('1″ = 20′')")
    assert scales(db)["LINE D2"] == (240, 24)


def test_on_measure_it_zooms_and_turns_with_the_sheet(page, db, job):
    page.goto(page.base + f"#/takeoffs/{job['est']}?sheet={job['sheet']}")
    page.wait_for_selector("#bp-ruler")
    if page.locator("#tour-skip").count():
        page.click("#tour-skip")
    page.click("#bp-ruler")
    page.wait_for_selector("#ruler-panel")
    page.locator("#bp-viewer").scroll_into_view_if_needed()
    was = size(page)
    page.click("#ruler-next")
    page.click("#ruler-next")
    shot(page, "ruler_measure")
    assert page.inner_text("#ruler-view") == "LINE D2" and size(page) == was                                        # zoomed in: the same feet
    z = page.evaluate("() => RV.viewer.z")
    drag(page, "h", z, 0)
    assert abs(size(page)[0] - was[0] - 20) < 1
    page.click("#bp-rotate")
    a, b = grip(page, "move"), grip(page, "h")
    assert abs(a[0] - b[0]) < 3 and b[1] > a[1]                                                                     # it turned with the sheet
    h = size(page)[0]
    drag(page, "h", 0, z)
    assert abs(size(page)[0] - h - 20) < 1
    page.click("#bp-rotate"), page.click("#bp-rotate"), page.click("#bp-rotate")
    page.fill("#ruler-v", f"{size(page)[1] * 1.5}'")
    page.click("#ruler-fix")
    page.click("#ruler-yes")
    page.wait_for_function("() => document.querySelector('#ruler-scale')?.textContent.includes('↕ 1″ = 3′')")
    assert abs(scales(db)["LINE D2"][1] - 36) < 0.2 and abs(size(page)[0] - h - 20) < 1.5                           # it stays where it was


def test_a_sheet_with_no_scale_and_the_sheets_own_page(page, db, job, tmp_path):
    sid = add_sheet(db, job["est"], tmp_path, "76")
    page.goto(page.base + f"#/sheets/{sid}")
    page.click("#sheet-ruler")
    page.wait_for_selector("#ruler-panel")
    assert page.inner_text("#ruler-view") == "The whole sheet" and "No scale yet" in page.inner_text("#ruler-scale") and page.input_value("#ruler-h").endswith("″")
    inches = size(page)[0]
    page.fill("#ruler-h", f"{inches * 30}'")
    page.click("#ruler-fix")
    page.wait_for_selector("#ruler-yes")
    assert "every drawing on this sheet" in page.inner_text("#ruler-question") and "both" not in page.inner_text("#ruler-question")
    page.click("#ruler-yes")
    page.wait_for_function("() => document.querySelector('#ruler-scale')?.textContent.includes('1″ = 30′')")
    assert abs(float(db.execute("SELECT scale_ratio FROM viewports WHERE sheet_id = ?", (sid,)).fetchone()[0]) - 360) < 0.5


def test_who_only_looks_can_check_but_not_change(page, job):
    with sign_in_as(page, "field"):
        page.goto(page.base + f"#/sheets/{job['sheet']}")
        page.click("#sheet-ruler")
        page.wait_for_selector("#ruler-panel")
        assert page.locator("#ruler-fix").count() == 0 and page.evaluate("() => document.querySelector('#ruler-h').readOnly")


def test_on_a_phone(phone, db, job):
    view_drawing(phone, job)
    phone.click("#dv-ruler")
    phone.wait_for_selector("#ruler-panel")
    shot(phone, "ruler_phone")
    box, card = phone.locator("#dv-stage").bounding_box(), phone.locator("#ruler-panel").bounding_box()
    assert not phone.locator("#ruler-fix").is_visible() and grip(phone, "move")[1] < card["y"]              # the card is folded, the ruler in sight
    phone.click("#ruler-more")
    assert phone.locator("#ruler-fix").is_visible()
    assert card["x"] >= box["x"] - 1 and card["x"] + card["width"] <= box["x"] + box["width"] + 1


def test_finding_the_drawings_is_part_of_reading_the_scales(page, db, job, tmp_path, monkeypatch):
    plan, notes = add_sheet(db, job["est"], tmp_path, "A1"), add_sheet(db, job["est"], tmp_path, "A2")
    found = {plan: [{"title": "FLOOR PLAN", "kind": "plan", "bbox": [1, 1, 20, 15], "scale": "1/4\" = 1'-0\"", "is_drawing": True}, {"title": "PHOTO", "kind": "detail", "bbox": [21, 1, 30, 9], "scale": None, "is_drawing": True}],
             notes: [{"title": "NOTES", "kind": "notes", "bbox": [1, 1, 30, 9], "scale": None, "is_drawing": False}]}

    def read(conn, ctx, sid, ai=False):
        return {"sheet_id": sid, "views": [], "sure": False, "how": "ai", **({"ai_views": found[sid], "drawings": sum(v["is_drawing"] for v in found[sid])} if ai else {})}
    monkeypatch.setattr(sheet_names, "read_scales", read)
    page.goto(page.base + f"#/projects/{job['est']}?go=plans")
    page.wait_for_selector("#plan-read-scales")
    assert page.locator("#plan-find-views-all").count() == 0
    page.click("#plan-read-scales")                                                                                # one button, one run
    page.wait_for_selector("#scales-apply")
    assert "scales=1" not in page.url
    said = {t.split("_")[1][:2]: t for t in page.locator("#scales-list tr[data-sheet]").all_inner_texts()}
    assert "FLOOR PLAN: 1/4" in said["A1"] and "gets a box to calibrate" in said["A1"] and "not to scale" in said["A2"]
    boxes = page.locator("#scales-list tbody input[type=checkbox]")
    assert [page.locator(f"#scales-list tr[data-sheet='{s}'] input").is_checked() for s in (plan, notes)] == [False, True] and boxes.count() == 3      # sheet 75 too: approved before
    page.locator(f"#scales-list tr[data-sheet='{plan}'] input").check()
    assert page.inner_text("#scales-apply") == "✅ Approve all 2"
    page.click("#scales-apply")
    page.wait_for_function("() => document.querySelector('#scales-title').textContent === '2 of 3 sheets approved · 1 to set with the ruler'")       # its photo has no scale printed
    assert "PHOTO: ⚠ no scale yet" in page.inner_text(f"#scales-list tr[data-sheet='{plan}']") and "set it with the ruler" in page.inner_text(f"#scales-list tr[data-sheet='{plan}']")
    assert "nothing to measure" in page.inner_text(f"#scales-list tr[data-sheet='{notes}']")
    got = [tuple(r) for r in db.execute("SELECT label, scale_ratio, is_nts FROM viewports WHERE sheet_id = ? ORDER BY id", (plan,))]
    assert got == [(None, None, 1), ("FLOOR PLAN", "48", 0), ("PHOTO", None, 0)]
    assert db.execute("SELECT is_nts FROM viewports WHERE sheet_id = ?", (notes,)).fetchone()[0] == 1


# ---------------------------------------------------------------- approving right there (2026-12-23, David: "I see the ruler and confirm the scale
# is correct, how do I approve right there ... no views show up in the drawings?")
A1, A2 = [2.6, 1, 12, 11], [13, 1, 24, 11]


def reader(monkeypatch, views):
    from estimator.plan_engine import scale_text
    read = []
    monkeypatch.setattr(scale_text, "read_pdf", lambda p, n: read.append(str(p)) or {"how": "picture", "views": [dict(v) for v in views]})
    return read


def open_sheet(page, est, sid):
    page.goto(page.base + f"#/projects/{est}/plans")
    page.wait_for_selector(f"#drawing-gallery .dg-card[data-drawing-key=s{sid}]")
    page.locator(f"#drawing-gallery .dg-card[data-drawing-key=s{sid}] .dg-open, #drawing-gallery button.dg-card[data-drawing-key=s{sid}]").first.click()      # who only looks: the whole card
    page.wait_for_selector(f"#drawing-viewer[data-ready=s{sid}]")


def test_read_check_and_approve_without_leaving_the_drawing(page, db, job, tmp_path, monkeypatch):
    sid, other = add_sheet(db, job["est"], tmp_path, "64"), add_sheet(db, job["est"], tmp_path, "65")
    reader(monkeypatch, [{"title": "LINE A1", "bbox": A1, "scale": TWO, "sure": True}, {"title": "LINE A2", "bbox": A2, "scale": TWO, "sure": True}])
    open_sheet(page, job["est"], sid)
    page.click("#dv-ruler")
    assert "No scale on this sheet yet" in page.inner_text("#dv-scale") and "not feet" in page.inner_text("#ruler-scale") and page.locator("#dv-stage .vp-box").count() == 0
    page.click("#dv-read")
    page.wait_for_selector("#dv-approve")
    assert page.locator("#dv-stage .vp-box.proposed").count() == 2 and "not approved yet" in page.inner_text("#dv-stage .sheet-stage")
    assert page.inner_text("#ruler-view") == "LINE A1" and page.input_value("#ruler-h").endswith("′") and "not approved yet" in page.inner_text("#ruler-scale")     # in feet already
    assert db.execute("SELECT COUNT(*) FROM viewports WHERE sheet_id = ?", (sid,)).fetchone()[0] == 1                       # nothing saved so far
    shot(page, "approve_found")
    page.click("#dv-approve")
    page.wait_for_selector("#dv-next-scale")
    assert "Scale approved on 2 drawings" in page.inner_text("#dv-scale") and page.locator("#dv-stage .vp-box:not(.proposed):not(.unscaled)").count() == 2
    assert scales(db)["LINE A1"] == scales(db)["LINE A2"] == (240, 24)
    shot(page, "approve_done")
    page.click("#dv-next-scale")
    page.wait_for_selector(f"#drawing-viewer[data-ready=s{other}]")
    assert page.locator("#dv-read").is_visible()


def test_what_the_list_found_is_there_when_the_drawing_is_opened(page, db, job, tmp_path, monkeypatch):
    sid = add_sheet(db, job["est"], tmp_path, "64")
    read = reader(monkeypatch, [{"title": None, "bbox": [0.2, 0.2, 33, 23], "scale": "1\" = 30'", "sure": True}])
    page.goto(page.base + f"#/projects/{job['est']}/plans")
    page.click("#scales-start")
    page.wait_for_selector("#scales-apply")
    page.click(f"#scales-list tr[data-sheet='{sid}'] button")                         # 🔍
    page.wait_for_selector("#dv-approve")
    assert "1\" = 30'" in page.inner_text("#dv-stage .vp-box") and len(read) == 1
    page.click("#dv-approve")
    page.wait_for_function("() => document.querySelector('#dv-scale').innerText.includes('Scale approved')")
    assert page.locator("#dv-stage .vp-box").count() == 1                              # one scale for the whole sheet shows too
    page.click("#dv-close")
    row = page.locator(f"#scales-list tr[data-sheet='{sid}']")
    assert "approved" in row.inner_text() and row.locator("input").is_disabled() and page.locator("#scales-apply").count() == 0
    assert float(db.execute("SELECT scale_ratio FROM viewports WHERE sheet_id = ?", (sid,)).fetchone()[0]) == 360


def test_correcting_one_of_them_approves_the_rest(page, db, job, tmp_path, monkeypatch):
    sid = add_sheet(db, job["est"], tmp_path, "64")
    reader(monkeypatch, [{"title": "LINE A1", "bbox": A1, "scale": TWO, "sure": True}, {"title": "LINE A2", "bbox": A2, "scale": TWO, "sure": False, "why": "please look"}])
    page.goto(page.base + f"#/projects/{job['est']}/plans")
    page.evaluate("() => localStorage.setItem('est_ai_scales', '0')")
    open_sheet(page, job["est"], sid)
    page.click("#dv-ruler")
    page.click("#dv-read")
    page.wait_for_selector("#dv-approve")
    assert "LINE A2: please look" in page.inner_text("#dv-scale") and "right, approve" in page.inner_text("#dv-approve")
    page.click("#ruler-next")
    assert page.inner_text("#ruler-view") == "LINE A2" and page.inner_text("#ruler-fix") == "Approve, then correct…"
    h, v = size(page)
    page.fill("#ruler-h", f"{h * 1.5}'")
    page.fill("#ruler-v", f"{v * 1.5}'")
    page.click("#ruler-fix")
    page.wait_for_selector("#ruler-yes")
    assert "LINE A2 on sheet 64" in page.inner_text("#ruler-question") and "30 ft across" in page.inner_text("#ruler-question")
    page.click("#ruler-yes")
    page.wait_for_function("() => document.querySelector('#ruler-scale').textContent.includes('30')")
    got = scales(db)
    assert got["LINE A1"] == (240, 24) and abs(got["LINE A2"][0] - 360) < 1 and abs(got["LINE A2"][1] - 36) < 0.2


def test_who_only_looks_isnt_asked_to_approve(page, db, job, tmp_path):
    sid = add_sheet(db, job["est"], tmp_path, "64")
    with sign_in_as(page, "field"):
        open_sheet(page, job["est"], sid)
        assert "No scale on this sheet yet" in page.inner_text("#dv-scale") and page.locator("#dv-scale button").count() == 0


def test_a_wrong_scale_for_the_whole_sheet_can_be_read_again(page, db, job, tmp_path, monkeypatch):
    """David's sheet 86: 20'/10' was saved for the whole sheet, so reading the scales skipped it."""
    sid = add_sheet(db, job["est"], tmp_path, "86")
    vid = db.execute("SELECT id FROM viewports WHERE sheet_id = ?", (sid,)).fetchone()[0]
    store.set_scale(db, CTX, vid, scale_note="HORIZONTAL/VERTICAL = 20'/10'", confirm=True)
    db.commit()
    reader(monkeypatch, [{"title": "LINE G1", "bbox": A1, "scale": TWO, "sure": True}, {"title": "LINE G2.1", "bbox": A2, "scale": "HORIZONTAL/VERTICAL = 30'/3'", "sure": True, "fixed": True, "why": "the plan prints 20'/2'"}])
    open_sheet(page, job["est"], sid)
    assert "↕ 1″ = 10′" in page.inner_text("#dv-scale") and page.locator("#dv-stage .vp-box").count() == 1
    page.click("#dv-again")
    page.wait_for_selector("#dv-approve")
    assert "takes the place" in page.inner_text("#dv-scale") and "LINE G2.1: the plan prints" in page.inner_text("#dv-scale")
    assert float(db.execute("SELECT scale_ratio_v FROM viewports WHERE id = ?", (vid,)).fetchone()[0]) == 120             # still as it was
    page.click("#dv-approve")
    page.wait_for_function("() => document.querySelector('#dv-scale').innerText.includes('approved on 2 drawings')")
    assert scales(db)["LINE G1"] == (240, 24) and scales(db)["LINE G2.1"] == (360, 36)
    assert tuple(db.execute("SELECT scale_ratio, is_nts FROM viewports WHERE id = ?", (vid,)).fetchone()) == (None, 1)
    assert page.locator("#dv-again").count() == 0                                      # its boxes are corrected one by one, with the ruler
    with pytest.raises(Exception, match="has a scale already"):
        sheet_names.use_scales(db, CTX, sid, [{"title": "X", "bbox": A1, "scale": TWO}], confirm=True, replace_whole=True)


# ---------------------------------------------------------------- the list of what was read (2026-12-23, David: "approve them all or one by one
# without opening the view ... when I close the view I ... loose the read scale listings, I have had to read the scales 3 times")
def listed(page, est, n, hash_="/plans"):
    page.goto(page.base + f"#/projects/{est}{hash_}")
    page.wait_for_selector("#scales-start")
    page.click("#scales-start")
    # every sheet is listed, sheet 75 with its scales from before too
    page.wait_for_function(f"() => document.querySelectorAll('#scales-list tr[data-sheet]').length === {n + 1} && document.querySelector('#scales-cancel')")


def test_approve_one_by_one_or_all_of_them_in_the_list(page, db, job, tmp_path, monkeypatch):
    ids = [add_sheet(db, job["est"], tmp_path, str(n)) for n in (64, 65, 66, 67)]
    reader(monkeypatch, [{"title": "LINE A", "bbox": A1, "scale": TWO, "sure": True}])
    real = sheet_names.use_scales
    monkeypatch.setattr(sheet_names, "use_scales", lambda conn, ctx, sid, *a, **k: (_ for _ in ()).throw(sheet_names.InvalidInput("no room for it")) if sid == ids[3] else real(conn, ctx, sid, *a, **k))
    listed(page, job["est"], 4)
    assert page.inner_text("#scales-apply") == "✅ Approve all 4"
    assert [int(x) for x in page.eval_on_selector_all("#scales-list tr[data-sheet]", "a => a.map(x => x.dataset.sheet)")] == ids + [job["sheet"]]      # in order
    shot(page, "list")
    page.click(f"[data-approve='{ids[0]}']")
    page.wait_for_selector(f"#scales-list tr.scales-done[data-sheet='{ids[0]}']")
    set_ = lambda: {r[0] for r in db.execute("SELECT sheet_id FROM viewports WHERE scale_ratio = '240'")} & set(ids)      # noqa: E731
    assert set_() == {ids[0]} and page.inner_text("#scales-apply") == "✅ Approve all 3" and page.locator("#drawing-viewer").count() == 0
    page.uncheck(f"#scales-list tr[data-sheet='{ids[1]}'] input")
    assert page.inner_text("#scales-apply") == "✅ Approve the 2 ticked"
    page.click("#scales-apply")
    page.wait_for_function("() => document.querySelector('#scales-title').textContent.startsWith('3 of 5 sheets approved')")
    page.wait_for_function("() => document.querySelector('#scales-list').innerText.includes('no room for it')")               # why one wasn't, on its own line
    assert set_() == {ids[0], ids[2]}
    assert all("400" in p for p in page.problems) and page.problems
    page.problems.clear()
    page.check("#scales-every")
    assert page.inner_text("#scales-apply") == "✅ Approve all 2"


@pytest.mark.parametrize("where", ["/plans", ""])
def test_the_list_is_never_lost_and_nothing_is_read_twice(page, db, job, tmp_path, monkeypatch, where):
    ids = [add_sheet(db, job["est"], tmp_path, str(n)) for n in range(60, 74)]
    read = reader(monkeypatch, [{"title": "LINE A", "bbox": A1, "scale": TWO, "sure": True}])
    listed(page, job["est"], 14, where)
    line = f"#scales-list tr[data-sheet='{ids[11]}']"
    shows = lambda: page.locator(line).evaluate("e => { const b = e.getBoundingClientRect(); return b.top >= 0 && b.bottom <= innerHeight; }")      # noqa: E731
    for leave in ("close", "esc", "back"):
        page.click(line + " button[title='Look at this sheet']")
        page.wait_for_selector("#dv-approve")
        page.click("#dv-close") if leave == "close" else page.keyboard.press("Escape") if leave == "esc" else page.go_back()
        page.wait_for_selector("#drawing-viewer", state="detached")
        page.wait_for_timeout(300)
        assert page.locator("#scales-list tr[data-sheet]").count() == 15 and shows(), leave
    page.click(line + " button[title='Look at this sheet']")
    page.wait_for_selector("#dv-approve")
    page.click("#dv-approve")
    page.wait_for_function("() => document.querySelector('#dv-scale').innerText.includes('Scale approved')")
    page.click("#dv-close")
    page.wait_for_timeout(800)
    assert "approved" in page.inner_text(line) and shows()                                      # on the project's page the list used to go here
    page.evaluate("() => route()")                                                                # the page drawn again
    page.wait_for_selector(line)
    page.click(line.replace(str(ids[11]), str(ids[8])) + " button[title='Look at this sheet']")
    page.wait_for_selector("#dv-approve")
    page.click("#dv-scales")                                                                      # off to the sheet's own page, and back
    page.wait_for_selector("#viewports")
    page.goto(page.base + f"#/projects/{job['est']}/plans")
    page.wait_for_selector(line)
    page.reload()                                                                                 # even the browser started again
    page.wait_for_selector(line)
    assert page.inner_text("#scales-title") == "2 of 15 sheets approved · 13 ready to approve" and page.inner_text("#scales-apply") == "✅ Approve all 13"
    page.click("#scales-cancel")
    page.reload()
    page.wait_for_selector("#scales-start")
    page.wait_for_timeout(400)
    assert page.locator("#scales-box").count() == 0                                               # closed stays closed
    page.click("#scales-start")
    page.wait_for_selector(line)
    page.wait_for_timeout(400)
    assert len(read) == 14 and page.locator("#scales-list tr[data-sheet]").count() == 15          # and opens again without reading


def test_the_reading_goes_on_while_the_person_is_elsewhere(page, db, job, tmp_path, monkeypatch):
    import time
    from estimator.plan_engine import scale_text
    [add_sheet(db, job["est"], tmp_path, str(n)) for n in range(60, 66)]
    read = []
    monkeypatch.setattr(scale_text, "read_pdf", lambda p, n: (time.sleep(.5), read.append(p), {"how": "picture", "views": [{"title": "LINE A", "bbox": A1, "scale": TWO, "sure": True}]})[2])
    page.goto(page.base + f"#/projects/{job['est']}/plans")
    page.click("#scales-start")
    page.wait_for_selector("#scales-list tr[data-sheet]")
    page.evaluate("() => { location.hash = '#/jobs'; }")
    page.wait_for_selector("#scales-box", state="detached")
    page.wait_for_timeout(700)
    page.goto(page.base + f"#/projects/{job['est']}/plans")
    page.wait_for_function("() => document.querySelectorAll('#scales-list tr[data-sheet]').length === 7 && document.querySelector('#scales-apply')")
    assert len(read) == 6


def test_on_a_phone_the_approve_buttons_are_in_sight(page, db, job, tmp_path, monkeypatch):
    for n in range(60, 72):
        add_sheet(db, job["est"], tmp_path, str(n))
    reader(monkeypatch, [{"title": "LINE A PROFILE", "bbox": A1, "scale": TWO, "sure": True}, {"title": "LINE B PROFILE", "bbox": A2, "scale": TWO, "sure": False, "why": "the plan prints 20'/10'"}])
    page.set_viewport_size({"width": 390, "height": 800})
    page.goto(page.base + f"#/projects/{job['est']}/plans")
    page.evaluate("() => localStorage.setItem('est_ai_scales', '0')")
    listed(page, job["est"], 12)
    assert page.inner_text("#scales-apply") == "✅ Tick the ones to approve" and page.is_disabled("#scales-apply")
    page.locator("#scales-list tr[data-sheet]").nth(6).evaluate("e => e.scrollIntoView({ block: 'center' })")
    shot(page, "list_phone")
    b, top = page.locator("[data-approve]").nth(6).bounding_box(), page.locator("#scales-apply").bounding_box()
    assert b["x"] >= 0 and b["x"] + b["width"] <= 390 and 0 < top["y"] < b["y"]            # the buttons over the list stay in sight too


def test_from_any_drawing_back_to_the_list(page, db, job, tmp_path, monkeypatch):
    ids = [add_sheet(db, job["est"], tmp_path, str(n)) for n in range(60, 74)]
    reader(monkeypatch, [{"title": "LINE A", "bbox": A1, "scale": TWO, "sure": True}])
    open_sheet(page, job["est"], ids[0])
    assert not page.locator("#dv-list").is_visible()                                              # no list yet
    page.keyboard.press("Escape")
    listed(page, job["est"], 14)
    open_sheet(page, job["est"], ids[12])                                                         # its picture, under the list
    page.click("#dv-list")
    page.wait_for_selector(f"#scales-list tr.just-seen[data-sheet='{ids[12]}']")
    page.goto(page.base + f"#/projects/{job['est']}?go=plans")
    page.wait_for_selector("#drawings-all")


def test_every_sheet_is_on_the_list_with_its_scale(page, db, job, tmp_path, monkeypatch):
    """David: "It should list all the files completely with whether it needs scale approving and if it's approved, what the scale is"."""
    new, whole = add_sheet(db, job["est"], tmp_path, "64"), add_sheet(db, job["est"], tmp_path, "86")
    store.set_scale(db, CTX, db.execute("SELECT id FROM viewports WHERE sheet_id = ?", (whole,)).fetchone()[0], scale_note="HORIZONTAL/VERTICAL = 20'/10'", confirm=True)
    db.commit()
    read = reader(monkeypatch, [{"title": "LINE G1", "bbox": A1, "scale": TWO, "sure": True}, {"title": "LINE G2.1", "bbox": A2, "scale": "HORIZONTAL/VERTICAL = 30'/3'", "sure": True}])
    listed(page, job["est"], 2)
    line = lambda s: page.locator(f"#scales-list tr[data-sheet='{s}']")      # noqa: E731
    assert page.inner_text("#scales-title") == "2 of 3 sheets approved · 1 ready to approve" and len(read) == 1            # approved ones aren't read
    old = line(job["sheet"]).inner_text()
    assert "LINE D2: ↔ 1″ = 20′ · ↕ 1″ = 2′" in old and "LINE G2: ↔ 1″ = 30′ · ↕ 1″ = 3′" in old and "✅ approved" in old and "Rest of the sheet" not in old
    assert "↔ 1″ = 20′ · ↕ 1″ = 10′" in line(whole).inner_text() and "Needs approving" in line(new).inner_text() and "LINE G1" in line(new).inner_text()
    assert line(job["sheet"]).locator("[data-again]").count() == 0
    shot(page, "list_all")
    page.click(f"[data-again='{whole}']")                                    # one scale for all of it: do its drawings have their own?
    page.wait_for_selector(f"[data-approve='{whole}']")
    assert "Read now:" in line(whole).inner_text() and "30'/3'" in line(whole).inner_text() and not line(whole).locator("input").is_checked()
    assert db.execute("SELECT COUNT(*) FROM viewports WHERE sheet_id = ?", (whole,)).fetchone()[0] == 1
    page.uncheck("#scales-every")
    page.check("#scales-every")
    assert not line(whole).locator("input").is_checked()                                  # replacing an approved scale is never part of "all"
    shot(page, "list_again")
    page.click(f"[data-approve='{whole}']")
    page.wait_for_function(f"() => document.querySelector(\"#scales-list tr[data-sheet='{whole}']\").innerText.includes('LINE G2.1: ↔ 1″ = 30′ · ↕ 1″ = 3′')")
    assert scales(db)["LINE G2.1"] == (360, 36) and "Read now" not in line(whole).inner_text()
    page.click(f"[data-approve='{new}']")
    page.wait_for_function("() => document.querySelector('#scales-title').textContent === '✅ All 3 sheets approved'")
    assert "LINE G1: ↔ 1″ = 20′ · ↕ 1″ = 2′" in line(new).inner_text()                  # and says what it was approved at
    page.reload()
    page.wait_for_selector("#scales-list tr.scales-done")
    assert page.locator("#scales-list tr.scales-done").count() == 3                       # still all there when they're all done
