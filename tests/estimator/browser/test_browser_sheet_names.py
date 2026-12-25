"""Naming drawings (2026-12-23, David: "the file naming after upload is always page1 ... Also provide a way to manually rename by click
and type the file name").

    run_tests_estimator.bat browser -k sheet_names [--human]
"""
import os

import pytest

from e2e_helpers import CTX, _pdf, sign_in_as
from estimator.drawing_model import store
from estimator.estimating import service
from estimator.plan_engine import corner
from estimator.takeoff import llm_takeoff

SHOT = os.environ.get("ESTIMATOR_SHOT", "")                # a picture of the list, to look at
NAMES = {1: ("114", "WATER PLAN 5 OF 6", True), 2: ("62", "STORM SEWER PLAN", True), 3: (None, "GENERAL NOTES", False)}


@pytest.fixture
def job(db, tmp_path, monkeypatch):
    est = service.create_estimate(db, CTX, "School drainage")["id"]
    for n in NAMES:
        ps = store.upload(db, CTX, est, _pdf(tmp_path / f"Vol 6 p{n}.pdf", 1, str(n)), confirm=True)["plan_set_id"]
        store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": None, "title": None, "discipline": "other", "units": "paper_in",
                                                     "width": 36, "height": 24, "viewports": [], "objects": []}]}, "fake")
    db.commit()
    ids = [r[0] for r in db.execute("SELECT id FROM sheets ORDER BY id")]

    def read(path, page_no):
        n = next(k for k in NAMES if f"p{k}" in str(path).rsplit("Vol", 1)[-1])
        no, title, sure = NAMES[n]
        return corner.Name(no, title, sure, True, 179, [] if sure else ["no sheet number was found"])
    monkeypatch.setattr(corner, "read_pdf", read)
    monkeypatch.setattr("estimator.plan_engine.titleblock.read", lambda p: None)      # like his: nothing in the PDF's own text
    monkeypatch.setattr(llm_takeoff, "_call", lambda *a, **k: pytest.fail("the AI wasn't asked"))
    return {"est": est, "ids": ids}


def names(page):
    return page.eval_on_selector_all("#drawing-gallery .dg-card .dg-name > span:first-child", "a => a.map(x => x.textContent)")


def expected(page, status):
    """The errors this test makes itself; any other still fails it."""
    assert page.problems and all(status in p for p in page.problems), page.problems
    page.problems.clear()


def open_plans(page, est):
    page.goto(page.base + f"#/projects/{est}/plans")
    page.wait_for_selector("#drawing-gallery .dg-card")


def test_read_check_and_rename_them_all(page, db, job):
    open_plans(page, job["est"])
    assert names(page) == ["Page 1"] * 3
    page.click("#names-start")
    page.wait_for_selector("#names-apply")
    assert page.inner_text("#names-title").startswith("2 of 3 read for sure")
    row = page.locator("#names-list tr[data-sheet]")
    assert [row.nth(i).locator("input[type=checkbox]").is_checked() for i in range(3)] == [True, True, False]
    assert "no sheet number" in row.nth(2).inner_text() and names(page) == ["Page 1"] * 3          # nothing renamed yet
    assert "uses AI credits" in page.inner_text("#names-ai")
    row.nth(2).locator(".rn-no").fill("3")                                                      # corrected by hand: ticks itself
    assert page.inner_text("#names-apply") == "🏷 Rename the 3 ticked"
    page.click("#names-apply")
    page.wait_for_function("() => document.querySelectorAll('#drawing-gallery .dg-card').length === 3 && !document.querySelector('#names-box')"
                           " && !document.querySelector('#drawing-gallery').innerText.includes('Page 1')")
    assert sorted(names(page)) == ["GENERAL NOTES_3", "STORM SEWER PLAN_62", "WATER PLAN 5 OF 6_114"]
    assert names(page).index("STORM SEWER PLAN_62") < names(page).index("WATER PLAN 5 OF 6_114")            # in sheet order
    assert [tuple(r) for r in db.execute("SELECT sheet_no, discipline FROM sheets ORDER BY id")][:2] == [("114", "civil"), ("62", "civil")]
    page.click("#names-start")
    page.wait_for_selector("#names-none")
    page.goto(page.base + f"#/projects/{job['est']}")                                          # the files are called by their sheets too
    page.wait_for_function("() => [...document.querySelectorAll('[data-plan-open]')].some(b => b.textContent.includes('WATER PLAN 5 OF 6_114'))")


def test_click_the_name_and_type(page, db, job):
    open_plans(page, job["est"])
    btn = page.locator(f"[data-rename='{job['ids'][1]}']")
    btn.click()
    page.locator(".rn .rn-title").fill("Nope")
    page.keyboard.press("Escape")
    assert page.locator(".rn").count() == 0 and names(page) == ["Page 1"] * 3
    btn.click()
    page.keyboard.type("DRAINAGE PLAN")
    page.locator(".rn .rn-no").fill("C-7")
    page.keyboard.press("Enter")
    page.wait_for_function("() => document.querySelector('#drawing-gallery').innerText.includes('DRAINAGE PLAN_C-7')")
    assert tuple(db.execute("SELECT sheet_no, title FROM sheets WHERE id = ?", (job["ids"][1],)).fetchone()) == ("C-7", "DRAINAGE PLAN")
    assert page.locator("#drawing-viewer").count() == 0                                         # a rename doesn't open the drawing


def test_rename_while_looking_at_it(page, db, job):
    open_plans(page, job["est"])
    page.locator("#drawing-gallery .dg-open").first.click()
    page.wait_for_selector("#dv-rename:visible")
    page.click("#dv-rename")
    page.locator("#drawing-viewer .rn-title").fill("SITE PLAN")
    page.keyboard.press("ArrowRight")                                                           # moves in the text, not to the next drawing
    page.locator("#drawing-viewer .rn-no").fill("9")
    page.keyboard.press("Enter")
    page.wait_for_function("() => (document.querySelector('#dv-title') || {}).textContent === 'SITE PLAN_9'")
    assert db.execute("SELECT COUNT(*) FROM sheets WHERE title = 'SITE PLAN' AND sheet_no = '9'").fetchone()[0] == 1


def test_the_same_number_twice_is_not_ticked(page, job, monkeypatch):
    monkeypatch.setattr(corner, "read_pdf", lambda p, n: corner.Name("5", "SITE PLAN", True, True))
    open_plans(page, job["est"])
    page.click("#names-start")
    page.wait_for_selector("#names-apply")
    assert page.locator("#names-list input:checked").count() == 0 and page.is_disabled("#names-apply")
    assert "more than one sheet: 5" in page.inner_text("#names-dup-note")
    row = page.locator("#names-list tr[data-sheet]")
    assert "number 5 is also on" in row.nth(0).inner_text() and "Vol 6 p2.pdf" in row.nth(0).inner_text()
    row.nth(0).locator(".rn-no").fill("4")                                                      # put right: that one's warning goes
    assert "checked by you" in row.nth(0).inner_text() and "number 5 is also on" in row.nth(1).inner_text()
    row.nth(1).locator("input[type=checkbox]").check()                                          # ticking doesn't silence a real duplicate
    assert "number 5 is also on" in row.nth(1).inner_text()
    page.click("#names-apply")
    page.wait_for_selector("#names-dup-yes")
    page.click("#names-dup-back")
    row.nth(2).locator(".rn-no").fill("6")
    assert page.locator("#names-dup-note").count() == 0
    page.click("#names-apply")
    page.wait_for_selector("#names-box", state="detached")
    assert page.locator("#same-number").count() == 0


def test_someone_who_only_looks_cant_rename(page, job):
    with sign_in_as(page, "field"):
        page.goto(page.base + f"#/projects/{job['est']}/plans")
        page.wait_for_selector("#drawing-gallery .dg-card")
        assert page.locator("#names-start").count() == 0 and page.locator("[data-rename]").count() == 0


def test_on_a_phone(phone, db, job):
    open_plans(phone, job["est"])
    phone.locator("[data-rename]").first.tap()
    assert phone.evaluate("() => document.documentElement.scrollWidth <= innerWidth")
    phone.locator(".rn .rn-title").fill("ROOF PLAN")
    phone.locator(".rn button[type=submit]").tap()
    phone.wait_for_function("() => document.querySelector('#drawing-gallery').innerText.includes('ROOF PLAN')")


def test_from_the_projects_own_page(page, job):
    page.goto(page.base + f"#/projects/{job['est']}")
    page.click("#names-start")
    page.wait_for_selector("#names-apply")
    page.click("#names-apply")
    page.wait_for_function("() => document.querySelector('#drawing-gallery').innerText.includes('WATER PLAN 5 OF 6_114')")
    assert page.locator("#names-start").count() == 1                                            # one still has no name


def test_read_the_scales_and_use_them(page, db, job, monkeypatch):
    from estimator.plan_engine import scale_text
    two = "HORIZONTAL/VERTICAL = 20'/2'"
    monkeypatch.setattr(scale_text, "read_pdf", lambda p, n: {"how": "picture", "views": [] if "p3" in str(p).rsplit("Vol", 1)[-1] else [
        {"title": "LINE G1 PROFILE", "bbox": [1, 1, 15, 10], "scale": two, "sure": True},
        {"title": "LINE G2 PROFILE", "bbox": [16, 1, 30, 10], "scale": two, "sure": "p1" in str(p).rsplit("Vol", 1)[-1]}]})
    db.execute("INSERT INTO viewports (company_id, sheet_id, label, scale_method, is_nts) SELECT company_id, id, NULL, 'none', 0 FROM sheets")
    db.commit()
    open_plans(page, job["est"])
    page.click("#scales-start")
    page.wait_for_selector("#scales-apply")
    assert page.inner_text("#scales-title") == "0 of 3 sheets approved · 1 ready to approve · 1 to check first ⚠ · 1 to set with the ruler"
    assert page.locator("#scales-list input:checked").count() == 1
    assert "AI measuring is off" in page.inner_text("#scales-ai-say")                     # the second look needs the AI; what was read stands
    expected(page, "400")
    page.click("#scales-apply")
    page.wait_for_selector("#scales-list tr.scales-done")
    got = [tuple(r) for r in db.execute("SELECT label, scale_ratio, scale_ratio_v, is_nts FROM viewports WHERE sheet_id = ? ORDER BY id", (job["ids"][0],))]
    assert got == [(None, None, None, 1), ("LINE G1 PROFILE", "240", "24", 0), ("LINE G2 PROFILE", "240", "24", 0)]
    page.goto(page.base + f"#/sheets/{job['ids'][0]}")
    page.wait_for_selector("#viewports")
    assert "↔ 1″ = 20′ · ↕ 1″ = 2′" in page.inner_text("#viewports")
    page.fill(".scale-note >> nth=1", "1\" = 40'")
    page.fill(".scale-note-v >> nth=1", "1\" = 4'")
    page.locator("[data-set]").nth(1).click()
    page.locator("#sheet-message button.primary").first.click()
    page.wait_for_function("() => ((document.querySelector('#viewports') || {}).innerText || '').includes('↔ 1″ = 40′ · ↕ 1″ = 4′')")


def test_a_sheet_the_person_checked_loses_its_warning(page, job):
    open_plans(page, job["est"])
    page.click("#names-start")
    page.wait_for_selector("#names-apply")
    row = page.locator("#names-list tr[data-sheet]").nth(2)
    assert "please check" in row.inner_text() and "the 1" in page.inner_text("#names-ai")
    row.locator("input[type=checkbox]").check()
    if SHOT:
        page.screenshot(path=SHOT)
    assert "checked by you" in row.inner_text() and "please check" not in row.inner_text() and row.get_attribute("data-sure") == "1"
    assert page.inner_text("#names-title") == "2 of 3 read for sure, 1 checked by you" and page.locator("#names-ai:visible").count() == 0
    row.locator("input[type=checkbox]").uncheck()
    assert "please check" in row.inner_text() and page.locator("#names-ai:visible").count() == 1


def test_duplicates_are_shown_until_they_are_fixed(page, db, job):
    store.rename_sheets(db, CTX, [{"sheet_id": job["ids"][0], "sheet_no": "C-5", "title": "GRADING"}, {"sheet_id": job["ids"][1], "sheet_no": "c-5", "title": "PAVING"}], confirm=True)
    db.commit()
    open_plans(page, job["est"])
    page.wait_for_selector("#same-number")
    assert "GRADING_C-5" in page.inner_text("#same-number") and page.locator(".dg-card .same-no").count() == 2
    page.locator(f"[data-rename='{job['ids'][2]}']").click()
    page.locator(".rn .rn-no").fill("C-5")
    assert "is also on" in page.inner_text(".rn")                                                # said while typing, before it's saved
    page.keyboard.press("Escape")
    page.locator(f"[data-rename='{job['ids'][1]}']").click()
    page.locator(".rn .rn-no").fill("C-6")
    page.keyboard.press("Enter")
    page.wait_for_selector("#same-number", state="detached")
    assert page.locator(".same-no").count() == 0


@pytest.mark.parametrize("fails,saved", [(2, True), (99, False)])
def test_a_dropped_connection_is_tried_again_and_said_plainly(page, db, job, fails, saved):
    page.add_init_script("window.__apiWaits = [50, 50, 50]")
    seen = []

    def cut(route):
        seen.append(1)
        route.fulfill(status=530, content_type="text/html", body="<html>error code: 1033</html>") if len(seen) <= fails else route.continue_()
    page.route("**/rename-sheets", cut)
    open_plans(page, job["est"])
    page.click("#names-start")
    page.wait_for_selector("#names-apply")
    page.click("#names-apply")
    if saved:
        page.wait_for_selector("#names-box", state="detached")
        assert len(seen) == 3 and db.execute("SELECT COUNT(*) FROM sheets WHERE sheet_no IS NOT NULL").fetchone()[0] == 2
    else:
        page.wait_for_selector("#names-message .error")
        assert "nothing was saved" in page.inner_text("#names-message") and "530" not in page.inner_text("#names-message")
        assert len(seen) == 4 and page.is_enabled("#names-apply") and page.locator("#names-list tr[data-sheet]").count() == 3      # the list is still there
    expected(page, "530")


def test_something_that_may_have_arrived_isnt_sent_twice(page, job):
    page.add_init_script("window.__apiWaits = [20, 20]")
    seen = []
    page.route("**/read-name", lambda r: (seen.append(1), r.fulfill(status=504, body="gateway")))
    open_plans(page, job["est"])
    page.click("#names-start")
    page.wait_for_selector("#names-apply")
    assert len(seen) == 3 and "look whether this went through" in page.inner_text("#names-list")
    expected(page, "504")


@pytest.mark.parametrize("on", [True, False])
def test_the_ai_checks_the_scales_with_a_warning_unless_switched_off(page, job, monkeypatch, on):
    from estimator.drawing_model import sheet_names
    two, asked = "HORIZONTAL/VERTICAL = 20'/2'", []

    def read(conn, ctx, sid, ai=False):
        i = job["ids"].index(sid)
        if ai:
            asked.append(i)
            if i == 2:
                raise sheet_names.AiFailed("daily budget reached")
        v = {"title": f"LINE {i}", "bbox": [1, 1, 15, 10], "scale": two if i else "HORIZONTAL/VERTICAL = 30'/3'", "sure": i == 0 or ai, "why": "" if i == 0 or ai else "please look"}
        if i == 0:
            v.update(fixed=True, why="the plan prints 20'/2'")
        return {"sheet_id": sid, "how": "ai" if ai else "picture", "views": [{**v, **({"ai": True} if ai else {})}], "sure": v["sure"]}
    monkeypatch.setattr(sheet_names, "read_scales", read)
    open_plans(page, job["est"])
    if not on:
        page.evaluate("() => localStorage.setItem('est_ai_scales', '0')")
    page.click("#scales-start")
    page.wait_for_selector("#scales-apply")
    assert page.is_checked("#scales-ai") is on and "uses AI credits" in page.inner_text("#scales-box")
    row = page.locator("#scales-list tr[data-sheet]")
    said = {r.split("LINE ")[1][0]: r for r in row.all_inner_texts()}
    assert "🔧 corrected" in said["0"]
    assert asked == ([1, 2] if on else []) and ("🤖 checked by the AI" in said["1"]) is on and "please check" in said["2"]
    assert page.inner_text("#scales-title") == f"0 of 3 sheets approved · {2 if on else 1} ready to approve · {1 if on else 2} to check first ⚠"
    if on:
        assert "daily budget reached" in page.inner_text("#scales-ai-say")
        expected(page, "502")
