"""The project workspace in a real browser (2026-12-23, David): pick a project and stay in it, and look at drawings by picture.

    run_tests_estimator.bat browser -k workspace [--human]
"""
import pytest

from e2e_helpers import CTX, _pdf, make_revs, sign_in_as
from estimator import config
from estimator.drawing_model import store
from estimator.estimating import service

READY = "#drawing-viewer[data-ready='s{}']"


@pytest.fixture
def job(db, tmp_path):
    """A project with an electrical set (Rev A replaced by Rev B) and three architectural and structural sheets with pictures."""
    from PIL import Image, ImageDraw
    r = make_revs(db, tmp_path, "Lopez remodel")
    ps = store.upload(db, CTX, r["est"], _pdf(tmp_path / "house.pdf", 3, "H"), confirm=True)["plan_set_id"]
    folder = config.data_dir() / "pictures"
    folder.mkdir(parents=True, exist_ok=True)
    sheets = []
    for n, (no, title, disc) in enumerate([("A-1", "FLOOR PLAN", "architectural"), ("A-2", "ELEVATIONS", "architectural"), ("S-1", "FOUNDATION", "structural")]):
        im = Image.new("RGB", (1800, 1200), "white")
        ImageDraw.Draw(im).rectangle((200, 200, 900 + 200 * n, 900), outline="black", width=8)
        im.save(folder / f"{n}.png")
        sheets.append({"page_no": n + 1, "sheet_no": no, "title": title, "discipline": disc, "units": "paper_in", "width": 36, "height": 24,
                       "image_path": str(folder / f"{n}.png"), "viewports": [], "objects": []})
    store.save_results(db, CTX, ps, {"sheets": sheets}, "fake")
    r["other"] = service.create_estimate(db, CTX, "Smith house")["id"]
    db.commit()
    r["house"] = ps
    r["ids"] = [x[0] for x in db.execute("SELECT id FROM sheets WHERE plan_set_id = ? ORDER BY page_no", (ps,))]
    return r


def steps(page):
    return page.eval_on_selector_all("#nav a[data-step]", "a => a.map(x => x.dataset.step)")


def lit(page):
    return page.eval_on_selector_all("#nav a.active", "a => a.map(x => x.dataset.step || x.dataset.screen)")


def test_every_step_stays_in_the_project(page, job):
    e = job["est"]
    page.goto(page.base + "#/projects")
    page.wait_for_selector("#nav a[data-screen='price_book']")
    assert page.locator("#nav-project").count() == 0 and steps(page) == []           # no project: the usual menu
    page.click(f"#main a[href='#/projects/{e}']")
    page.wait_for_selector("#nav a[data-step='symbols']")
    page.wait_for_function("() => document.querySelector('#nav-project-title').innerText === 'Lopez remodel'")     # "Project" until it's loaded
    want = ["home", "plans", "trades", "measure", "quantities", "symbols", "estimate", "quotes", "reports"]
    assert steps(page) == want
    for step in want:
        page.click(f"#nav a[data-step='{step}']")
        page.wait_for_function("s => { const a = document.querySelector('#nav a.active'); return a && a.dataset.step === s; }", arg=step)
        page.wait_for_function("() => { const v = document.querySelector('#main .view'); return v && v.innerText.trim() && v.innerText.trim() !== 'Loading…'; }")
        assert page.inner_text("#nav-project-title") == "Lopez remodel", step
        assert lit(page) == [step] and steps(page) == want, step


def test_pages_reached_by_their_own_number_find_their_project(page, job):
    for path in (f"#/sheets/{job['ids'][0]}", f"#/plan-sets/{job['house']}"):
        page.goto("about:blank")
        page.goto(page.base + path)
        page.wait_for_selector("#nav-project-title")
        assert page.inner_text("#nav-project-title") == "Lopez remodel" and lit(page) == ["plans"], path


@pytest.mark.parametrize("out", ["quick", "jobs", "dashboard", "projects"])
def test_the_first_ones_leave_the_project(page, job, out):
    page.goto(page.base + f"#/takeoffs/{job['est']}")
    page.wait_for_selector("#nav-project")
    page.click(f"#nav a[data-screen='{out}']:not([data-step])")
    page.wait_for_selector("#nav-project", state="detached")
    assert lit(page) == [out] and page.locator("#nav a[data-screen='price_book']").is_visible()


def test_company_tools_come_back_to_the_same_page(page, job):
    here = f"#/quantities/{job['est']}"
    page.goto(page.base + here)
    page.wait_for_selector("#nav-more")
    page.click("#nav-more summary")
    page.click("#nav-more a[data-screen='price_book']")
    page.wait_for_selector("#project-bar.away")
    assert page.inner_text("#nav-project-title") == "Lopez remodel" and lit(page) == ["price_book"]
    page.reload()                                                                    # a reload doesn't lose the project
    page.wait_for_selector("#project-back")
    page.wait_for_function("() => document.querySelector('#project-back').textContent.includes('Lopez')")
    page.click("#project-back")
    page.wait_for_function("h => location.hash === h", arg=here)
    page.click("#nav-project-close")
    page.wait_for_selector("#nav-project", state="detached")
    assert page.evaluate("location.hash") == "#/projects"


def test_going_to_another_project_changes_the_menu(page, job):
    page.goto(page.base + f"#/projects/{job['est']}")
    page.wait_for_selector("#nav a[data-step='symbols']")
    page.goto(page.base + f"#/projects/{job['other']}")
    page.wait_for_function("() => document.querySelector('#nav-project-title').textContent === 'Smith house'")
    page.wait_for_selector("#nav a[data-step='symbols']", state="detached")           # no plans yet: no steps that need them
    assert steps(page) == ["home", "plans", "measure", "estimate", "quotes", "reports"]
    page.click("#nav a[data-step='plans']")
    page.wait_for_selector("#drawings-empty")


def test_drawings_open_over_the_page_and_go_back_to_it(page, job):
    e, ids = job["est"], job["ids"]
    page.goto(page.base + f"#/projects/{e}")
    page.wait_for_selector("#drawing-gallery .dg-card")
    assert page.locator("#drawing-gallery .dg-card").count() == 6                    # 3 + Rev B's 2 + Rev A's
    page.click("#drawings-all")
    page.wait_for_selector("#drawing-filters")
    heads = page.eval_on_selector_all(".dg-group", "g => g.map(x => x.dataset.group)")
    assert heads == ["architectural", "structural", "electrical"]
    assert page.locator(".dg-card:has-text('older')").count() == 1                   # Rev A's sheet, last in its trade
    page.wait_for_function("() => { const i = document.querySelector('.dg-pic img'); return i && i.naturalWidth > 50; }")
    page.click("#drawing-filters [data-group='structural']")
    assert page.locator("#drawing-gallery .dg-card").count() == 1
    page.click("#drawing-filters [data-group='']")

    here = page.evaluate("location.hash")
    page.click(f"#drawing-gallery [data-drawing-key='s{ids[0]}']")
    page.wait_for_selector(READY.format(ids[0]))
    assert "A-1" in page.inner_text("#dv-title") and page.evaluate("location.hash") == here
    box, view = page.locator("#dv-image").bounding_box(), page.locator("#dv-stage").bounding_box()
    assert box["height"] <= view["height"] and box["width"] > view["width"] * .5     # the whole sheet shows, and big
    page.click("#dv-next")
    page.wait_for_selector(READY.format(ids[1]))
    page.keyboard.press("ArrowRight")
    page.wait_for_selector(READY.format(ids[2]))
    page.click(f"#dv-rail [data-drawing-key='s{ids[0]}']")                           # pick another one at its side
    page.wait_for_selector(READY.format(ids[0]))
    page.click("#dv-in")
    assert page.inner_text("#dv-pct") != "100%"
    page.keyboard.press("ArrowRight")                                                # zoomed in: moves the drawing, not to the next
    assert "A-1" in page.inner_text("#dv-title")
    page.keyboard.press("Escape")
    page.wait_for_selector("#drawing-viewer", state="detached")
    assert page.evaluate("location.hash") == here and page.locator("#drawing-filters").is_visible()

    page.click(f"#drawing-gallery [data-drawing-key='s{ids[2]}']")
    page.wait_for_selector(READY.format(ids[2]))
    page.go_back()                                                                   # the browser's Back closes it too
    page.wait_for_selector("#drawing-viewer", state="detached")
    assert page.evaluate("location.hash") == here and page.locator("#drawing-filters").is_visible()

    page.click("#nav-look")
    page.wait_for_selector("#drawing-viewer")
    page.click(f"#dv-rail [data-drawing-key='s{ids[1]}']")
    page.wait_for_selector(READY.format(ids[1]))
    page.click("#dv-measure")
    page.wait_for_function("h => location.hash === h", arg=f"#/takeoffs/{e}?sheet={ids[1]}")
    page.wait_for_selector("#bp-viewer, #bp-toolbar, #bp-sheet")
    page.go_back()                                                                   # and Back from there is the gallery
    page.wait_for_selector("#drawing-filters")


def test_a_files_name_shows_its_drawings_without_leaving(page, job):
    page.goto(page.base + f"#/projects/{job['est']}")
    page.click(f"#plans [data-plan-open='{job['house']}']")
    page.wait_for_selector(READY.format(job["ids"][0]))
    page.click("#dv-close")
    page.wait_for_selector("#plans")
    page.click(f"#plans a[href='#/plan-sets/{job['house']}']")                       # its own page is one click too
    page.wait_for_selector("#plan-say")


def test_sheet_page_switches_sheets_by_picture(page, job):
    page.goto(page.base + f"#/sheets/{job['ids'][0]}")
    page.wait_for_selector("#sheet-strip .active")
    page.click(f"#sheet-strip [data-drawing-key='s{job['ids'][2]}']")
    page.wait_for_function("h => location.hash === h", arg=f"#/sheets/{job['ids'][2]}")
    page.wait_for_function("() => { const h = document.querySelector('#main h2'); return h && h.textContent.includes('S-1'); }")


def test_a_phone_has_the_project_and_the_viewer(phone, job):
    phone.goto(phone.base + f"#/projects/{job['est']}/plans")
    phone.wait_for_selector("#project-bar")
    assert phone.locator("#project-bar").is_visible()
    assert phone.evaluate("innerWidth") == 390                                       # nothing pushes the page wider than the phone
    phone.locator(f"[data-drawing-key='s{job['ids'][1]}']").tap()
    phone.wait_for_selector(READY.format(job["ids"][1]))
    b = phone.locator("#dv-close").bounding_box()
    assert b["x"] + b["width"] <= 390 and b["y"] >= 0
    phone.locator("#dv-close").tap()
    phone.wait_for_selector("#drawing-viewer", state="detached")


def test_each_role_sees_its_own_steps(page, job):
    from estimator.api import nav
    page.goto(page.base + f"#/projects/{job['est']}")
    page.wait_for_selector("#nav-project")
    with sign_in_as(page, "field"):
        page.wait_for_selector("#nav a[data-step='home']")
        page.wait_for_function("() => document.querySelector('#nav-project-title').textContent.includes('Lopez')")
        got = steps(page)
        assert ("quotes" in got) == nav.can_open("field", "bids") and ("plans" in got) == nav.can_open("field", "plans")
        assert ("estimate" in got) == nav.can_open("field", "estimates")


SVG = ("<svg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 300 200'><rect width='300' height='200' fill='white'/>"
       "<path d='M20 20H280V180H20Z' stroke='black' fill='none'/></svg>")


def test_a_drawing_the_app_made_is_there_too(page, job):
    """Wiring runs and AI designs: a picture beside the sheets, the same viewer, and its DXF and PDF."""
    e = job["est"]
    row = {"key": "wiring", "trade": "electrical", "title": "Wiring drawing", "note": "3 circuits", "made_at": None,
           "svg": f"/drawings/{e}/wiring/svg", "dxf": f"/drawings/{e}/wiring/dxf"}

    def with_it(route):
        got = route.fetch().json()
        route.fulfill(json={**got, "drawings": [row]})
    page.route(f"**/estimator-api/workspace/estimate/{e}/drawings", with_it)
    page.route(f"**/estimator-api/drawings/{e}", lambda r: r.fulfill(json={"ok": True, "drawings": [row]}))
    page.route(f"**/estimator-api/drawings/{e}/wiring/svg", lambda r: r.fulfill(body=SVG, content_type="image/svg+xml"))
    page.goto(page.base + f"#/projects/{e}")
    page.click("#project-drawings [data-drawing='wiring']")                          # the table's 👁 View
    page.wait_for_selector("#drawing-viewer[data-ready='dwiring']")
    assert page.locator("#dv-dxf").is_visible() and page.locator("#dv-pdf").is_visible() and page.locator("#dv-measure").count() == 0
    box, view = page.locator("#dv-image").bounding_box(), page.locator("#dv-stage").bounding_box()
    assert box["width"] > 400 and abs(box["width"] / box["height"] - 1.5) < .02 and box["height"] <= view["height"]
    page.click("#dv-close")
    page.click("#nav a[data-step='plans']")
    page.wait_for_selector(".dg-group[data-group='made'] [data-drawing-key='dwiring'] img")


@pytest.mark.parametrize("w, h", [(1280, 900), (390, 844)])
def test_the_dashboard_ends_with_ai_can_make_mistakes(page, job, w, h):
    """The owner, 2026-12-27: "on the homepage at the very bottom kinda like all the other AI"."""
    page.set_viewport_size({"width": w, "height": h})
    page.goto(page.base + "#/dashboard")
    page.wait_for_selector("#ai-foot")
    got = page.evaluate("""() => { const m = document.getElementById('main'), f = document.getElementById('ai-foot'); m.scrollTop = m.scrollHeight;
        const a = f.getBoundingClientRect(), b = m.getBoundingClientRect(); return {gap: b.bottom - a.bottom, last: !f.nextElementSibling, wide: m.scrollWidth <= m.clientWidth + 1}; }""")
    assert 0 <= got["gap"] <= 40 and got["last"] and got["wide"], got
    assert page.inner_text("#ai-foot") == "AI can make mistakes. Please check important information."
    page.goto(page.base + "#/projects")
    page.wait_for_selector("#new-title")
    assert page.locator("#ai-foot").count() == 0
