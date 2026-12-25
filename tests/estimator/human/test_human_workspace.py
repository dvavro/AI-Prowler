"""The project workspace, the way a person would use it (2026-12-23, David: "stay on that same project", "a way to see, select
and view drawings"): upload the Smith house plans, walk the project's steps in the left menu, look at the drawings by picture
and one after the other, and leave the project. Real plans, read by the real plan engine.
"""
import pytest

from human import Walk

from estimator.context import personal_context
from estimator.estimating import service
from test_human_fixtures import FIX

CTX = personal_context()


def test_human_workspace_stay_in_the_project_and_look_at_its_drawings(page, db):
    pytest.importorskip("shapely")
    e = service.create_estimate(db, CTX, "Smith residence")["id"]
    db.commit()
    w = Walk(page, "workspace", "Project workspace", "feature", "steps in the menu, drawings by picture")
    w.goto(f"#/projects/{e}", "#plan-file", "open the project")
    page.set_input_files("#plan-file", str(FIX / "smith_set_A.pdf"))
    w.clicks += 2                                                     # Choose file, pick it
    w.click("#plan-upload", "#plans tbody tr", "press 📖 Upload and read", "Project, upload plans")
    # read by itself; the menu then says how many sheets there are, without a reload
    page.wait_for_function("() => { const n = document.querySelector(\"#nav a[data-step='plans'] .nav-n\"); return n && n.textContent === '3'; }",
                           timeout=120000)
    w.click("#nav a[data-step='plans']", "#drawings-files", "press 📐 Plans & drawings", "Project menu")
    page.wait_for_function("() => document.querySelectorAll('.dg-group .dg-card').length === 3")
    page.wait_for_function("() => [...document.querySelectorAll('.dg-pic img')].filter(i => i.naturalWidth > 100).length === 3")
    w.click(".dg-card:has-text('A-101')", "#dv-image", "press the floor plan's picture", "Plans & drawings")
    w.click("#dv-next", None, "press ▶", "Drawing viewer")
    page.wait_for_function("() => document.querySelector('#drawing-viewer').dataset.ready && document.querySelector('#dv-title').textContent.includes('A-201')")
    w.click("#dv-close", None, "press ✕ Close", "Drawing viewer")
    page.wait_for_selector("#drawing-viewer", state="detached")
    assert page.evaluate("location.hash") == f"#/projects/{e}/plans"
    w.click("#nav a[data-step='symbols']", "#symrev-title, #project-symbols-empty, #project-symbols", "press ✅ Plan symbol check", "Project menu")
    w.click("#nav a[data-step='quotes']", "#project-quotes-empty", "press 📨 Quotes", "Project menu")
    assert page.inner_text("#nav-project-title") == "Smith residence"
    w.click("#nav-project-close", "#main a[href='#/projects/%d']" % e, "press ✕ beside the project's name", "Project menu")
    assert page.locator("#nav-project").count() == 0
    w.reached("the project's drawings looked at, then left")
