"""A trade's marked-up plan sheets on a phone, from its project (2026-12-29)."""
import json

import pytest
from PIL import Image

from e2e_helpers import CTX, dismiss_tour
from estimator.estimating import service
from estimator.takeoff import measurements as ms
from test_browser_job_pictures import shot


@pytest.fixture
def slab(db, tmp_path):
    est = service.create_estimate(db, CTX, "Shed slab")
    eid = service.add_trade(db, CTX, est["id"], "concrete", est["rev"])["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size, sha256, status, uploaded_by, created_at)"
                    " VALUES (?, ?, 'x.pdf', 'x.pdf', 'pdf', 1, 'aa', 'processed', 'owner', '2026-12-29T10:00:00+00:00')", (CTX.company_id, eid)).lastrowid
    for n, no in ((1, "S-1"), (2, "S-2")):
        img = tmp_path / f"{no}.png"
        Image.new("RGB", (1800, 1200), "white").save(img)
        sid = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, units, width, height, image_path) VALUES (?, ?, ?, ?, 'FOUNDATION PLAN', 'paper_in', '36', '24', ?)",
                         (CTX.company_id, ps, n, no, str(img))).lastrowid
        m = ms.manual(db, CTX, eid, "concrete", feeds="area_sqft", qty="400", unit="sqft", kind="area", label="Slab " + no, confirm=True)["measurement"]["id"]
        db.execute("UPDATE measurements SET sheet_id = ?, geometry_json = ? WHERE id = ?", (sid, json.dumps({"type": "polygon", "points": [[6, 4], [30, 4], [30, 20], [6, 20]]}), m))
        db.commit()
        ms.confirm_measurements(db, CTX, [m], confirm=True)
    db.commit()
    return eid


def test_the_drawings_with_what_was_measured_open_large(phone, db, slab):
    phone.goto(phone.base + f"#/projects/{slab}")
    phone.wait_for_selector("#project-see-sheets")
    dismiss_tour(phone)
    assert phone.locator("#project-see-pictures").count() == 0                    # that one is for services
    asked = []
    phone.on("request", lambda r: "/sheet/" in r.url and asked.append(r.url))
    phone.tap("#project-see-sheets")
    ready = "() => { const i = document.querySelector('#quick-drawing-viewer img'); return i && i.naturalWidth > 0 && i.style.visibility !== 'hidden'; }"
    phone.wait_for_function(ready)
    p = phone.evaluate("""() => { const i = document.querySelector('#quick-drawing-viewer img'), c = document.createElement('canvas'); c.width = i.naturalWidth; c.height = i.naturalHeight;
      const g = c.getContext('2d'); g.drawImage(i, 0, 0); return [...g.getImageData(c.width / 2, c.height / 2, 1, 1).data]; }""")
    assert p[0] > 200 and p[1] < 230, p                                           # the slab is tinted
    assert "1 of 2" in phone.inner_text("#quick-drawing-viewer") and "S-1 FOUNDATION PLAN" in phone.inner_text("#quick-drawing-viewer")
    assert len(asked) == 1                                                         # the second one only when it's looked at
    shot(phone, "marked_sheet_phone")
    phone.tap("text=Next ›")
    phone.wait_for_function("() => document.querySelector('#quick-drawing-viewer').innerText.includes('S-2') && !document.querySelector('#quick-drawing-viewer').innerText.includes('Opening')")
    assert len(asked) == 2
    b = phone.locator("#quick-drawing-close").bounding_box()
    assert b["y"] + b["height"] <= 844 and b["x"] + b["width"] <= 390
    phone.tap("#quick-drawing-close")
    phone.wait_for_selector("#quick-drawing-viewer", state="detached")
