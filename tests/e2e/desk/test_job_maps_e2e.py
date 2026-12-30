"""The marked-up maps of a project on its job in the Jobs app, in the real running app on a company server, as field crew on a phone (2026-12-29)."""
import base64
import io
import json
import re
import sqlite3
from pathlib import Path

import pytest
from PIL import Image, ImageDraw

from conftest import TOKEN_OF, http
from test_enter_signs_in_e2e import IPHONE
from test_lexi_every_page_e2e import _home
from conftest import _start, _stop

pytestmark = pytest.mark.e2e


def _picture(line):
    im = Image.new("RGB", (900, 600), (80, 120, 80))
    if line:
        ImageDraw.Draw(im).line((50, 300, 850, 300), fill=(255, 230, 0), width=40)
    f = io.BytesIO()
    im.save(f, "JPEG")
    return "data:image/jpeg;base64," + base64.b64encode(f.getvalue()).decode()


@pytest.fixture(scope="module")
def place(tmp_path_factory):
    env = _home(tmp_path_factory, "job_maps")
    s = _start("business", tmp_path_factory, also_on=("job_tracker",), extra_env=env)
    s.home = Path(env["HOME"])
    yield s
    _stop(s)


def _tok(s, name):
    st, d = http("POST", s.base + "/pwa-login", {"name": name, "token": TOKEN_OF[name]})
    assert st == 200, d
    return d["access_token"]


def _est(s, tok, method, path, body=None):
    import urllib.request
    req = urllib.request.Request(s.base + "/estimator-api" + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + tok, "Content-Type": "application/json", "X-Estimator-Request": "1"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.loads(r.read())


@pytest.fixture(scope="module")
def jobs(place):
    """JOB-1 came from the project with the map; the other job has nothing to do with it."""
    olive, ids = _tok(place, "Olive Owner"), []
    st, d = http("POST", place.base + "/pwa-api", {"tool": "create_customer", "args": {"updates": {"First Name": "Jane", "Last Name": "Smith", "Street Address": "42 Main St", "City": "Port Orange"}}}, token=olive)
    cust = re.search(r"CUST-[\w-]+", d["result"]).group(0)
    for notes in ("From Estimator quote Q-0001-1 (Quote QTE-0001): sidewalks", "Windows only", "From Estimator quote Q-0002-1: slab"):
        st, d = http("POST", place.base + "/pwa-api", {"tool": "create_job", "args": {"updates": {"CustomerID": cust, "Customer Name / Company": "Smith " + str(len(ids)), "Street Address": "42 Main St",
                     "City": "Port Orange", "Service Type": "Pressure", "Service Details / Notes": notes, "Crew / Technician": "Cris Crew", "Job Status": "Scheduled"}}}, token=olive)
        assert st == 200 and "NEW_JOB_ID=" in json.dumps(d), d
        ids.append(re.search(r"NEW_JOB_ID=([\w-]+)", d["result"]).group(1))
    est = _est(place, olive, "POST", "/quick", {"module_id": "pressure_washing", "answers": {"driveway_sqft": 900}, "title": "Smith sidewalks"})
    eid = (est.get("estimate") or est).get("id") or est["estimate_id"]
    one = _est(place, olive, "POST", f"/job-pictures/{eid}", {"image": _picture(False), "name": "Satellite map", "source": "satellite", "info": {}})["picture"]
    _est(place, olive, "POST", f"/job-pictures/{eid}/{one['id']}", {"marked": _picture(True), "marks": [{"kind": "strip"}], "info": {}})
    _est(place, olive, "POST", f"/job-pictures/{eid}", {"image": _picture(False), "name": "Front", "source": "photo", "info": {}})
    dbs = [p for root in (place.state, place.home) for p in root.rglob("estimator.db")]
    assert dbs
    con = sqlite3.connect(dbs[0], timeout=20)
    con.execute("UPDATE estimates SET job_id = ? WHERE id = ?", (ids[0], eid))
    con.commit()                                               # not held open while the app writes
    # a trade: a slab measured on a plan sheet
    t = _est(place, olive, "POST", "/quick", {"module_id": "concrete", "answers": {"area_sqft": 400, "perimeter_lf": 80}, "title": "Smith slab"})
    tid = (t.get("estimate") or t).get("id") or t["estimate_id"]
    company = con.execute("SELECT company_id FROM estimates WHERE id = ?", (tid,)).fetchone()[0]
    con.execute("UPDATE estimates SET job_id = ? WHERE id = ?", (ids[2], tid))
    png = Path(dbs[0]).parent / "slab_sheet.png"
    Image.new("RGB", (1800, 1200), "white").save(png)
    now = "2026-12-29T10:00:00+00:00"
    ps = con.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size, sha256, status, uploaded_by, created_at)"
                     " VALUES (?, ?, 'x.pdf', 'x.pdf', 'pdf', 1, 'aa', 'processed', 'olive', ?)", (company, tid, now)).lastrowid
    sid = con.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, units, width, height, image_path) VALUES (?, ?, 1, 'S-1', 'FOUNDATION PLAN', 'paper_in', '36', '24', ?)",
                      (company, ps, str(png))).lastrowid
    con.commit()
    cols = {r[1]: r for r in con.execute("PRAGMA table_info(measurements)")}
    row = {"company_id": company, "estimate_id": tid, "sheet_id": sid, "module_id": "concrete", "feeds": "area_sqft", "kind": "area", "label": "Slab", "qty": "400", "unit": "sqft",
           "status": "approved", "geometry_json": json.dumps({"type": "polygon", "points": [[6, 4], [30, 4], [30, 20], [6, 20]]}), "source_object_ids": "[]"}
    for name, c in cols.items():                               # whatever else the table insists on
        if c[3] and c[4] is None and not c[5] and name not in row:
            row[name] = now if name.endswith("_at") else 1 if "INT" in c[2].upper() else "typed"
    con.execute(f"INSERT INTO measurements ({', '.join(row)}) VALUES ({', '.join('?' * len(row))})", list(row.values()))
    con.commit()
    con.close()
    return ids


@pytest.fixture
def phone(browser, place):
    ctx = browser.new_context(user_agent=IPHONE, has_touch=True, is_mobile=True, viewport={"width": 390, "height": 844})
    ctx.add_init_script("localStorage.setItem('ap_auth', " + json.dumps(json.dumps({"mode": "server", "token": (t := _tok(place, "Cris Crew")), "access_token": t,
                        "userName": "Cris Crew", "userRole": "field_crew"})) + ")")
    page = ctx.new_page()
    page.goto(place.base + "/jobs/")
    yield page
    ctx.close()


def _open(page, jid):
    page.wait_for_function("id => typeof state !== 'undefined' && state.jobs.some(j => j.id === id)", arg=jid, timeout=30000)
    page.evaluate("id => openModal(id)", jid)
    page.wait_for_selector("#jobModal.open")


def test_the_crew_opens_the_marked_map_from_the_job(phone, jobs):
    _open(phone, jobs[0])
    phone.wait_for_selector("#jobMapsBtn")
    assert "(2)" in phone.inner_text("#jobMapsBtn")
    phone.tap("#jobMapsBtn")
    phone.wait_for_selector("#quick-drawing-viewer img")
    phone.wait_for_function("() => document.querySelector('#quick-drawing-viewer img').naturalWidth > 0")
    got = phone.evaluate("""() => { const i = document.querySelector('#quick-drawing-viewer img'), c = document.createElement('canvas'); c.width = i.naturalWidth; c.height = i.naturalHeight;
      const g = c.getContext('2d'); g.drawImage(i, 0, 0); const p = g.getImageData(c.width / 2, c.height / 2, 1, 1).data, r = document.getElementById('quick-drawing-close').getBoundingClientRect(),
      e = document.elementFromPoint(r.left + r.width / 2, r.top + r.height / 2); return {yellow: p[0] > 200 && p[2] < 90, wide: i.getBoundingClientRect().width, close: e.id, bottom: r.bottom}; }""")
    assert got["yellow"] and got["wide"] > 360 and got["close"] == "quick-drawing-close" and got["bottom"] <= 844, got
    phone.tap("#quick-drawing-in")
    assert phone.evaluate("() => document.querySelector('#quick-drawing-viewer img').getBoundingClientRect().width") > 1.4 * got["wide"]
    phone.tap("#quick-drawing-close")
    phone.wait_for_selector("#quick-drawing-viewer", state="detached")
    assert phone.is_visible("#jobMapsBtn") and phone.is_enabled("#jobMapsBtn")               # still on the job


def test_a_trades_job_opens_its_marked_up_plan_sheet(phone, jobs):
    _open(phone, jobs[2])
    phone.wait_for_selector("#jobMapsBtn")
    assert "Job drawings (1)" in phone.inner_text("#jobMapsBtn")
    phone.tap("#jobMapsBtn")
    phone.wait_for_function("() => { const i = document.querySelector('#quick-drawing-viewer img'); return i && i.naturalWidth > 0; }")
    p = phone.evaluate("""() => { const i = document.querySelector('#quick-drawing-viewer img'), c = document.createElement('canvas'); c.width = i.naturalWidth; c.height = i.naturalHeight;
      const g = c.getContext('2d'); g.drawImage(i, 0, 0); return [...g.getImageData(c.width / 2, c.height / 2, 1, 1).data]; }""")
    assert p[0] > 200 and p[1] < 230, p                                                       # the slab is tinted
    assert "S-1 FOUNDATION PLAN" in phone.inner_text("#quick-drawing-viewer")
    phone.tap("#quick-drawing-close")


def test_a_job_without_them_has_no_button(phone, jobs):
    _open(phone, jobs[1])
    phone.wait_for_timeout(1500)
    assert not phone.is_visible("#jobMaps") and phone.locator("#jobMapsBtn").count() == 0


def test_nobody_without_a_sign_in(place, jobs):
    assert http("GET", f"{place.base}/estimator-api/job-pictures/job/{jobs[0]}")[0] == 401
