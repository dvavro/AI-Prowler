"""A trade's plan sheets with what was measured on them, for the phone (2026-12-29, the owner: "if an estimate is done on a trade will those images be
available on the cell phone to view just like you did for the services")."""
import io
import json

import pytest
from PIL import Image

from estimator.context import RequestContext, personal_context
from estimator.errors import NotFound
from estimator.estimating import job_pictures
from estimator.takeoff import marked_sheets as mk
from test_takeoff_parity_report import job  # noqa: F401 - a slab measured on S-1, a footing and a roof typed in, forms waiting

CTX = personal_context()


def _look(db, job, sheet=None):                                                              # noqa: F811
    return Image.open(io.BytesIO(mk.picture(db, CTX, job["est"], sheet or job["sheet"]))).convert("RGB")


def _reddish(p):
    return p[0] > 200 and p[1] < 230 and p[2] < 230


def test_the_measured_sheet_whole_with_the_measurement_on_it(db, job):                       # noqa: F811
    assert mk.listing(db, CTX, job["est"]) == [{"sheet_id": job["sheet"], "estimate_id": job["est"], "name": "S-1 FOUNDATION PLAN", "trades": ["Concrete"]}]
    im = _look(db, job)
    top = im.height - 240                                                                    # the strip with the trades' names, over the sheet
    assert im.width == 360 and 20 < top < 80
    assert _reddish(im.getpixel((150, top + 120))) and im.getpixel((30, top + 200))[1] > 240  # on the slab; beside it


def test_each_trade_has_its_color_and_waiting_ones_are_left_out(db, job):                    # noqa: F811
    shape = lambda x: json.dumps({"type": "polygon", "points": [[x, 2], [x + 4, 2], [x + 4, 6], [x, 6]]})
    db.execute("UPDATE measurements SET sheet_id = ?, geometry_json = ? WHERE module_id = 'roofing'", (job["sheet"], shape(26)))
    db.execute("UPDATE measurements SET sheet_id = ?, geometry_json = ? WHERE id = ?", (job["sheet"], shape(2), job["waiting"]))
    db.commit()
    assert mk.listing(db, CTX, job["est"])[0]["trades"] == ["Concrete", "Roofing"]
    im = _look(db, job)
    top = im.height - 240
    slab, roof, waiting = (im.getpixel((x, top + y)) for x, y in ((150, 120), (280, 40), (40, 40)))
    assert _reddish(slab) and roof[2] > 200 and roof[0] < 230 and min(waiting) > 240, (slab, roof, waiting)


def test_nothing_measured_shows_the_sheets_of_the_newest_plans(db, job):                     # noqa: F811
    db.execute("UPDATE measurements SET geometry_json = NULL, source_object_ids = '[]'")
    old = db.execute("SELECT * FROM plan_sets").fetchone()
    new = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size, sha256, status, uploaded_by, created_at, supersedes_plan_set_id)"
                     " VALUES ('default', ?, 'y.pdf', 'y.pdf', 'pdf', 1, 'bb', 'processed', 'owner', ?, ?)", (job["est"], old["created_at"], old["id"])).lastrowid
    img = db.execute("SELECT image_path FROM sheets").fetchone()[0]
    ids = [db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, units, width, height, image_path) VALUES ('default', ?, ?, ?, '', 'paper_in', '36', '24', ?)",
                      (new, n, no, img)).lastrowid for n, no in ((1, "A-1"), (2, None))]
    db.commit()
    assert [(s["sheet_id"], s["name"], s["trades"]) for s in mk.listing(db, CTX, job["est"])] == [(ids[0], "A-1", []), (ids[1], "Page 2", [])]
    assert _look(db, job, ids[0]).size == (360, 240)


def test_a_sheet_whose_picture_is_gone_and_another_companys(db, job):                        # noqa: F811
    other = RequestContext(company_id="other", user_id="x", role="owner", mode="server")
    for call in (lambda: mk.listing(db, other, job["est"]), lambda: mk.picture(db, other, job["est"], job["sheet"]), lambda: mk.picture(db, CTX, job["est"], 999)):
        with pytest.raises(NotFound):
            call()
    db.execute("UPDATE sheets SET image_path = 'gone.png'")
    assert mk.listing(db, CTX, job["est"]) == []
    with pytest.raises(NotFound):
        mk.picture(db, CTX, job["est"], job["sheet"])


def test_the_job_finds_its_trades_project(db, job):                                          # noqa: F811
    db.execute("UPDATE estimates SET job_id = 'JOB-0005' WHERE id = ?", (job["est"],))
    assert job_pictures.estimates_of_job(db, CTX, "JOB-0005") == [job["est"]]
