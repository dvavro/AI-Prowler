"""The project workspace (2026-12-23, David: "stay on that same project ... the left side menu should show only the given
project steps", and drawings by picture): which project a page belongs to, the numbers beside its steps, its drawings.
"""
import json
import re

import pytest

from estimator.api import nav, router
from estimator.context import personal_context
from estimator.drawing_model import store
from estimator.estimating import service

CTX = personal_context()
W = router.WEB_DIR


def _j(r):
    return json.loads(r.body)


@pytest.fixture
def two(db, tmp_path):
    """Two projects; the first has a two-page plan set (one page still needs a scale)."""
    a = service.create_estimate(db, CTX, "Lopez remodel")["id"]
    b = service.create_estimate(db, CTX, "Smith house")["id"]
    f = tmp_path / "plan.dxf"
    f.write_text("0\nSECTION\n2\nENTITIES\n0\nENDSEC\n0\nEOF\n")
    ps = store.upload(db, CTX, a, str(f), confirm=True)["plan_set_id"]
    store.save_results(db, CTX, ps, {"sheets": [
        {"page_no": 1, "sheet_no": "A-1", "title": "FLOOR PLAN", "discipline": "architectural", "units": "paper_in", "width": 36, "height": 24,
         "viewports": [], "objects": []},
        {"page_no": 2, "sheet_no": "E-1", "title": "POWER", "discipline": "electrical", "units": "paper_in", "width": 36, "height": 24,
         "viewports": [{"key": "p", "label": "POWER", "scale_note": "1/4\" = 1'-0\""}], "objects": []}]}, "fake")
    db.commit()
    sheet = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND page_no = 2", (ps,)).fetchone()[0]
    return {"a": a, "b": b, "ps": ps, "sheet": sheet}


def test_every_kind_of_page_knows_its_project(call, two):
    for kind, ident in (("estimate", two["a"]), ("plan_set", two["ps"]), ("sheet", two["sheet"])):
        r = call("GET", f"/estimator-api/workspace/{kind}/{ident}")
        assert r.status == 200, r.body
        j = _j(r)
        assert j["project"]["id"] == two["a"] and j["project"]["title"] == "Lopez remodel"
        assert j["counts"]["plan_sets"] == 1 and j["counts"]["sheets"] == 2 and j["plan_set_ids"] == [two["ps"]]


def test_nothing_there_is_no_project_not_an_error(call, two):
    for path in ("estimate/9999", "sheet/9999", "bid/9999", "job/9999", "revision/9999"):
        r = call("GET", "/estimator-api/workspace/" + path)
        assert r.status == 200 and _j(r)["project"] is None, path
    assert call("GET", "/estimator-api/workspace/thing/1").status == 404
    assert call("POST", f"/estimator-api/workspace/estimate/{two['a']}", {}).status == 405


def test_drawings_say_trade_file_page_and_picture_version(call, two):
    j = _j(call("GET", f"/estimator-api/workspace/estimate/{two['a']}/drawings"))
    assert all({"scales", "units"} <= set(s) and all({"scale_ratio", "scale_ratio_v", "is_nts", "measurable", "drawn_by"} <= set(v) for v in s["scales"]) for s in j["sheets"])
    assert any(s["scales"] for s in j["sheets"])
    assert [(s["sheet_no"], s["discipline"], s["page_no"], s["pages"], s["replaced"]) for s in j["sheets"]] == [
        ("A-1", "architectural", 1, 2, False), ("E-1", "electrical", 2, 2, False)]
    assert all(s["version"] and s["file"] == "plan.dxf" and s["plan_set_id"] == two["ps"] for s in j["sheets"])
    assert j["drawings"] == []
    assert _j(call("GET", f"/estimator-api/workspace/estimate/{two['b']}/drawings"))["sheets"] == []
    assert call("GET", "/estimator-api/workspace/estimate/9999/drawings").status == 404


def test_a_replaced_plan_set_is_marked(call, two, db, tmp_path):
    f = tmp_path / "rev2.dxf"
    f.write_text("0\nSECTION\n2\nENTITIES\n0\nENDSEC\n0\nEOF\n999\nb\n")
    new = store.upload(db, CTX, two["a"], str(f), supersedes_plan_set_id=two["ps"], keep_old=True, confirm=True)["plan_set_id"]
    store.save_results(db, CTX, new, {"sheets": [{"page_no": 1, "sheet_no": "A-1", "units": "paper_in", "width": 36, "height": 24}]}, "fake")
    db.commit()
    got = {(s["plan_set_id"], s["replaced"]) for s in _j(call("GET", f"/estimator-api/workspace/estimate/{two['a']}/drawings"))["sheets"]}
    assert got == {(two["ps"], True), (new, False)}


def test_another_company_never_sees_it(call, two, session_for):
    other = session_for("owner", company="rival")
    for path in (f"estimate/{two['a']}", f"plan_set/{two['ps']}", f"sheet/{two['sheet']}"):
        r = call("GET", "/estimator-api/workspace/" + path, headers=other)
        assert _j(r)["project"] is None, path
    assert call("GET", f"/estimator-api/workspace/estimate/{two['a']}/drawings", headers=other).status == 404


def test_the_field_crew_see_only_what_their_menu_has(call, two, session_for):
    field = session_for("field")
    j = _j(call("GET", f"/estimator-api/workspace/estimate/{two['a']}", headers=field))
    assert j["project"]["id"] == two["a"] and not j["can_upload"]
    assert ("bids" in j["counts"]) == nav.can_open("field", "bids")
    assert ("to_approve" in j["counts"]) == nav.can_open("field", "takeoffs")
    assert "total_cents" not in str(j) or nav.can_open("field", "bids")


def test_the_files_are_loaded_and_shipped():
    html = (W / "index.html").read_text(encoding="utf-8")
    assert html.index('src="bid_packages.js"') < html.index('src="workspace.js"') < html.index('src="tour.js"')
    iss = (W.parents[2] / "AI-Prowler-Setup.iss").read_text(encoding="utf-8", errors="replace")
    assert "estimator\\ui\\web\\workspace.js" in iss and "estimator\\api\\workspace_api.py" in iss


def test_links_inside_a_project_dont_lead_out_of_it():
    """The back links used to go to the lists of every project's quotes, reviews, estimates and plans."""
    app, ver, est = ((W / f).read_text(encoding="utf-8") for f in ("app.js", "verify.js", "estimates.js"))
    assert "← All reviews" not in ver and '"All estimates")' not in est
    assert '"Plan set removed."); go("#/projects/" + r.estimate.id + "/plans")' in app
    ws = (W / "workspace.js").read_text(encoding="utf-8")
    hrefs = re.findall(r'step: "\w+",.*?href: ([^,}]+)', ws)
    assert len(hrefs) == 9 and all("p.id" in h or h.startswith("at") for h in hrefs), hrefs
