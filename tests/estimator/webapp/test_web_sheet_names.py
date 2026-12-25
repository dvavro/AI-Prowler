"""POST /sheets/<id>/read-name and /estimates/<id>/rename-sheets (2026-12-23)."""
import json
import sys
from pathlib import Path

import pytest
from PIL import Image

from estimator import config
from estimator.context import personal_context
from estimator.drawing_model import store
from estimator.estimating import service
from estimator.plan_engine import corner
from estimator.takeoff import llm_takeoff

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "plan_engine"))
from title_sheets import outline_pdf, picture  # noqa: E402

CTX = personal_context()


def _j(r):
    return json.loads(r.body)


@pytest.fixture
def job(db, tmp_path):
    a, b = service.create_estimate(db, CTX, "School drainage")["id"], service.create_estimate(db, CTX, "Other")["id"]
    ps = store.upload(db, CTX, a, str(outline_pdf(tmp_path / "Vol 6 p114.pdf", picture("114", "WATER PLAN 5 OF 6", 179))), confirm=True)["plan_set_id"]
    store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": None, "title": None, "discipline": "other", "units": "paper_in",
                                                 "width": 36, "height": 24, "viewports": [], "objects": []}]}, "fake")
    pic = config.data_dir() / "pictures" / "s.png"
    pic.parent.mkdir(parents=True, exist_ok=True)
    Image.new("RGB", (1800, 1200), "white").save(pic)
    db.execute("UPDATE sheets SET image_path = ? WHERE plan_set_id = ?", (str(pic), ps))
    db.commit()
    return {"a": a, "b": b, "ps": ps, "sheet": db.execute("SELECT id FROM sheets WHERE plan_set_id = ?", (ps,)).fetchone()[0]}


def names(db, job):
    return tuple(db.execute("SELECT sheet_no, title, discipline FROM sheets WHERE id = ?", (job["sheet"],)).fetchone())


def test_reading_proposes_and_changes_nothing(call, db, job, monkeypatch):
    monkeypatch.setattr(corner, "read_pdf", lambda p, n: corner.Name("114", "WATER PLAN 5 OF 6", True, True, 179))
    monkeypatch.setattr(llm_takeoff, "_call", lambda *a, **k: pytest.fail("no AI unless asked"))
    r = call("POST", f"/estimator-api/sheets/{job['sheet']}/read-name", {})
    j = _j(r)
    assert r.status == 200 and (j["sheet_no"], j["title"], j["sure"], j["how"], j["discipline"]) == ("114", "WATER PLAN 5 OF 6", True, "picture", "civil")
    assert names(db, job) == (None, None, "other")


def test_renaming_asks_first_then_is_kept(call, db, job):
    path, ch = f"/estimator-api/estimates/{job['a']}/rename-sheets", [{"sheet_id": job["sheet"], "sheet_no": "114", "title": "WATER PLAN 5 OF 6", "discipline": "civil"}]
    r = call("POST", path, {"changes": ch})
    assert _j(r).get("needs_confirmation") and names(db, job)[0] is None
    assert call("POST", path, {"changes": ch, "confirm": True}).status == 200
    assert names(db, job) == ("114", "WATER PLAN 5 OF 6", "civil")


def test_only_this_projects_sheets_and_only_people_who_edit(call, db, job, session_for):
    ch = {"changes": [{"sheet_id": job["sheet"], "title": "X"}], "confirm": True}
    assert call("POST", f"/estimator-api/estimates/{job['b']}/rename-sheets", ch).status == 400
    for bad in ({}, {"changes": []}, {"changes": ["x"]}, {"changes": [{"sheet_id": 9999, "title": "X"}], "confirm": True}):
        assert call("POST", f"/estimator-api/estimates/{job['a']}/rename-sheets", bad).status in (400, 404), bad
    assert call("GET", f"/estimator-api/sheets/{job['sheet']}/read-name").status == 405
    for path, body in ((f"/estimator-api/estimates/{job['a']}/rename-sheets", ch), (f"/estimator-api/sheets/{job['sheet']}/read-name", {})):
        assert call("POST", path, body, headers=session_for("field_crew")).status == 403
        assert call("POST", path, body, headers=session_for("owner", company="another")).status == 404
    assert names(db, job) == (None, None, "other")


def test_the_ai_only_looks_when_asked_and_sees_two_pieces(call, db, job, monkeypatch):
    from estimator.agents import roles
    seen = []
    real = roles.get_role
    monkeypatch.setattr(roles, "get_role", lambda c, co, role: {**real(c, co, role), "provider": "claude_api", "model": "m"} if role == llm_takeoff.ROLE else real(c, co, role))

    def fake(conn, ctx, cfg, run, system, prompt, images, **k):
        seen.append((len(images), run["estimate_id"], k["purpose"]))
        return '{"sheet_no": "114", "title": "WATER PLAN 5 OF 6"}', "claude", "m", None
    monkeypatch.setattr(llm_takeoff, "_call", fake)
    monkeypatch.setattr("estimator.agents.ai_log.set_parsed", lambda *a, **k: None)
    r = call("POST", f"/estimator-api/sheets/{job['sheet']}/read-name", {"ai": True})
    j = _j(r)
    assert r.status == 200, r.body
    assert (j["sheet_no"], j["title"], j["sure"], j["how"]) == ("114", "WATER PLAN 5 OF 6", True, "ai") and seen[0][:2] == (2, job["a"])
    monkeypatch.setattr(llm_takeoff, "_call", lambda *a, **k: (_ for _ in ()).throw(llm_takeoff.LlmTakeoffError("daily budget reached")))
    r = call("POST", f"/estimator-api/sheets/{job['sheet']}/read-name", {"ai": True})
    assert r.status == 502 and "daily budget reached" in r.body.decode()
    assert names(db, job) == (None, None, "other")


def test_ai_off_says_where_to_turn_it_on(call, job, monkeypatch):
    from estimator.agents import roles
    monkeypatch.setattr(roles, "get_role", lambda *a: {"provider": "off", "model": None})
    r = call("POST", f"/estimator-api/sheets/{job['sheet']}/read-name", {"ai": True})
    assert r.status == 400 and "AI measuring" in r.body.decode()


def test_missing_file_is_said_plainly(call, db, job):
    Path(db.execute("SELECT file_path FROM plan_sets WHERE id = ?", (job["ps"],)).fetchone()[0]).unlink()
    r = call("POST", f"/estimator-api/sheets/{job['sheet']}/read-name", {})
    assert r.status >= 400 and "missing" in r.body.decode()


# ---------------------------------------------------------------- 📏 the AI checks the scales this PC isn't sure of (2026-12-23)
TWO = "HORIZONTAL/VERTICAL = 20'/2'"


def _scales(monkeypatch, views, reply):
    from estimator.agents import roles
    from estimator.plan_engine import scale_text
    reads, asked = [], []
    monkeypatch.setattr(scale_text, "read_pdf", lambda p, n: reads.append(n) or {"how": "picture", "views": [dict(v) for v in views]})
    real = roles.get_role
    monkeypatch.setattr(roles, "get_role", lambda c, co, role: {**real(c, co, role), "provider": "claude_api", "model": "m"} if role == llm_takeoff.ROLE else real(c, co, role))

    def fake(conn, ctx, cfg, run, system, prompt, images, **k):
        asked.append((len(images), run["estimate_id"], k["purpose"]))
        if isinstance(reply, Exception):
            raise reply
        return reply, "claude", "m", None
    monkeypatch.setattr(llm_takeoff, "_call", fake)
    monkeypatch.setattr("estimator.agents.ai_log.set_parsed", lambda *a, **k: None)
    return reads, asked


def test_the_ai_sees_only_the_drawing_with_a_warning(call, db, job, monkeypatch):
    bad = {"title": "LINE G9 PROFILE", "bbox": [2, 9, 12, 20], "scale": TWO, "sure": False, "why": "x", "marks": {"stations": [[3.8, -50], [6.2, 0], [10.24, 10]], "top": 19.4, "feet_y": None}}
    good = {"title": "LINE G8 PROFILE", "bbox": [13, 1, 30, 9], "scale": TWO, "sure": True, "marks": {"stations": []}}
    reads, asked = _scales(monkeypatch, [good, bad], json.dumps({"scale": "HORIZONTAL/VERTICAL = 20'/2'", "stations": ["-0+50", "0+00", "0+80"]}))
    path = f"/estimator-api/sheets/{job['sheet']}/read-scales"
    first = _j(call("POST", path, {}))
    assert not first["sure"] and not asked and "marks" not in str(first)                       # the AI isn't asked unless told to
    j = _j(call("POST", path, {"ai": True}))
    assert j["sure"] and j["how"] == "ai" and asked == [(2, job["a"], "Check the scale of LINE G9 PROFILE on sheet 1")] and len(reads) == 1      # not read twice
    assert [bool(v.get("ai")) for v in j["views"]] == [False, True] and "marks" not in str(j)
    assert db.execute("SELECT COUNT(*) FROM viewports WHERE scale_ratio IS NOT NULL").fetchone()[0] == 0
    asked.clear()
    _scales(monkeypatch, [good], "{}")
    assert _j(call("POST", path, {"ai": True}))["sure"] and not asked                          # nothing to check: nothing sent


def test_a_sheet_with_no_scale_found_is_shown_whole_and_never_ticked(call, job, monkeypatch):
    reads, asked = _scales(monkeypatch, [], json.dumps({"drawings": [], "views": []}))
    from estimator.takeoff import find_views
    monkeypatch.setattr(find_views, "find_views", lambda conn, ctx, sid: {"views": [
        {"title": "FLOOR PLAN", "bbox": [1, 1, 20, 15], "scale": "1/4\" = 1'-0\"", "is_drawing": True}, {"title": "NOTES", "bbox": [21, 1, 30, 9], "scale": None, "is_drawing": False},
        {"title": "ODD", "bbox": [1, 16, 9, 22], "scale": "1\" = 7'", "is_drawing": True}]})
    j = _j(call("POST", f"/estimator-api/sheets/{job['sheet']}/read-scales", {"ai": True}))
    assert [(v["title"], v["sure"]) for v in j["views"]] == [("FLOOR PLAN", False)] and "compare it" in j["views"][0]["why"] and not j["sure"]
    # all it found comes too, so every drawing gets its box (a scale no drawing uses isn't kept)
    assert j["drawings"] == 2 and [(v["title"], v["scale"]) for v in j["ai_views"]] == [("FLOOR PLAN", "1/4\" = 1'-0\""), ("NOTES", None), ("ODD", None)]


def test_an_ai_that_cant_answer_is_said_and_changes_nothing(call, db, job, monkeypatch, session_for):
    from estimator.agents import roles
    bad = {"title": "A", "bbox": [2, 9, 12, 20], "scale": TWO, "sure": False}
    _scales(monkeypatch, [bad], llm_takeoff.LlmTakeoffError("daily budget reached"))
    path = f"/estimator-api/sheets/{job['sheet']}/read-scales"
    r = call("POST", path, {"ai": True})
    assert r.status == 502 and "daily budget reached" in r.body.decode()
    assert call("POST", path, {"ai": True}, headers=session_for("field_crew")).status == 403
    monkeypatch.setattr(roles, "get_role", lambda *a: {"provider": "off", "model": None})
    r = call("POST", path, {"ai": True})
    assert r.status == 400 and "AI measuring" in r.body.decode()
