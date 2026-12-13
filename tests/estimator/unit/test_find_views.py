"""🤖 Find the views (2026-12-11, David). The vision AI lists the drawings on a sheet; they're added as views with their
own printed scales, and a sheet of notes is marked not to scale (photos of plans were removed 2026-12-12). A fake provider stands in for Claude: no real API calls. The sheet is 17 x 11 in and
its picture 1700 x 1100 px (100 px an inch).
"""
import json

import pytest

from estimator.agents import providers, roles
from estimator.context import RequestContext, personal_context
from estimator.drawing_model import store
from estimator.errors import ConfirmationRequired, InvalidInput, PermissionDenied
from estimator.estimating import service
from estimator.mcp_tools import est_tools as t
from estimator.takeoff import find_views as fv

CTX = personal_context()
FIELD = RequestContext(role="field", user_id="fred", mode="server")
NOW = "2026-12-11T10:00:00+00:00"
RATIO = 48.0
FOUND = {"views": [
    {"title": "FLOOR PLAN", "kind": "plan", "box": [20, 20, 1000, 1000], "scale": "1/4\" = 1'-0\""},
    {"title": "WALL SECTION", "kind": "section", "box": [1100, 100, 1650, 600], "scale": "3/4\"=1'-0\""},
    {"title": "GENERAL NOTES", "kind": "notes", "box": [1100, 700, 1650, 1050], "scale": None},
    {"title": "tiny", "kind": "detail", "box": [10, 10, 20, 20], "scale": None}], "notes": "a floor plan and a section"}


class Fake:
    def __init__(self):
        self.replies, self.calls = [], []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return {"claude_api": "claude-opus-5-5", "grok_api": "grok-4.3"}[provider]

    def light_model(self):
        return "claude-haiku-5-5"

    def ask_vision(self, provider, system, user, images, model=""):
        self.calls.append({"user": user, "system": system})
        r = self.replies.pop(0) if self.replies else "{}"
        return (r if isinstance(r, str) else json.dumps(r)), {"input": 1500, "output": 80}

    def cost(self, model, usage):
        return 0.001


@pytest.fixture
def fake():
    f = Fake()
    providers.set_provider(f)
    yield f
    providers.set_provider(None)


def _sheet(db, tmp_path, file_type):
    from PIL import Image
    img = tmp_path / f"s_{file_type}.png"
    Image.new("RGB", (1700, 1100), "white").save(img)
    est = service.create_estimate(db, CTX, "NSB Home")["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                    " sha256, status, uploaded_by, created_at) VALUES ('default', ?, 'x', 'plan2', ?, 1,"
                    " 'aa', 'processed', 'owner', ?)", (est, file_type, NOW)).lastrowid
    sid = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, units, width, height,"
                     " image_path) VALUES ('default', ?, 1, 'H-2', 'FLOOR PLAN', 'paper_in', '17', '11', ?)",
                     (ps, str(img))).lastrowid
    vp = db.execute("INSERT INTO viewports (company_id, sheet_id, label, bbox_json, scale_method, is_nts)"
                    " VALUES ('default', ?, NULL, '[0, 0, 17, 11]', 'none', 0)", (sid,)).lastrowid
    # a wall inside the plan (2..8 in) and one inside the section (12..15 in)
    for pts in ([[2, 2], [8, 2]], [[12, 3], [15, 3]]):
        db.execute("INSERT INTO drawing_objects (company_id, sheet_id, viewport_id, kind, geometry_json, source)"
                   " VALUES ('default', ?, ?, 'wall', ?, 'raster')", (sid, vp, json.dumps({"type": "line", "points": pts})))
    return {"est": est, "ps": ps, "sheet": sid, "vp": vp}


@pytest.fixture
def pdf(db, tmp_path):
    return _sheet(db, tmp_path, "pdf")


def _ai_on(db):
    roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)


def _views(db, sid):
    return store.viewports(db, CTX, sid)["viewports"]


def test_finding_changes_nothing_and_gives_boxes_in_inches(db, fake, pdf):                       # FV-01
    _ai_on(db)
    fake.replies = [FOUND]
    got = fv.find_views(db, CTX, pdf["sheet"])
    assert got["status"] == "proposed" and got["drawings"] == 2 and "photo" not in got
    titles = [v["title"] for v in got["views"]]
    assert titles == ["FLOOR PLAN", "WALL SECTION", "GENERAL NOTES"]                # the tiny box is dropped
    assert got["views"][0]["bbox"] == [0.2, 0.2, 10.0, 10.0] and got["views"][0]["is_drawing"]
    assert not got["views"][2]["is_drawing"]
    assert "FLOOR PLAN (1/4\" = 1'-0\")" in got["say"]
    assert len(_views(db, pdf["sheet"])) == 1                                        # nothing changed
    assert db.execute("SELECT COUNT(*) FROM ai_log WHERE role = 'llm_takeoff'").fetchone()[0] == 1


def test_a_pdf_gets_the_printed_scales_and_the_rest_is_nts(db, fake, pdf):                       # FV-02
    _ai_on(db)
    fake.replies = [FOUND]
    views = fv.find_views(db, CTX, pdf["sheet"])["views"]
    with pytest.raises(ConfirmationRequired) as ask:
        fv.apply_views(db, CTX, pdf["sheet"], views)
    assert "Add 2 view(s) on sheet H-2" in ask.value.message
    got = fv.apply_views(db, CTX, pdf["sheet"], views, confirm=True)
    assert [r["scale"] for r in got["added"]] == ["1/4\" = 1'-0\"", "3/4\"=1'-0\""] and got["need_scale"] == 0
    by = {v["label"]: v for v in _views(db, pdf["sheet"])}
    assert by["FLOOR PLAN"]["scale_ratio"] == "48" and by["WALL SECTION"]["scale_ratio"] == "16"
    assert by[None]["is_nts"] and got["marked_nts"] == [pdf["vp"]]                    # the rest: text and title block
    sheet = store.sheets(db, CTX, pdf["ps"])["sheets"][0]
    assert not sheet["needs_scale"]
    # the walls were measured with their own view's scale: 6 in at 1/4" = 24 ft, 3 in at 3/4" = 4 ft
    lengths = sorted(float(json.loads(r[0])["length_ft"]) for r in db.execute(
        "SELECT real_units_json FROM drawing_objects WHERE sheet_id = ?", (pdf["sheet"],)))
    assert lengths == [4.0, 24.0]


def test_a_notes_sheet_is_marked_not_to_scale(db, fake, pdf):                                     # FV-05
    _ai_on(db)
    fake.replies = [{"views": [FOUND["views"][2]], "notes": "general notes only"}]
    got = fv.find_views(db, CTX, pdf["sheet"])
    assert got["drawings"] == 0 and "not to scale" in got["say"]
    with pytest.raises(ConfirmationRequired) as ask:
        fv.apply_views(db, CTX, pdf["sheet"], got["views"])
    assert "no drawings to measure" in ask.value.message
    done = fv.apply_views(db, CTX, pdf["sheet"], got["views"], confirm=True)
    assert done["added"] == [] and done["marked_nts"] == [pdf["vp"]]
    assert not store.sheets(db, CTX, pdf["ps"])["sheets"][0]["needs_scale"]


def test_ai_off_or_a_field_user_is_refused(db, fake, pdf):                                        # FV-06
    with pytest.raises(InvalidInput):
        fv.find_views(db, CTX, pdf["sheet"])                                         # AI measuring is off
    _ai_on(db)
    with pytest.raises(PermissionDenied):
        fv.find_views(db, FIELD, pdf["sheet"])
    assert fake.calls == []


def test_a_scale_a_person_set_on_the_whole_sheet_is_left_alone(db, fake, pdf):                    # FV-07
    _ai_on(db)
    store.set_scale(db, CTX, pdf["vp"], scale_ratio="42.3", confirm=True)
    fake.replies = [FOUND]
    views = fv.find_views(db, CTX, pdf["sheet"])["views"]
    got = fv.apply_views(db, CTX, pdf["sheet"], views, confirm=True)
    assert got["marked_nts"] == []
    assert store._load_viewport(db, CTX, pdf["vp"])["scale_ratio"] == "42.3"


def test_the_mcp_tool_finds_then_asks_then_adds(db, fake, pdf, monkeypatch):                     # FV-08
    _ai_on(db)
    db.commit()
    fake.replies = [FOUND]
    found = json.loads(t.plan_find_views(pdf["sheet"]))
    assert found["ok"] and found["drawings"] == 2
    asked = json.loads(t.plan_find_views(pdf["sheet"], views=json.dumps(found["views"])))
    assert asked["error"] == "needs_confirmation"
    done = json.loads(t.plan_find_views(pdf["sheet"], views=json.dumps(found["views"]), confirm=True))
    assert done["ok"] and len(done["added"]) == 2
