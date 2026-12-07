"""Asphalt Paving (takeoff parity F8, 2026-12-04): the AI reader's parsing and maths, a whole run with a fake
provider, triage, and the registries a new construction trade must join. No real API calls."""
import json

import pytest

from estimator.agent_manager.configs import DEFAULT_SHEET_RULES
from estimator.agents import providers, roles
from estimator.api import autorun_api
from estimator.context import personal_context
from estimator.director.triage import TRADE_WORDS, triage
from estimator.estimating import inspection_refs as refs
from estimator.estimating import service
from estimator.modules import get_registry
from estimator.takeoff import llm_asphalt as la
from estimator.takeoff import llm_takeoff as lt

CTX = personal_context()
NOW = "2026-12-04T10:00:00+00:00"


class FakeVision:
    def __init__(self):
        self.replies, self.calls = [], []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, *a, **k):
        raise AssertionError("the LLM takeoff must use ask_vision")

    def ask_vision(self, provider, system, user, images, model=""):
        self.calls.append({"system": system, "user": user})
        return (self.replies.pop(0) if self.replies else "{}"), {"input": 3000, "output": 200}

    def cost(self, model, usage):
        return 0.01


@pytest.fixture
def fake():
    f = FakeVision()
    providers.set_provider(f)
    yield f
    providers.set_provider(None)


@pytest.fixture
def plans(db, tmp_path):
    from PIL import Image
    est = service.create_estimate(db, CTX, "Church lot")["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type,"
                    " file_size, sha256, status, uploaded_by, created_at)"
                    " VALUES ('default', ?, 'x.pdf', 'x.pdf', 'pdf', 1, 'aa', 'processed', 'owner', ?)",
                    (est, NOW)).lastrowid
    img = tmp_path / "c101.png"
    Image.new("RGB", (400, 300), "white").save(img, "PNG")
    s1 = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, image_path)"
                    " VALUES ('default', ?, 1, 'C-101', 'SITE PLAN', ?)", (ps, str(img))).lastrowid
    vp = db.execute("INSERT INTO viewports (company_id, sheet_id, label, scale_ratio, is_nts)"
                    " VALUES ('default', ?, 'Site', '240', 0)", (s1,)).lastrowid
    return {"est": est, "s1": s1, "vp": vp}


# aisle 120 x 24 = 2,880 + entry 30 x 20'-6" = 615 -> 3,495.00 sq ft; lines 18 ft x 12 + 18 ft x 10 = 396.00 lf
AREAS = [{"name": "Drive aisle", "length_ft": "120'-0\"", "width_ft": "24'-0\""},
         {"name": "Entry", "length_ft": "30'-0\"", "width_ft": "20'-6\""}]
LINES = [{"name": "North row", "length_ft": "18'-0\"", "count": 12},
         {"name": "South row", "length_ft": "18'-0\"", "count": 10}]
EVIDENCE = {"area_sqft": "aisle 120x24, entry 30x20-6", "stripe_lf": "22 stall lines at 18 ft"}
VALUES = {"area_sqft": "3495.00", "stripe_lf": "396.00"}


def _reading(sheet_id, **over):
    body = {"asphalt_sheet_id": sheet_id, "areas": AREAS, "lines": LINES, "confidence": 0.85,
            "notes": "lot clear on C-101", "evidence": EVIDENCE}
    body.update(over)
    return json.dumps(body)


def test_parse_and_maths():
    r = la.parse_asphalt_reading(_reading(3), 3)
    assert la.quantities_from_reading(r) == {"values": VALUES}


def test_empty_reading_is_all_zero():
    r = la.parse_asphalt_reading(_reading(3, areas=[], lines=[]), 3)
    assert la.quantities_from_reading(r)["values"] == {"area_sqft": "0.00", "stripe_lf": "0.00"}


@pytest.mark.parametrize("over", [
    {"areas": "big"}, {"areas": [{"name": "A", "length_ft": "about 100", "width_ft": "24'-0\""}]},
    {"areas": [{"name": "A", "length_ft": "100'-0\""}]}, {"lines": [{"length_ft": "18'-0\"", "count": 2.5}]},
    {"lines": [{"length_ft": "18'-0\"", "count": -1}]}, {"lines": [{"length_ft": "18'-0\""}]},
])
def test_bad_readings_are_refused(over):
    with pytest.raises(lt.LlmTakeoffError):
        la.parse_asphalt_reading(_reading(3, **over), 3)


def test_prompt_leaves_out_concrete_and_never_computes():
    p = la.read_prompt({"id": 4, "sheet_no": "C-101", "title": "SITE PLAN", "page_no": 1})
    assert "leave out concrete" in p and "never compute" in p and '"asphalt_sheet_id": 4' in p


def test_whole_run_proposes_area_and_striping(db, fake, plans):
    roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)
    fake.replies = [_reading(plans["s1"])]
    rid = autorun_api.create_run(db, CTX, plans["est"], plans["s1"], plans["vp"], "asphalt", [])
    out = la.run_llm_asphalt(db, CTX, autorun_api._load_run(db, CTX, rid))
    assert out["quantities"]["values"] == VALUES and len(out["measurement_ids"]) == 2
    rows = db.execute("SELECT feeds, kind, unit, status FROM measurements WHERE estimate_id = ? ORDER BY id",
                      (plans["est"],)).fetchall()
    assert [(r["feeds"], r["kind"], r["unit"], r["status"]) for r in rows] == [
        ("area_sqft", "area", "sqft", "proposed"), ("stripe_lf", "length", "lf", "proposed")]


@pytest.mark.parametrize("text, module", [
    ("pave my gravel driveway with asphalt", "asphalt"),
    ("sealcoat the church parking lot", "asphalt"),
    ("new blacktop driveway", "asphalt"),
    ("pour a new concrete driveway", "concrete"),
])
def test_triage_sends_asphalt_jobs_here_and_concrete_ones_there(text, module):
    r = triage(text, get_registry())
    assert r.module_id == module, r.as_dict()


def test_registries_know_asphalt():
    assert autorun_api.STRATEGIES["asphalt"]["label"] == "Asphalt Paving"
    assert "blacktop" in TRADE_WORDS["asphalt"]
    assert DEFAULT_SHEET_RULES["asphalt"]["prefixes"] == ["C", "L"]
    assert {i["id"] for i in refs.REFERENCE_REQUIREMENTS["asphalt"]} == {
        "accessible_count", "accessible_size", "accessible_slope", "right_of_way"}
    assert "ADA" in refs.trade_code("asphalt", "TX")
