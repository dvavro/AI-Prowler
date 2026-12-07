"""Masonry (takeoff parity F8, 2026-12-04): the AI reader's parsing and maths, a whole run with a fake
provider, and the registries a new construction trade must join. No real API calls."""
import json

import pytest

from estimator.agent_manager.configs import DEFAULT_SHEET_RULES
from estimator.agents import providers, roles
from estimator.api import autorun_api
from estimator.context import personal_context
from estimator.director.triage import TRADE_WORDS
from estimator.estimating import inspection_refs as refs
from estimator.estimating import service
from estimator.takeoff import llm_masonry as lm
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
    est = service.create_estimate(db, CTX, "Brick front")["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type,"
                    " file_size, sha256, status, uploaded_by, created_at)"
                    " VALUES ('default', ?, 'x.pdf', 'x.pdf', 'pdf', 1, 'aa', 'processed', 'owner', ?)",
                    (est, NOW)).lastrowid
    img = tmp_path / "a201.png"
    Image.new("RGB", (400, 300), "white").save(img, "PNG")
    s1 = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, image_path)"
                    " VALUES ('default', ?, 1, 'A-201', 'ELEVATIONS', ?)", (ps, str(img))).lastrowid
    vp = db.execute("INSERT INTO viewports (company_id, sheet_id, label, scale_ratio, is_nts)"
                    " VALUES ('default', ?, 'Elevations', '48', 0)", (s1,)).lastrowid
    return {"est": est, "s1": s1, "vp": vp}


# brick front 40 x 9 = 360, stone wainscot on the left 30 x 3'-6" = 105 -> 465 sq ft, 70 lf; corners 9 + 3.5 = 12.5
FACES = [{"name": "Front", "material": "brick", "width_ft": "40'-0\"", "height_ft": "9'-0\""},
         {"name": "Left wainscot", "material": "stone", "width_ft": "30'-0\"", "height_ft": "3'-6\""}]
CORNERS = [{"name": "Front left", "height_ft": "9'-0\""}, {"name": "Left rear", "height_ft": "3'-6\""}]
EVIDENCE = {"wall_sqft": "front brick 40x9, left wainscot 30x3-6", "wall_lf": "same faces",
            "corners_lf": "two outside corners", "openings": "3 windows, 1 door in the brick front"}
VALUES = {"wall_sqft": "465.00", "wall_lf": "70.00", "corners_lf": "12.50", "openings": 4}


def _reading(sheet_id, **over):
    body = {"masonry_sheet_id": sheet_id, "faces": FACES, "corners": CORNERS, "openings": 4,
            "confidence": 0.9, "notes": "brick front, stone wainscot", "evidence": EVIDENCE}
    body.update(over)
    return json.dumps(body)


def test_parse_and_maths():
    r = lm.parse_masonry_reading(_reading(7), 7)
    assert r["faces"][1]["material"] == "stone" and r["openings"] == 4
    assert lm.quantities_from_reading(r) == {"values": VALUES}


def test_empty_reading_is_all_zero():
    r = lm.parse_masonry_reading(_reading(7, faces=[], corners=[], openings=0), 7)
    assert lm.quantities_from_reading(r)["values"] == {"wall_sqft": "0.00", "wall_lf": "0.00",
                                                        "corners_lf": "0.00", "openings": 0}


@pytest.mark.parametrize("over", [
    {"openings": None}, {"openings": -1}, {"openings": 2.5}, {"faces": "lots"},
    {"faces": [{"name": "F", "width_ft": "about 40", "height_ft": "9'-0\""}]},
    {"corners": [{"name": "C"}]},
])
def test_bad_readings_are_refused(over):
    with pytest.raises(lt.LlmTakeoffError):
        lm.parse_masonry_reading(_reading(7, **over), 7)


def test_prompt_asks_for_printed_dimensions_only():
    p = lm.read_prompt({"id": 9, "sheet_no": "A-201", "title": "ELEVATIONS", "page_no": 1})
    assert "brick" in p and "never compute" in p and '"masonry_sheet_id": 9' in p and "wainscot" in p


def test_whole_run_proposes_the_four_quantities(db, fake, plans):
    roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)
    fake.replies = [_reading(plans["s1"])]
    rid = autorun_api.create_run(db, CTX, plans["est"], plans["s1"], plans["vp"], "masonry", [])
    out = lm.run_llm_masonry(db, CTX, autorun_api._load_run(db, CTX, rid))
    assert out["quantities"]["values"] == VALUES and len(out["measurement_ids"]) == 4
    rows = db.execute("SELECT feeds, kind, unit, qty, status FROM measurements WHERE estimate_id = ? ORDER BY id",
                      (plans["est"],)).fetchall()
    assert [(r["feeds"], r["kind"], r["unit"]) for r in rows] == [
        ("wall_sqft", "area", "sqft"), ("wall_lf", "length", "lf"), ("corners_lf", "length", "lf"),
        ("openings", "count", "ea")]
    assert all(r["status"] == "proposed" for r in rows)
    assert "brick" in fake.calls[0]["system"].lower()


def test_registries_know_masonry():
    assert "masonry" in autorun_api.STRATEGIES and autorun_api.STRATEGIES["masonry"]["geometric"] is False
    assert "masonry" in TRADE_WORDS and "tuckpoint" in TRADE_WORDS["masonry"]
    assert DEFAULT_SHEET_RULES["masonry"]["prefixes"] == ["A", "S"]
    ids = {i["id"] for i in refs.REFERENCE_REQUIREMENTS["masonry"]}
    assert {"veneer_ties", "weep_holes", "adhered_veneer"} <= ids
    assert refs.trade_code("masonry", "FL") == "the Florida Building Code"
    assert "masonry" in refs.LOAD_TRADES
