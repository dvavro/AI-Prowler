"""Excavation and Sitework, and Structural Steel (takeoff parity F8, 2026-12-04): the AI readers' parsing and
maths, whole runs with a fake provider, triage, and the registries. No real API calls."""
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
from estimator.takeoff import llm_excavation as lx
from estimator.takeoff import llm_steel as ls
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


def _plans(db, tmp_path, sheet_no, title):
    from PIL import Image
    est = service.create_estimate(db, CTX, "F8 job")["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type,"
                    " file_size, sha256, status, uploaded_by, created_at)"
                    " VALUES ('default', ?, 'x.pdf', 'x.pdf', 'pdf', 1, 'aa', 'processed', 'owner', ?)",
                    (est, NOW)).lastrowid
    img = tmp_path / "s.png"
    Image.new("RGB", (400, 300), "white").save(img, "PNG")
    s1 = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title, image_path)"
                    " VALUES ('default', ?, 1, ?, ?, ?)", (ps, sheet_no, title, str(img))).lastrowid
    vp = db.execute("INSERT INTO viewports (company_id, sheet_id, label, scale_ratio, is_nts)"
                    " VALUES ('default', ?, 'Plan', '48', 0)", (s1,)).lastrowid
    return {"est": est, "s1": s1, "vp": vp}


# ------------------------------------------------------------------ excavation
# dig 40 x 27 x 8 = 8,640 cf = 320.00 cy; fill 24 x 24 x 1'-6" = 864 cf = 32.00 cy; grade 60 x 40 = 2,400 sq ft;
# trenches 85 + 40 = 125 lf; silt fence 320 lf
EX = {"digs": [{"name": "Basement", "length_ft": "40'-0\"", "width_ft": "27'-0\"", "depth_ft": "8'-0\""}],
      "fills": [{"name": "Garage pad", "length_ft": "24'-0\"", "width_ft": "24'-0\"", "depth_ft": "1'-6\""}],
      "grading": [{"name": "Yard", "length_ft": "60'-0\"", "width_ft": "40'-0\""}],
      "trenches": [{"name": "Water", "length_ft": "85'-0\""}, {"name": "Power", "length_ft": "40'-0\""}],
      "silt_fence": [{"name": "Perimeter", "length_ft": "320'-0\""}]}
EX_VALUES = {"cut_cy": "320.00", "fill_cy": "32.00", "grade_sqft": "2400.00", "trench_lf": "125.00",
             "silt_lf": "320.00"}


def _ex(sheet_id, **over):
    body = {"excavation_sheet_id": sheet_id, **EX, "confidence": 0.8, "notes": "grading plan C-201",
            "evidence": {k: "read" for k in lx.QUESTION_IDS}}
    body.update(over)
    return json.dumps(body)


def test_excavation_maths():
    assert lx.quantities_from_reading(lx.parse_excavation_reading(_ex(1), 1)) == {"values": EX_VALUES}


@pytest.mark.parametrize("over", [{"digs": [{"name": "B", "length_ft": "40'-0\"", "width_ft": "27'-0\""}]},
                                  {"trenches": "long"}, {"fills": [{"length_ft": "some", "width_ft": "1'-0\"",
                                                                    "depth_ft": "1'-0\""}]}])
def test_excavation_bad_readings_are_refused(over):
    with pytest.raises(lt.LlmTakeoffError):
        lx.parse_excavation_reading(_ex(1, **over), 1)


def test_excavation_whole_run(db, fake, tmp_path):
    p = _plans(db, tmp_path, "C-201", "GRADING PLAN")
    roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)
    fake.replies = [_ex(p["s1"])]
    rid = autorun_api.create_run(db, CTX, p["est"], p["s1"], p["vp"], "excavation", [])
    out = lx.run_llm_excavation(db, CTX, autorun_api._load_run(db, CTX, rid))
    assert out["quantities"]["values"] == EX_VALUES and len(out["measurement_ids"]) == 5
    kinds = [(r["feeds"], r["kind"], r["unit"]) for r in db.execute(
        "SELECT feeds, kind, unit FROM measurements WHERE estimate_id = ? ORDER BY id", (p["est"],))]
    assert kinds[:2] == [("cut_cy", "volume", "cy"), ("fill_cy", "volume", "cy")]


# ------------------------------------------------------------------ steel
# beams: 3 x 22 ft W10x26 = 66 lf, 1,716 lb; 2 x 14 ft W8x18 = 28 lf, 504 lb -> 94 lf, 2,220 lb
# columns: 4 x 9 ft HSS (12.21 printed) = 36 lf, 439.56 lb; 2,659.56 lb in all; 4 base plates; deck 60 x 40 = 2,400
MEMBERS = [{"kind": "beam", "mark": "B1", "size": "W10x26", "length_ft": "22'-0\"", "count": 3},
           {"kind": "beam", "mark": "B2", "size": "W8 x 18", "length_ft": "14'-0\"", "count": 2},
           {"kind": "column", "mark": "C1", "size": "HSS4x4x1/4", "weight_plf": 12.21, "length_ft": "9'-0\"",
            "count": 4}]
ST_VALUES = {"measured_lb": "2659.56", "beam_lf": "94.00", "column_lf": "36.00", "column_bases": 4,
             "deck_sqft": "2400.00"}


def _st(sheet_id, **over):
    body = {"steel_sheet_id": sheet_id, "members": MEMBERS,
            "deck": [{"name": "Roof", "length_ft": "60'-0\"", "width_ft": "40'-0\""}],
            "confidence": 0.85, "notes": "S-201 framing", "evidence": {"beam_lf": "B1, B2"}}
    body.update(over)
    return json.dumps(body)


def test_steel_maths_reads_the_weight_out_of_the_size():
    r = ls.parse_steel_reading(_st(2), 2)
    assert [m["weight_plf"] for m in r["members"]] == ["26", "18", "12.21"]
    assert ls.quantities_from_reading(r) == {"values": ST_VALUES}


@pytest.mark.parametrize("member", [
    {"kind": "column", "size": "HSS4x4x1/4", "length_ft": "9'-0\"", "count": 1},          # a tube needs its weight
    {"kind": "girder", "size": "W10x26", "length_ft": "9'-0\"", "count": 1},
    {"kind": "beam", "size": "W10x26", "length_ft": "about 9", "count": 1},
    {"kind": "beam", "size": "W10x26", "length_ft": "9'-0\"", "count": 0},
])
def test_steel_bad_members_are_refused(member):
    with pytest.raises(lt.LlmTakeoffError):
        ls.parse_steel_reading(_st(2, members=[member]), 2)


def test_steel_whole_run(db, fake, tmp_path):
    p = _plans(db, tmp_path, "S-201", "FRAMING PLAN")
    roles.update_role(db, CTX, "llm_takeoff", {"provider": "claude_api"}, confirm=True)
    fake.replies = [_st(p["s1"])]
    rid = autorun_api.create_run(db, CTX, p["est"], p["s1"], p["vp"], "steel", [])
    out = ls.run_llm_steel(db, CTX, autorun_api._load_run(db, CTX, rid))
    assert out["quantities"]["values"] == ST_VALUES and len(out["measurement_ids"]) == 5
    # approved, the measured weight is what prices the steel
    db.execute("UPDATE measurements SET status = 'approved' WHERE estimate_id = ?", (p["est"],))
    from estimator.takeoff import measurements as ms
    ans = ms.approved_answers(db, CTX, p["est"], "steel")["steel"]
    assert ans["measured_lb"] == 2659.56 and ans["beam_lf"] == 94.0 and ans["column_bases"] == 4


def test_two_sheets_of_steel_add_up_by_weight(db, tmp_path):
    """Two framing sheets' measured pounds add; an average per foot would not have."""
    p = _plans(db, tmp_path, "S-201", "FRAMING PLAN")
    for qty in ("2000", "1500"):
        db.execute("INSERT INTO measurements (company_id, estimate_id, module_id, feeds, kind, label, qty, unit,"
                   " source_object_ids, method, status, locked, proposed_by, created_at, updated_at)"
                   " VALUES ('default', ?, 'steel', 'measured_lb', 'other', 'w', ?, 'lb', '[]', 'ai', 'approved',"
                   " 0, 'llm-takeoff', ?, ?)", (p["est"], qty, NOW, NOW))
    from estimator.takeoff import measurements as ms
    assert ms.approved_answers(db, CTX, p["est"], "steel")["steel"]["measured_lb"] == 3500.0


# ------------------------------------------------------------------ triage and registries

@pytest.mark.parametrize("text, module", [
    ("excavate for a basement and haul the dirt", "excavation"),
    ("regrade the back yard and put in silt fence", "excavation"),
    ("install a steel beam to open up the kitchen wall", "steel"),
    ("structural steel and metal deck for a small warehouse", "steel"),
])
def test_triage(text, module):
    r = triage(text, get_registry())
    assert r.module_id == module, r.as_dict()


def test_registries():
    for mid in ("excavation", "steel"):
        assert mid in autorun_api.STRATEGIES and mid in TRADE_WORDS and mid in DEFAULT_SHEET_RULES
        assert mid in refs.LOAD_TRADES
    assert {i["id"] for i in refs.REFERENCE_REQUIREMENTS["excavation"]} >= {"utility_locate", "trench_protection"}
    assert {i["id"] for i in refs.REFERENCE_REQUIREMENTS["steel"]} >= {"aisc_design", "special_inspection"}
    assert DEFAULT_SHEET_RULES["steel"]["prefixes"] == ["S"]
