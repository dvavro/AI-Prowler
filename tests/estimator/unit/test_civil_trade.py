"""The civil construction trade (2026-12-23, David: "there should be a civil construction trade, can you create one, as this project is for drainage")."""
import pytest
import yaml

from estimator.agent_manager.configs import DEFAULT_SHEET_RULES
from estimator.context import personal_context
from estimator.director.triage import triage
from estimator.drawing_model import store
from estimator.estimating import inspection_refs, quick, service
from estimator.modules.registry import ModuleRegistry
from estimator.takeoff import measurements

CTX = personal_context()
REG = ModuleRegistry().load()
MOD = REG.get("civil")
GOLDEN = yaml.safe_load((MOD.folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))


@pytest.mark.parametrize("case", GOLDEN, ids=lambda c: c["name"][:40])
def test_priced_as_worked_out_by_hand(db, case):
    e = service.create_estimate(db, CTX, "Drainage")
    e = quick.answer(db, CTX, e["id"], "civil", case["answers"], e["rev"], REG)
    got = {ln["calc"]["rule"]: ln["total_cents"] for ln in e["sections"][0]["lines"]}
    assert got == case["expected_lines"] and sum(got.values()) == case["expected_total_cents"] == e["totals"]["total_cents"]


@pytest.mark.parametrize("text,module", [
    ("storm sewer for a new school", "civil"), ("lay 1200 ft of water main with 3 hydrants", "civil"), ("replace a culvert under the road", "civil"),
    ("site utilities and storm drainage", "civil"), ("water heater replacement", "plumbing"), ("dig a trench and haul fill dirt", "excavation")])
def test_words_find_the_trade(text, module):
    assert triage(text, REG).module_id == module


def test_everything_a_trade_has(db):
    assert MOD.category == "construction" and MOD.notes and all("(sample)" in str(p) for p in (MOD.folder / "pricing_defaults.csv").read_text().splitlines()[1:])
    assert "C" in DEFAULT_SHEET_RULES["civil"]["prefixes"] and inspection_refs.trade_code("civil", "TX", "Texas").endswith("(with its state and local amendments)")


def test_a_pipe_measured_on_a_profile_fills_its_size(db, tmp_path):
    e = service.create_estimate(db, CTX, "Drainage")["id"]
    f = tmp_path / "p.dxf"
    f.write_text("0\nSECTION\n2\nENTITIES\n0\nENDSEC\n0\nEOF\n")
    ps = store.upload(db, CTX, e, str(f), confirm=True)["plan_set_id"]
    store.save_results(db, CTX, ps, {"sheets": [{"page_no": 1, "sheet_no": "85", "title": "STORM SEWER PROFILE - LINE G", "discipline": "civil", "units": "paper_in",
                                                 "width": 36, "height": 24, "viewports": [{"key": "m", "scale_note": "HORIZONTAL/VERTICAL = 20'/2'"}]}]}, "fake")
    vp = db.execute("SELECT id FROM viewports").fetchone()[0]
    m = measurements.manual(db, CTX, e, "civil", feeds="storm_36_lf", viewport_id=vp, geometry={"type": "line", "points": [[2, 5], [8, 4]]}, confirm=True)
    assert m["measurement"]["qty"] == "120.02" and m["measurement"]["unit"] == "lf"
