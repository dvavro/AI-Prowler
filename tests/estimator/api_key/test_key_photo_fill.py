"""Set B (spec section 6.1): quick estimate from a photo of a drawing, for roofing, flooring and fencing.

Photo fill is services-only (fill refuses trades), so each test drives the
real service module the seed recording names: roofing reads the A-301 roof
plan as pressure_washing, flooring reads the A-101 floor plan as
carpet_cleaning, fencing reads the C-101 site plan as pressure_washing.

The spec fixture PNG does not exist as a checked-in file. The fixture sheet
PNGs are the plan images themselves (A-301, A-101, C-101, rendered by the
plan engine after upload), so the test passes the rendered sheet image as
the photo, through crops.prepare whole-sheet - the same preparation the app
uses for AI images.

Dry mode: the seed recording for the trade is replayed through a local
dict-tolerant fake (conftest fake_provider_for only accepts string replies).
Live mode: no fake, the real key answers.

Passes when: the answers are within tolerance of the drawing printed
sizes, the fencing fence_lf stays not shown (it is not a pressure washing
answer), the summary mentions the drawing, and nothing is priced or saved.

Not asserted: recording currency (see test_key_autorun.py).
"""
import base64
import json
from pathlib import Path

import pytest

from estimator.agents import providers
from estimator.context import personal_context
from estimator.drawing_model import crops, engine, store
from estimator.estimating import photo_fill, service
from tests.estimator.api_key.tolerances import within_count, within_length_area

CTX = personal_context()
FIX = Path(__file__).resolve().parents[1] / "human" / "fixtures"
REC = Path(__file__).resolve().parents[1] / "human" / "recordings"

# (recording trade, service module, plan-set group, sheet_no, {answer: known value})
CASES = [
    ("roofing", "pressure_washing", "A", "A-301",
     {"roof_sqft": 1408.0, "roof_type": "shingle", "house_size": "small"}),
    ("flooring", "carpet_cleaning", "A", "A-101", {"rooms": 5, "stairs": 0}),
    ("fencing", "pressure_washing", "CL", "C-101",
     {"driveway_sqft": 600.0, "house_size": "small"}),
]


class _DictFake:
    """Replays one dict recording reply. Same five-method contract as the
off-tests fakes; cost is 0.0."""

    def __init__(self, reply):
        self.reply = reply
        self.calls = []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        raise AssertionError("photo fill reads pictures, it must use ask_vision, not ask")

    def ask_vision(self, provider, system, user, images, model=""):
        self.calls.append(("ask_vision", provider, system, user, len(images), model))
        return json.dumps(self.reply), {"input": 3000, "output": 200}

    def cost(self, model, usage):
        return 0.0


def _check_answer(trade, key, actual, expected):
    if isinstance(expected, str):
        assert str(actual).lower() == expected.lower(), f"{trade} {key}: got {actual!r}, expected {expected!r}"
        return
    if key in ("rooms", "stairs"):
        ok, msg = within_count(actual, expected)
    else:
        ok, msg = within_length_area(actual, expected)
    assert ok, f"{trade} {key}: {msg}"


@pytest.mark.parametrize("trade,module_id,group,sheet_no,expected", CASES,
                         ids=[c[0] for c in CASES])
def test_key_photo_fill(db, api_dry, trade, module_id, group, sheet_no, expected):
    est = service.create_estimate(db, CTX, f"Key photo fill - {trade}")
    eid = est["id"]
    ps = store.upload(db, CTX, eid, str(FIX / f"smith_set_{group}.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    db.commit()
    sheet_id = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND sheet_no = ?",
                          (ps, sheet_no)).fetchone()[0]
    prep = crops.prepare(db, CTX, sheet_id, purpose="Key photo fill: read the drawing for a quick estimate",
                         provider="claude_api", whole_sheet=True, user_asked=True)
    png = Path(prep["file_path"]).read_bytes()
    assert png[:8] == b"\x89PNG\r\n\x1a\n", f"{sheet_no} prepared image is not a PNG: {prep['file_path']}"
    image = "data:image/png;base64," + base64.b64encode(png).decode("ascii")
    before = db.execute("SELECT COUNT(*) FROM estimates").fetchone()[0]
    fake = None
    if api_dry:
        rec = json.loads((REC / "photo_fill" / f"{trade}.json").read_text(encoding="utf-8"))
        assert rec.get("module_id") == module_id, (
            f"{trade} recording names module {rec.get('module_id')}, test drives {module_id}")
        fake = _DictFake(rec["reply"])
        providers.set_provider(fake)
    try:
        out = photo_fill.fill(db, CTX, module_id, [image],
                              note=f"photo of the {sheet_no} plan for a quick estimate")
    finally:
        providers.set_provider(None)
    db.rollback()
    assert out["ok"], f"{trade} fill failed: {out}"
    assert out["module_id"] == module_id, f"{trade} fill answered for {out['module_id']}"
    answers = out.get("answers") or {}
    for key, want in expected.items():
        assert key in answers, f"{trade}: answer {key} is missing: {answers}"
        _check_answer(trade, key, answers[key], want)
    if trade == "fencing":
        assert "fence_lf" not in answers, f"fencing: fence_lf leaked into the answers: {answers}"
        assert "fence_lf" in (out.get("not_shown") or []), (
            f"fencing: fence_lf is not in not_shown: {out.get('not_shown')}")
    summary = (out.get("summary") or "").lower()
    assert "plan" in summary or "drawing" in summary or sheet_no.lower() in summary, (
        f"{trade}: summary does not mention the drawing: {out.get('summary')}")
    assert db.execute("SELECT COUNT(*) FROM estimates").fetchone()[0] == before, "fill saved an estimate"
    assert db.execute("SELECT COUNT(*) FROM measurements WHERE estimate_id = ?", (eid,)).fetchone()[0] == 0, (
        "fill priced measurements")
    if api_dry:
        assert len(fake.calls) == 1, f"{trade}: {len(fake.calls)} AI calls, expected 1"
