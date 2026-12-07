"""Set B (spec section 6.1): auto-calibrate, once per sheet type, within plus or minus 0.5 percent of the printed scale.

The printed scale comes from expected.json, not plans.DESIGN (recon section
11). Scale is real inches per paper inch: 48 for 1/4 inch = 1 ft, 240 for
1 inch = 20 ft.

Two tests per sheet type. The end-to-end test drives auto_calibrate with
confirm=True (the view already has a scale from the scale note, so confirm
is needed) and checks the final scale_ratio. The direct test drives
ai_dimensions and checks the FIND reply parsing and the ratio maths.

The fake replays the calibrate seed recording through the FIND and PIN
calls. One recording cannot supply the FIND reply plus up to 6 PIN replies
through a single-reply fake, so this fake is a call sequence: the FIND reply
first, then the pin_replies in order. Two things the seed worker flagged
are handled here and nowhere else:

* The recording FIND endpoints assume a 3600 x 2400 prepared image (100 px
  per paper inch). The app prepares 2400 x 1600, so the fake rescales the
  endpoints by the size parsed from the FIND user prompt. Without the
  rescale both dimensions would compute ratio 32 (both off by the same 1.5x
  factor, so the cross-check cannot catch it) and the test would set a
  wrong scale of 32.
* The pin_replies are centre-of-close-up placeholders (60, 60 in a 120 x
  120 close-up). The fake returns the centre of the actual close-up
  (parsed from the PIN user prompt), consuming one pin_reply per call.

The drawing own dimensions cannot calibrate these sheets: vector_dimensions
finds only one line dimension per viewport (the vertical dimensions are
stored as point objects), so auto_calibrate falls through to the AI path -
the method assertion below proves the FIND and PIN recordings were
actually exercised.

Dry mode: the seed recording is replayed. Live mode: no fake, the real key
answers the FIND and PIN calls.

Not asserted: recording currency (see test_key_autorun.py).
"""
import json
import re
from pathlib import Path

import pytest

from estimator.agents import providers
from estimator.context import personal_context
from estimator.drawing_model import engine, store
from estimator.estimating import service
from estimator.takeoff import auto_calibrate as ac
from tests.estimator.api_key.tolerances import within_scale

CTX = personal_context()
FIX = Path(__file__).resolve().parents[1] / "human" / "fixtures"
REC = Path(__file__).resolve().parents[1] / "human" / "recordings"
_FT = chr(39)
_IN = chr(34)

# (recording trade, plan-set group, sheet_no, expected labels)
SHEETS = [
    ("quarter", "A", "A-101", {"40" + _FT + "-0" + _IN, "28" + _FT + "-0" + _IN}),
    ("site", "CL", "C-101", {"80" + _FT + "-0" + _IN, "120" + _FT + "-0" + _IN}),
]


class _CalFake:
    """A call-sequence fake for auto-calibrate: one FIND reply, then the
    pin_replies in order. Same five-method contract as the off-tests fakes;
    cost is 0.0."""

    def __init__(self, reply, pin_replies):
        self.reply = reply
        self.pin_replies = list(pin_replies)
        self.find_calls = 0
        self.pin_calls = 0

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        raise AssertionError("auto-calibrate reads pictures, it must use ask_vision, not ask")

    def ask_vision(self, provider, system, user, images, model=""):
        if system == ac.FIND_SYSTEM:
            self.find_calls += 1
            m = re.search(r"This image is (\d+) x (\d+) pixels", user)
            assert m, f"FIND prompt does not name the image size: {user[:200]}"
            iw, ih = int(m.group(1)), int(m.group(2))
            dims = []
            for d in self.reply.get("dimensions") or []:
                dims.append({"text": d["text"],
                             "end1": [d["end1"][0] * iw / 3600.0, d["end1"][1] * ih / 2400.0],
                             "end2": [d["end2"][0] * iw / 3600.0, d["end2"][1] * ih / 2400.0]})
            return json.dumps({"dimensions": dims, "notes": self.reply.get("notes", "")}), {"input": 3000, "output": 200}
        if system == ac.PIN_SYSTEM:
            self.pin_calls += 1
            m = re.search(r"This (\d+) x (\d+) pixel close-up", user)
            assert m, f"PIN prompt does not name the close-up size: {user[:200]}"
            cw, ch = int(m.group(1)), int(m.group(2))
            if self.pin_replies:
                self.pin_replies.pop(0)
            return json.dumps({"x": cw / 2, "y": ch / 2}), {"input": 3000, "output": 200}
        raise AssertionError(f"unexpected calibrate system prompt: {system[:120]}")

    def cost(self, model, usage):
        return 0.0


def _printed_scale(group, sheet_no):
    """The printed scale ratio for one sheet, from expected.json: the scale
    string is like 1/4 inch = 1 ft, so ratio = real inches per paper inch."""
    sheets = json.loads((FIX / "expected.json").read_text(encoding="utf-8"))["plans"][group]
    sheet = next(s for s in sheets if s["sheet_no"] == sheet_no)
    scale = sheet["scale"][0]
    m = re.search(r"([\d/.]+)\s*" + _IN + r"\s*=\s*([\d.]+)\s*" + _FT + r"\s*-\s*([\d.]+)\s*" + _IN, scale)
    assert m, f"cannot parse printed scale {scale!r} for {sheet_no}"
    paper = m.group(1)
    paper_in = float(paper.split("/")[0]) / float(paper.split("/")[1]) if "/" in paper else float(paper)
    real_in = float(m.group(2)) * 12 + float(m.group(3))
    return real_in / paper_in


def _sheet_and_viewport(db, group, sheet_no):
    est = service.create_estimate(db, CTX, f"Key calibrate - {sheet_no}")
    eid = est["id"]
    ps = store.upload(db, CTX, eid, str(FIX / f"smith_set_{group}.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    db.commit()
    sheet_id = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND sheet_no = ?",
                          (ps, sheet_no)).fetchone()[0]
    vp_id = db.execute("SELECT id FROM viewports WHERE sheet_id = ? ORDER BY id LIMIT 1",
                       (sheet_id,)).fetchone()[0]
    return eid, sheet_id, vp_id


@pytest.mark.parametrize("trade,group,sheet_no,labels", SHEETS,
                         ids=[s[0] for s in SHEETS])
def test_key_calibrate_end_to_end(db, api_dry, trade, group, sheet_no, labels):
    expected = _printed_scale(group, sheet_no)
    eid, sheet_id, vp_id = _sheet_and_viewport(db, group, sheet_no)
    before = db.execute("SELECT scale_ratio, scale_method FROM viewports WHERE id = ?", (vp_id,)).fetchone()
    assert before["scale_ratio"] is not None, f"{sheet_no} viewport {vp_id} has no scale yet"
    ok, msg = within_scale(before["scale_ratio"], expected)
    assert ok, f"{sheet_no} viewport {vp_id} starts at the wrong scale: {msg}"
    assert before["scale_method"] == "note", f"{sheet_no} viewport scale came from {before['scale_method']}, not the note"
    fake = None
    if api_dry:
        rec = json.loads((REC / "calibrate" / f"{trade}.json").read_text(encoding="utf-8"))
        fake = _CalFake(rec["reply"], rec.get("pin_replies") or [])
        providers.set_provider(fake)
    try:
        out = ac.auto_calibrate(db, CTX, vp_id, confirm=True)
    finally:
        providers.set_provider(None)
    db.rollback()
    assert out["status"] in ("calibrated", "calibrated_unchecked"), f"{sheet_no}: {out}"
    assert out["method"] == "ai", f"{sheet_no}: method {out['method']}, the AI path was not used"
    assert out["used"]["label"] in labels, f"{sheet_no}: used {out['used']['label']}, expected one of {labels}"
    ok, msg = within_scale(out["scale_ratio"], expected)
    assert ok, f"{sheet_no}: {msg}"
    after = db.execute("SELECT scale_ratio FROM viewports WHERE id = ?", (vp_id,)).fetchone()[0]
    ok, msg = within_scale(after, expected)
    assert ok, f"{sheet_no} viewport scale after calibration: {msg}"
    if api_dry:
        assert fake.find_calls == 1, f"{sheet_no}: {fake.find_calls} FIND calls, expected 1"
        assert fake.pin_calls == 4, f"{sheet_no}: {fake.pin_calls} PIN calls, expected 4 (2 dims x 2 ends)"


@pytest.mark.parametrize("trade,group,sheet_no,labels", SHEETS,
                         ids=[s[0] for s in SHEETS])
def test_key_calibrate_ai_dimensions(db, api_dry, trade, group, sheet_no, labels):
    """The FIND reply parsing and the ratio maths on their own: two
    dimensions, both agreeing on the printed scale."""
    expected = _printed_scale(group, sheet_no)
    eid, sheet_id, vp_id = _sheet_and_viewport(db, group, sheet_no)
    vp = store._load_viewport(db, CTX, vp_id)
    sheet = store._load_sheet(db, CTX, sheet_id)
    fake = None
    if api_dry:
        rec = json.loads((REC / "calibrate" / f"{trade}.json").read_text(encoding="utf-8"))
        fake = _CalFake(rec["reply"], rec.get("pin_replies") or [])
        providers.set_provider(fake)
    try:
        dims, notes = ac.ai_dimensions(db, CTX, vp, sheet, {"provider": "claude_api"},
                                       {"id": None, "estimate_id": eid})
    finally:
        providers.set_provider(None)
    assert len(dims) == 2, f"{sheet_no}: {len(dims)} dimensions, expected 2: {dims}"
    assert {d["label"] for d in dims} == labels, f"{sheet_no}: labels {[d['label'] for d in dims]}"
    for d in dims:
        ok, msg = within_scale(d["ratio"], expected)
        assert ok, f"{sheet_no} {d['label']}: {msg}"
    assert isinstance(notes, str)
    if api_dry:
        assert fake.find_calls == 1, f"{sheet_no}: {fake.find_calls} FIND calls, expected 1"
        assert fake.pin_calls == 4, f"{sheet_no}: {fake.pin_calls} PIN calls, expected 4"
