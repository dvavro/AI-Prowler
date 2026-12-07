"""Set B (spec section 6.1): Reviewer, Bid Writer and Follow-up, against the seed recordings.

Reviewer (What changed since I left?): the reader visits, three other
people act on the estimate, the reader asks what changed. The summary must
mention the people and the changes, and no money. Driven in-process and
through the web app (the button path exists for the Reviewer).

Bid Writer (draft a quote message) and Follow-up (draft a follow-up): the
draft must name the customer and the project, with no made-up prices. These
have no web-app path - the queue and MCP path is the only way the app runs
them - so they are driven the way the app does (queue.draft_now and
queue._enqueue plus queue._run_one).

Not tested: write a better scope summary. That is deterministic, not AI -
there is no such endpoint.

Dry mode: the seed recordings are replayed through conftest
fake_provider_for (the text recordings store string replies, so the harness
fake works here). Live mode: no fake, the real key answers.

Not asserted: recording currency (see test_key_autorun.py).
"""
import json
import re
import sys
from dataclasses import replace
from pathlib import Path

import pytest
import yaml

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "human"))
from human import Walk  # noqa: E402

from estimator.agents import providers, queue, roles
from estimator.bids import service as bids
from estimator.collab import mark_seen, since_i_left
from estimator.context import personal_context
from estimator.drawing_model import engine, store
from estimator.estimating import quick, service
from estimator.modules import get_registry
from e2e_helpers import dismiss_tour  # noqa: E402

CTX = personal_context()
REG = get_registry()
ADDR = "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168"
FIX = Path(__file__).resolve().parents[1] / "human" / "fixtures"
NOW = "2026-12-05T10:00:00+00:00"


def _golden(mid):
    return yaml.safe_load((REG.get(mid).folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]["answers"]


def _priced(db, name, mids):
    e = service.create_estimate(db, CTX, name, address=ADDR)
    for mid in mids:
        e = quick.answer(db, CTX, e["id"], mid, _golden(mid), service.get_estimate(db, CTX, e["id"])["rev"], REG)
    db.commit()
    return e["id"]


def _refresh_role(db, role, api_dry):
    """In dry mode the harness forces the role to claude_api before the test;
    re-save it once the fake is installed so ready recomputes True (the
    off-test pattern). In live mode the user role is already ready."""
    if api_dry:
        roles.update_role(db, CTX, role, {"provider": "claude_api"}, confirm=True)
        db.commit()


def _seed_feed(db, eid):
    """The reader visits, then Maria approves the electrical counts, Ed adds
    the roofing measurements, and Pat comments on sheet A-101."""
    ps = store.upload(db, CTX, eid, str(FIX / "smith_set_A.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    db.commit()
    sheet_id = db.execute("SELECT id FROM sheets WHERE plan_set_id = ? AND sheet_no = ?",
                          (ps, "A-101")).fetchone()[0]
    mark_seen(db, CTX, eid)
    maria = replace(CTX, user_id="maria", role="manager")
    ed = replace(CTX, user_id="ed", role="manager")
    pat = replace(CTX, user_id="pat", role="field")
    service._log(db, maria, eid, "measurement_approved",
                 after={"module_id": "electrical", "label": "Outlets (AI)", "qty": "12", "feeds": "outlets"})
    service._log(db, ed, eid, "measurement_added",
                 after={"module_id": "roofing", "label": "Roof area (AI)", "qty": "1408", "feeds": "roof_area_sqft"})
    service._log(db, pat, eid, "comment_added",
                 after={"sheet_id": sheet_id, "sheet_no": "A-101", "text": "how many kitchen outlets?"})
    db.commit()
    return sheet_id


def test_key_text_reviewer(db, api_dry, fake_provider_for):
    eid = _priced(db, "Key reviewer - Smith residence", ["electrical", "roofing"])
    _seed_feed(db, eid)
    fake = None
    if api_dry:
        fake = fake_provider_for("text", "reviewer")
        _refresh_role(db, "reviewer", api_dry)
    out = since_i_left(db, CTX, eid)
    db.rollback()
    assert out["by"] == "ai", f"summary by {out['by']}, expected the AI: {out}"
    summary = out["summary"] or ""
    for name in ("Maria", "Ed", "Pat"):
        assert name in summary, f"summary does not mention {name}: {summary}"
    for money in ("$", "price", "cost"):
        assert money.lower() not in summary.lower(), f"summary mentions money ({money}): {summary}"
    if api_dry:
        assert len(fake.calls) == 1, f"{len(fake.calls)} AI calls, expected 1"
        user = fake.calls[0][3]
        for actor in ("maria", "ed", "pat"):
            assert actor in user.lower(), f"the AI was not shown {actor} change: {user[:600]}"


def test_key_text_reviewer_ui(db, page, api_dry, fake_provider_for):
    """The same question through the web app: open the project, ask what
    changed since I left, read the summary."""
    eid = _priced(db, "Key reviewer UI - Smith residence", ["electrical", "roofing"])
    _seed_feed(db, eid)
    if api_dry:
        fake_provider_for("text", "reviewer")
        _refresh_role(db, "reviewer", api_dry)
    w = Walk(page, "text", "What changed since I left", "feature", "on")
    w.goto(f"#/projects/{eid}", "#change-feed", "open the project")
    dismiss_tour(page)
    w.click("#change-feed summary", "#since-i-left", "open What changed", "feed")
    w.click("#since-i-left", "#change-summary", "ask what changed", "feed")
    page.wait_for_selector("#change-summary:has-text('Summary by')", timeout=15000)
    text = page.inner_text("#change-summary")
    assert "Summary by" in text, f"no summary shown: {text[:400]}"
    for name in ("Maria", "Ed", "Pat"):
        assert name in text, f"shown summary does not mention {name}: {text[:600]}"
    assert "$" not in text, f"shown summary mentions money: {text[:600]}"
    w.reached("the summary names Maria, Ed and Pat, with no money")


def test_key_text_bid_writer(db, api_dry, fake_provider_for):
    eid = _priced(db, "Smith residence", ["roofing", "electrical", "concrete"])
    fake = None
    if api_dry:
        fake = fake_provider_for("text", "bid_writer")
        _refresh_role(db, "bid_writer", api_dry)
    out = queue.draft_now(db, CTX, eid)
    db.rollback()
    assert "draft" in out, f"no draft was written: {out}"
    draft = out["draft"]
    assert "Smith residence" in draft.get("scope_text", ""), f"scope does not name the project: {draft}"
    for field in ("scope_text", "inclusions", "exclusions"):
        assert "$" not in (draft.get(field) or ""), f"{field} invents a price: {draft.get(field)}"
    if api_dry:
        assert len(fake.calls) == 1, f"{len(fake.calls)} AI calls, expected 1"


def test_key_text_follow_up(db, api_dry, fake_provider_for):
    eid = _priced(db, "Smith residence", ["roofing", "electrical", "concrete"])
    rev = service.get_estimate(db, CTX, eid)["rev"]
    service.set_status(db, CTX, eid, rev, "approved")
    bid = bids.generate(db, CTX, eid, customer={"name": "Smith", "email": "smith@example.com"})
    bid_id = bid["id"]
    # bids.send would actually email: mark the bid sent by hand, the way test
    # seeding marks things, and say so. The follow-up is then due for it.
    db.execute("UPDATE bids SET status = ?, sent_at = ? WHERE id = ?", ("sent", NOW, bid_id))
    db.commit()
    task_id = queue._enqueue(db, CTX, "follow_up", f"follow:{bid_id}:2026-12-05", bid_id=bid_id)
    assert task_id, "the follow-up was not queued"
    task = dict(db.execute("SELECT * FROM agent_tasks WHERE id = ?", (task_id,)).fetchone())
    fake = None
    if api_dry:
        fake = fake_provider_for("text", "follow_up")
        _refresh_role(db, "follow_up", api_dry)
    cfg = queue._role_provider(db, CTX.company_id, "follow_up")
    out = queue._run_one(db, CTX, task, cfg, REG)
    db.rollback()
    assert out.get("state") == "done", f"follow-up task state {out.get('state')}: {out.get('error')}"
    result = json.loads(db.execute("SELECT result_json FROM agent_tasks WHERE id = ?",
                                   (task_id,)).fetchone()[0] or "{}")
    actions = result.get("actions") or []
    assert len(actions) == 1 and actions[0].get("action") == "draft_message", f"actions {actions}"
    message = actions[0]
    assert "Smith residence" in message.get("subject", "") or "Smith residence" in message.get("body", ""), (
        f"follow-up does not name the project: {message}")
    assert "$" not in (message.get("subject", "") + message.get("body", "")), f"follow-up invents a price: {message}"
    assert not re.search(r"Q-\d", message.get("subject", "") + message.get("body", "")), (
        f"follow-up invents a quote number: {message}")
    if api_dry:
        assert len(fake.calls) == 1, f"{len(fake.calls)} AI calls, expected 1"
