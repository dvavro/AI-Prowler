"""§5.3 Inspector (no AI) (build step 5, the "off switches"): the code review as a person meets it.

* Off (how it ships): the estimate says once, in one line, that the Inspector can check it and where its switch is
  (I1 - before, nothing at all was shown, so nobody could find the feature; I2 - the one real place). A painting-only estimate
  says nothing (painting has no inspection checklist).
* On, with a fake provider (no API key, no cost): press Run inspection review, read ✓ / ⚠ / ✗, add the missing item -
  it lands in Other lines at the price book price.
* A recorded review for every trade with a checklist: the checklist draws for each, on one estimate.
"""
import json

import pytest
import yaml

from human import Walk

from estimator.agents import providers, roles
from estimator.context import personal_context
from estimator.estimating import inspection_refs, quick, service
from estimator.modules import get_registry

CTX = personal_context()
REG = get_registry()
ADDR = "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168"
NOW = "2026-12-05T10:00:00+00:00"


class FakeText:
    """Answers like Claude would, from a stored reply."""

    def __init__(self, reply):
        self.reply, self.calls = reply, 0

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        self.calls += 1
        return self.reply, {"input": 3000, "output": 200}

    def ask_vision(self, *a, **k):
        raise AssertionError("the inspection review must not use vision")

    def cost(self, model, usage):
        return 0.0


def _golden(mid):
    return yaml.safe_load((REG.get(mid).folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]["answers"]


def _cache_nsb(db):
    db.execute("INSERT OR IGNORE INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county,"
               " county_fips, looked_up_at) VALUES ('32168', 'New Smyrna Beach', 'Florida', 'FL', '29.0258',"
               " '-80.9270', 'Volusia County', '12127', '2026-11-18T10:00:00+00:00')")


def _estimate(db, name, mids):
    e = service.create_estimate(db, CTX, name, address=ADDR)
    for mid in mids:
        e = quick.answer(db, CTX, e["id"], mid, _golden(mid), service.get_estimate(db, CTX, e["id"])["rev"], REG)
    db.commit()
    return e["id"]


ITEMS = [
    {"id": "afci", "description": "AFCI protection on bedroom circuits", "code_ref": "210.12", "status": "flag",
     "note": "bedroom circuits not broken out"},
    {"id": "box_fill", "description": "Box fill", "code_ref": "314.16", "status": "pass", "note": ""},
    {"id": "gfci", "description": "GFCI protection in bathrooms, kitchen, garage", "code_ref": "210.8",
     "status": "missing", "note": "no GFCI outlets priced",
     "suggested_action": {"price_key": "el_gfci_ea", "quantity": 2, "unit": "ea", "description": "GFCI outlets"}},
]


def test_human_inspector_off_says_where_to_turn_it_on(page, db):
    _cache_nsb(db)
    eid = _estimate(db, "Inspector off - two trades", ["electrical", "roofing"])
    w = Walk(page, "inspector", "Inspector (off)", "feature", "off")
    w.goto(f"#/estimates/{eid}", "#lines-electrical", "open the estimate")
    assert page.locator("#inspector-off-hint").count() == 1                 # once, not once per trade
    assert page.locator("[id^=inspection-review-]").count() == 0
    # I2: it names the one place the switch is - the desktop's Estimator tab, not the web app's AI agents screen
    assert "🏗 Estimator tab → 🤖 AI agents and budget" in page.inner_text("#inspector-off-hint")
    # painting has no inspection checklist: nothing to offer
    assert "painting" not in inspection_refs.reviewable_trades()
    pid = _estimate(db, "Inspector off - painting only", ["painting"])
    w.goto(f"#/estimates/{pid}", "#lines-painting", "open a painting estimate")
    assert page.locator("#inspector-off-hint").count() == 0
    w.reached("the hint shows once and says where the switch is")


def test_human_inspector_on_run_read_and_add(page, db):
    _cache_nsb(db)
    fake = FakeText(json.dumps({"checklist": ITEMS}))
    providers.set_provider(fake)
    try:
        roles.update_role(db, CTX, "inspector", {"provider": "claude_api"}, confirm=True)
        db.commit()
        eid = _estimate(db, "Inspector on - electrical", ["electrical"])
        w = Walk(page, "inspector", "Inspector (recorded reply)", "feature", "on")
        w.goto(f"#/estimates/{eid}", "#inspection-run-electrical", "open the estimate")
        assert page.locator("#inspector-off-hint").count() == 0
        assert not page.is_disabled("#inspection-run-electrical")
        w.click("#inspection-run-electrical", "#inspection-checklist-electrical", "run the review", "electrical")
        assert fake.calls == 1
        card = page.inner_text("#inspection-checklist-electrical")
        for word in ("AFCI", "Box fill", "GFCI"):
            assert word in card, (word, card)
        for icon in ("✓", "⚠", "✗"):
            assert icon in card, (icon, card)
        w.click("[data-inspection-add=gfci]", None, "add the missing GFCI outlets", "checklist")
        page.wait_for_timeout(1200)
        db.rollback()
        lines = [tuple(r) for r in db.execute(
            "SELECT li.description, li.quantity, li.unit_cost_cents FROM line_items li JOIN trade_sections ts"
            " ON ts.id = li.trade_section_id WHERE ts.estimate_id = ? AND ts.module_id = 'custom'", (eid,))]
        assert ("GFCI outlets", "2", 2200) in lines, lines                  # the price book's $22.00 each
        w.reached("review run, read and the missing item added at its book price")
    finally:
        providers.set_provider(None)


def test_human_every_trade_with_a_checklist_shows_it(page, db):
    mids = inspection_refs.reviewable_trades()
    assert len(mids) >= 19, mids
    eid = _estimate(db, "Every reviewable trade", mids)
    for mid in mids:
        items = [{"id": mid + "_ok", "description": f"{mid} item that passes", "code_ref": "1", "status": "pass",
                  "note": ""},
                 {"id": mid + "_check", "description": f"{mid} item to verify", "code_ref": "2", "status": "flag",
                  "note": "verify with the AHJ"}]
        db.execute("INSERT INTO inspection_reviews (company_id, estimate_id, module_id, zip_code, jurisdiction_json,"
                   " nec_edition, checklist_json, status, created_by, created_at) VALUES ('default', ?, ?, '32168',"
                   " '{}', '2020', ?, 'complete', 'owner', ?)", (eid, mid, json.dumps(items), NOW))
    db.commit()
    w = Walk(page, "inspector", "Inspector (every trade)", "feature", "all")
    w.goto(f"#/estimates/{eid}", f"#inspection-checklist-{mids[-1]}", "open the estimate")
    missing = [m for m in mids if page.locator(f"#inspection-checklist-{m}").count() != 1]
    assert not missing, missing
    for m in mids:
        text = page.inner_text(f"#inspection-checklist-{m}")
        assert "item that passes" in text and "item to verify" in text, (m, text)
    w.reached(f"{len(mids)} checklists drawn")
