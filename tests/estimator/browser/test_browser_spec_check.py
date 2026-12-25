"""Spec check card on the Estimate page (2026-12-23, David): add two spec revisions and an addendum, see what changed, see what it
does to the price, take a suggestion, and answer "remember these changes?".

    run_tests_estimator.bat browser -k spec_check [--human]

The comparison is the real one; a fake provider answers for the AI, so nothing costs anything.
"""
import json
import os
from pathlib import Path

import pytest

from e2e_helpers import dismiss_tour
from estimator.agents import providers, roles
from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.estimating import spec_check as sc

CTX = personal_context()
OLD = """SECTION 07 31 13 ASPHALT SHINGLES
PART 1 GENERAL
1.1 SUMMARY
A. Provide architectural asphalt shingles over synthetic underlayment on all sloped roofs of the building.
B. The contractor shall submit shingle samples for color selection before ordering any material.
1.2 WARRANTY
A. Provide a 5 year workmanship warranty signed by the roofing contractor for the full roof area.
"""
NEW = OLD.replace("Provide architectural asphalt shingles", "Provide standing seam metal roofing").replace("a 5 year", "a 10 year") + \
    "B. Provide two snow guards per rafter above the main entrance door.\n"
ADD = ("ADDENDUM NO. 1\n1. Section 07 31 13, Paragraph 1.2.A: Delete “5 year” and insert “10 year”.\n"
       "2. Section 07 31 13, Paragraph 1.1.B: Replace “shingle samples” with “full size samples”.\n")


class Fake:
    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        import re
        ref = {w: re.search(r"(#\d+) [^#]*?" + w, user, re.S)[1] for w in ("metal", "10", "snow guards")}
        return json.dumps({"items": [
            {"refs": [ref["metal"]], "trade": "roofing", "status": "different", "what": "The roof is now standing seam metal, not shingles", "note": "07 31 13, 1.1.A",
             "action": {"type": "answers", "module_id": "roofing", "answers": {"material": "metal"}}},
            {"refs": [ref["snow guards"]], "trade": "roofing", "status": "missing", "what": "Snow guards above the entrance", "note": "07 31 13, 1.2.B",
             "action": {"type": "add_line", "price_key": "", "description": "Snow guards", "quantity": 12, "unit": "ea"}, "learned": ["L1"]},
            {"refs": [ref["10"], "A2"], "trade": "roofing", "status": "check", "what": "10 year workmanship warranty and full size samples", "note": "Ask the supplier", "action": None}],
            "no_effect": []}), {"input": 3000, "output": 200}

    def ask_vision(self, *a, **k):
        raise AssertionError("no pictures changed")

    def cost(self, model, usage):
        return 0.01


@pytest.fixture
def est(db, monkeypatch):
    service.save_markups(db, CTX, overhead_pct="0.1", profit_pct="0.1", tax_pct="0", taxable_kinds=("material",))
    e = service.create_estimate(db, CTX, "Clubhouse roof")
    e = quick.answer(db, CTX, e["id"], "roofing", {"roof_area_sqft": 2000, "pitch": "5/12", "material": "architectural"}, e["rev"])
    roles.update_role(db, CTX, "inspector", {"provider": "claude_api"}, confirm=True)
    db.commit()
    providers.set_provider(Fake())
    monkeypatch.setattr(sc, "LEARN", lambda *a: None)
    monkeypatch.setattr(sc, "LESSONS", lambda q, n: [{"learning_id": "a", "title": "Clips on every guard", "content": "Stainless", "similarity": 0.9}])
    yield e
    providers.set_provider(None)


def _shot(page, name):
    d = os.environ.get("SPEC_CHECK_SHOTS")
    if d:
        page.locator("#spec-check").screenshot(path=str(Path(d) / f"{name}.png"))


def test_spec_change_to_price(page, est, tmp_path):
    files = {}
    for n, t in (("Spec rev A.txt", OLD), ("Spec rev B.txt", NEW), ("Addendum 1.txt", ADD)):
        files[n] = tmp_path / n
        files[n].write_text(t, encoding="utf-8")
    page.goto(page.base + f"#/estimates/{est['id']}")
    page.wait_for_selector("#spec-step-base")
    dismiss_tour(page)
    assert "Start here" in page.inner_text("#spec-step-base") and "inside the new spec? Don't add it here" in page.inner_text("#spec-step-addenda")
    _shot(page, "1_empty")
    page.set_input_files("#spec-add-base", str(files["Spec rev A.txt"]))
    page.wait_for_selector("#spec-step-base [data-spec-doc]")
    assert "checked against everything it asks for" in page.inner_text("#spec-will")
    page.set_input_files("#spec-add-new", str(files["Spec rev B.txt"]))
    page.wait_for_selector("#spec-step-new [data-spec-doc]")
    page.set_input_files("#spec-add-addendum", str(files["Addendum 1.txt"]))
    page.wait_for_selector("[data-spec-addendum]")
    assert "compares Spec rev A.txt with Spec rev B.txt and checks Addendum 1.txt" in page.inner_text("#spec-will")
    _shot(page, "2_ready")
    page.click("#spec-run")
    page.wait_for_selector("#spec-summary", timeout=60_000)
    assert "2 sentences changed, 1 sentence added" in page.inner_text("#spec-summary")
    assert "[5 -> 10]" in page.inner_text("#spec-points")
    assert page.get_attribute("[data-spec-instruction='2']", "data-status") == "not_done"
    assert "NOT in the new spec" in page.inner_text("[data-spec-instruction='2']")
    assert "2 changes are in the new spec but in no addendum" in page.inner_text("#spec-uncovered")
    page.click("#spec-changes summary")
    assert page.locator("#spec-changes ins").first.is_visible()
    assert page.is_checked("#spec-learnings")
    page.click("#spec-impact-run")
    page.wait_for_selector("#spec-impact")
    assert "Clips on every guard" in page.inner_text("[data-spec-learned='2']") and "Clips on every guard" in page.text_content("#spec-learnings-used")
    total = page.inner_text("#spec-impact-total")
    assert "If you take every priced suggestion" in total and "+$" in total and "2 items aren't in that price yet" in total
    assert "Change it" in page.inner_text("[data-spec-item='1']") and "needs a price" in page.inner_text("[data-spec-item='2']")
    _shot(page, "3_result")
    page.click("[data-spec-apply='2']")
    page.click("[data-spec-pick-go='2']")
    assert "Type the unit cost" in page.inner_text("[data-spec-item='2']")
    page.fill("[data-spec-cost='2']", "$15")
    page.click("[data-spec-pick-go='2']")
    page.wait_for_selector("[data-spec-item='2'] .status")
    assert "Snow guards" in page.inner_text("#lines-custom")
    page.click("[data-spec-apply='1']")
    page.wait_for_selector("[data-spec-item='1'] .status")
    assert "Spec rev B.txt" in page.inner_text("#spec-up-to-date") and page.locator("#spec-earlier").count() == 0
    # a third spec: still compared with A, because the warranty is open; then the person says the estimate follows B
    files["C"] = tmp_path / "Spec rev C.txt"
    files["C"].write_text(NEW + "C. Provide lightning protection for the whole roof of the building.\n", encoding="utf-8")
    page.click("#spec-step-new details summary")
    page.set_input_files("#spec-add-new", str(files["C"]))
    page.wait_for_selector("#spec-held")
    assert "Spec rev A.txt" in page.inner_text("#spec-step-base") and "Spec rev C.txt" in page.inner_text("#spec-step-new")
    assert "Below is your last check" in page.inner_text("#spec-earlier")
    assert page.locator("#spec-up-to-date").count() == 0, "C could be marked done without being checked"
    _shot(page, "4_third")
    page.click("#spec-others [data-spec-use-base]")
    page.wait_for_selector("#spec-held", state="detached")
    assert "Spec rev B.txt" in page.inner_text("#spec-step-base")
    page.click("#spec-learn-yes")
    page.wait_for_selector("#spec-learned")
    assert "Remembered" in page.inner_text("#spec-learned")
    page.reload()
    page.wait_for_selector("#spec-learn")
    assert "remembers these changes" in page.inner_text("#spec-learn")


def test_on_a_phone_nothing_runs_off_the_side(page, db, est):
    d = sc.folder(est["id"])
    d.mkdir(parents=True, exist_ok=True)
    for n, t in (("a.txt", OLD), ("b.txt", NEW)):
        (d / n).write_text(t, encoding="utf-8")
        sc.add_document(db, CTX, est["id"], str(d / n))
    c = sc.start(db, CTX, est["id"], "s2", "s1", wait=60)
    sc.run_impact(db, CTX, est["id"], c["id"])
    db.commit()
    page.set_viewport_size({"width": 390, "height": 840})
    page.goto(page.base + f"#/estimates/{est['id']}")
    page.wait_for_selector("#spec-impact")
    dismiss_tour(page)
    box = page.eval_on_selector("#spec-check", "e => [e.scrollWidth - e.clientWidth, e.getBoundingClientRect().right - window.innerWidth]")
    _shot(page, "phone")
    assert box[0] <= 1 and box[1] <= 1, box


def test_inspector_off_says_where_and_the_chat_way(page, db, est):
    roles.update_role(db, CTX, "inspector", {"provider": "off"}, confirm=True)
    d = sc.folder(est["id"])
    d.mkdir(parents=True, exist_ok=True)
    (d / "a.txt").write_text(OLD, encoding="utf-8")
    sc.add_document(db, CTX, est["id"], str(d / "a.txt"))
    sc.start(db, CTX, est["id"], "s1", wait=60)
    db.commit()
    page.goto(page.base + f"#/estimates/{est['id']}")
    page.wait_for_selector("#spec-impact-why")
    assert page.is_disabled("#spec-impact-run") and "ask Claude" in page.inner_text("#spec-impact-why")
