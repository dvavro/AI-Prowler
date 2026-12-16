"""2026-12-04 (David approved the UX review's U1-U7, human-style test plan §12): the Director's next step has a version
for people (`show`, `show_waiting`, `notices`, `sample_items`, `offer_options`) beside the AI's `say`, which keeps
its tool arguments for the AI."""
import re

from estimator.context import personal_context
from estimator.director import engine
from estimator.modules import get_registry

CTX = personal_context()
TOOL = re.compile(r"\b[a-z][a-z_]*=(?:true|false|\{)")


def _quote(db, request="pressure wash", answers=None):
    return engine.start(db, CTX, request, registry=get_registry(), answers=answers or {"driveway_sqft": 1000})


def test_approve_step_speaks_to_the_person(db):  # U2, U3, U5, U6
    ns = _quote(db)["next_step"]
    assert ns["stage"] == "approve"
    assert "confirm_sample_prices=true" in ns["say"]                    # the AI still gets its arguments
    show = ns["show"]
    assert not TOOL.search(show)
    assert show == ("Check the lines, tick Use the sample prices anyway, then press ✓ Approve. " + "AI can make mistakes — check the numbers before you approve.")
    assert len(re.findall(r"[.!?](?:\s|$)", show)) == 2                  # the action, then the AI-mistakes warning
    assert "owner or reviewer" not in show
    # the rest are notices, the sample prices named by their line, never by price-book key
    assert ns["sample_items"] and all("_" not in s for s in ns["sample_items"])
    assert any("sample prices" in n for n in ns["notices"])
    assert not any("pw_" in n or TOOL.search(n) for n in ns["notices"])
    assert any("one-tap limit" in n for n in ns["notices"])             # $150 is over the $100 quick limit
    assert "owner" in ns["show_waiting"] and not TOOL.search(ns["show_waiting"])


def test_options_are_offered_with_a_button(db):  # U1
    ns = _quote(db)["next_step"]
    assert ns["offer_options"] == ["pressure_washing"]
    r = engine.next_step(db, CTX, _quote(db)["job"]["id"], scenarios=True, registry=get_registry())
    assert len(r["scenarios"]) >= 2
    assert r["next_step"]["offer_options"] == []                         # priced once: no button again
    # a service without good / better / best offers nothing
    assert _quote(db, "house cleaning", {"bedrooms": 3, "bathrooms": 2, "sqft": 1800})["next_step"]["offer_options"] == []


def test_send_step_speaks_to_the_person(db, fake_host):  # U7
    r = _quote(db)
    r = engine.next_step(db, CTX, r["job"]["id"], approve=True, confirm_sample_prices=True, registry=get_registry())
    ns = r["next_step"]
    assert "send=true" in ns["say"] and "as HTML" in ns["say"]          # the AI's text is unchanged
    assert "Enter the customer's email and press 📨 Send the quote." in ns["show"]
    assert ns["show"].endswith("AI can make mistakes — check the quote before sending it.")
    assert "HTML" not in ns["show"] and not TOOL.search(ns["show"])


def _trade(db):
    return engine.start(db, CTX, "asphalt driveway", registry=get_registry(), module_id="asphalt",
                        answers={"area_sqft": 600, "work": "new", "thickness_in": 2, "base_in": 6})


def test_review_step_speaks_to_the_person(db):  # T1, T2, T4 (2026-12-04)
    r = _trade(db)
    ns = r["next_step"]
    assert ns["stage"] == "review", ns["stage"]
    assert "reviewed=true" in ns["say"]                                   # the AI's text keeps its arguments
    assert ns["show"] == "Check the lines and the notes below, tick Use the sample prices anyway, then press ✓ Sign off and approve. AI can make mistakes — check the numbers before you approve."
    assert ns["show_waiting"].startswith("Waiting for owner or manager or staff to check this $")
    assert ns["notices"][0].startswith(ns["notices"][0].split(" is over")[0]) and "review limit" in ns["notices"][0]
    assert any(n.startswith("Reminders for Asphalt Paving: ") for n in ns["notices"])   # one line per trade
    assert sum(n.count("Asphalt Paving:") for n in ns["notices"]) == 1               # the name once, not per reminder
    # the margin warning is for roles that may see margins only (its own key, which the web API drops for the others);
    # the page links it to Settings (T4)
    assert any("markups" in n for n in ns["cost_notices"]) and not any("Margin" in n for n in ns["notices"])
    assert ns["sample_prices"] and ns["sample_items"] and ns["offer_options"] == ["asphalt"]
    assert not any(TOOL.search(n) for n in ns["notices"]) and not TOOL.search(ns["show"])


def test_field_role_never_sees_the_margin(db):  # found by the human-style field-role check, 2026-12-04
    """What the web API sends a role that may not see margins carries no margin or cost warning anywhere: not in the
    notices, not in the AI's text, not in the findings."""
    import json
    from estimator.api.router import redact
    ns = _trade(db)["next_step"]
    assert "Margin before tax" in json.dumps(ns)                           # an owner's copy has it
    field = json.dumps(redact(ns, False))
    assert "Margin before tax" not in field and "margin" not in field.lower() and "unit cost" not in field.lower()
    assert json.loads(field)["say"] == ns["show"]                         # the people text, not the AI's


def test_owner_signs_off_and_approves_in_one_step(db, fake_host):  # T1
    r = _trade(db)
    r = engine.next_step(db, CTX, r["job"]["id"], reviewed=True, approve=True, confirm_sample_prices=True,
                         registry=get_registry())
    assert r["next_step"].get("bid_id"), r["next_step"]                  # straight to the quote, no approve step


def test_more_options_flag(db):  # T5
    from estimator.modules.registry import ManifestError, _parse_question as _question
    sd = {q.id: q for q in get_registry().get("siding").questions}
    assert {k for k, q in sd.items() if q.more} == {"outside_corners", "inside_corners", "soffit_depth", "house_wrap",
                                                    "permit", "inspections", "equip_days"}
    assert sd["permit"].as_dict()["more"] is True and "more" not in sd["wall_sqft"].as_dict()
    import pytest
    with pytest.raises(ManifestError, match="required question"):
        _question({"id": "x", "type": "number", "required": True, "more": True}, "test")


def test_someone_who_cant_approve_is_told_who_does(db):  # U5: the page shows show_waiting to the other roles
    ns = _quote(db)["next_step"]
    assert ns["approver_roles"] and "field" not in ns["approver_roles"]
    assert re.fullmatch("Waiting for " + " or ".join(ns["approver_roles"]) + r" to approve this \$[\d,]+\.\d\d estimate\.",
                        ns["show_waiting"]), ns["show_waiting"]
