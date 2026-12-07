"""Takeoff parity F5 (2026-12-03): company assemblies and starter kits.

A company assembly is the company's own priced recipe (inputs, components from the price book with quantity formulas,
options). It's checked like a module manifest on save, versioned, and applied to an estimate as lines in the estimate's
own-lines section, marked with the assembly; applying it again replaces them. Saving and applying ask first.
"""
import json
from decimal import Decimal

import pytest

from estimator.context import RequestContext, personal_context
from estimator.errors import ConfirmationRequired, InvalidInput, NotFound, PermissionDenied
from estimator.estimating import company_assemblies as ca
from estimator.estimating import service
from estimator.mcp_tools import est_tools as t
from estimator.takeoff import measurements as ms

CTX = personal_context()
FIELD = RequestContext(role="field", user_id="fred", mode="server")

DECK = {
    "name": "10x12 pressure-treated deck",
    "module_id": None,
    "description": "Ground-level deck, PT framing and decking",
    "inputs": [
        {"id": "length_ft", "label": "Length", "type": "number", "unit": "ft", "default": 12, "min": 4},
        {"id": "width_ft", "label": "Width", "type": "number", "unit": "ft", "default": 10, "min": 4},
        {"id": "stairs", "label": "Stairs?", "type": "boolean", "default": False},
        {"id": "boards", "label": "Decking", "type": "choice", "default": "pt",
         "choices": [{"value": "pt", "label": "Pressure-treated", "factor": 1},
                     {"value": "composite", "label": "Composite", "factor": 2}]},
    ],
    "components": [
        {"id": "joists", "price_key": "fr_joist_sqft", "quantity": "length_ft * width_ft"},
        {"id": "labor", "price_key": "fr_lab_floor_sqft", "quantity": "length_ft * width_ft * (1.5 if boards == 2 else 1)"},
        {"id": "hardware", "price_key": "fr_hardware_lf", "quantity": "2 * (length_ft + width_ft)", "waste": "0.05"},
        {"id": "stair", "price_key": "fl_stair_ea", "quantity": "3", "when": "stairs"},
    ],
    "options": [{"id": "good", "label": "Good: PT", "answers": {"boards": "pt"}},
                {"id": "best", "label": "Best: composite", "answers": {"boards": "composite", "stairs": True}}],
}


def _cost(lines):
    return sum(x["cost_cents"] for x in lines)


def test_every_starter_kit_checks_and_prices(db):
    kits = ca.starters()
    assert len(kits) >= 10 and {k["module_id"] for k in kits} >= {"roofing", "concrete", "flooring", "painting", "hvac"}
    for k in kits:
        out = ca.get_assembly(db, CTX, "starter:" + k["key"])
        assert out["preview"], k["key"]                                   # the default answers make lines
        assert all(x["cost_cents"] > 0 for x in out["preview"]), k["key"]


def test_save_asks_first_checks_and_versions(db):
    with pytest.raises(ConfirmationRequired) as ask:
        ca.save(db, CTX, DECK)
    d = ask.value.details
    assert d["key"] == "a_10x12_pressure_treated_deck" and d["version"] == 1
    # 12 x 10 = 120 sq ft: joists 120 x $2.25, labor 120 x $2.00, hardware 44 lf x 1.05 x $0.60; no stairs
    assert [x["component"] for x in d["preview"]] == ["joists", "labor", "hardware"]
    assert _cost(d["preview"]) == 27000 + 24000 + 2772
    assert "costs $537.72 before markup" in ask.value.message
    v1 = ca.save(db, CTX, DECK, confirm=True)
    assert v1["version"] == 1
    v2 = ca.save(db, CTX, {**DECK, "components": DECK["components"][:3]}, key=v1["key"], confirm=True)
    assert v2["version"] == 2
    got = ca.get_assembly(db, CTX, v1["key"])
    assert got["version"] == 2 and [v["version"] for v in got["versions"]] == [2, 1]
    lst = ca.list_assemblies(db, CTX)
    assert [a["name"] for a in lst["company"]] == ["10x12 pressure-treated deck"] and lst["company"][0]["components"] == 3


@pytest.mark.parametrize("change, problem", [
    ({"components": [{"id": "x", "price_key": "no_such_price", "quantity": "1"}]}, "no price 'no_such_price'"),
    ({"components": [{"id": "x", "price_key": "fr_joist_sqft", "quantity": "length_ft * depth_ft"}]}, "depth_ft"),
    ({"components": [{"id": "x", "price_key": "fr_joist_sqft", "unit": "lf", "quantity": "1"}]}, "per sqft"),
    ({"components": [{"id": "x", "price_key": "fr_joist_sqft", "quantity": "__import__('os')"}]}, "component 'x'"),
    ({"components": [{"id": "x", "price_key": "fr_joist_sqft", "quantity": "length_ft / (width_ft - 10)"}]},
     "default answers"),
    ({"inputs": [{"id": "Bad Id", "type": "number"}]}, "lower-case"),
    ({"name": ""}, "name"),
])
def test_a_bad_definition_lists_its_problems(db, change, problem):
    with pytest.raises(InvalidInput) as bad:
        ca.save(db, CTX, {**DECK, **change}, confirm=True)
    assert problem in bad.value.message


def test_apply_to_an_estimate_and_again_replaces(db):
    key = ca.save(db, CTX, DECK, confirm=True)["key"]
    est = service.create_estimate(db, CTX, "Deck job")
    with pytest.raises(ConfirmationRequired) as ask:
        ca.apply(db, CTX, est["id"], est["rev"], key, option="best", answers={"length_ft": 16})
    d = ask.value.details
    assert d["answers"]["boards"] == "composite" and d["sources"]["boards"] == "option Best: composite"
    assert d["sources"]["length_ft"] == "given" and d["sources"]["width_ft"] == "default"
    assert [x["component"] for x in d["lines"]] == ["joists", "labor", "hardware", "stair"]
    out = ca.apply(db, CTX, est["id"], est["rev"], key, option="best", answers={"length_ft": 16}, confirm=True)
    lines = [ln for s in out["sections"] for ln in s["lines"]]
    assert len(lines) == 4 and all(ln["calc"]["company_assembly"]["key"] == key for ln in lines)
    assert next(s for s in out["sections"] if s["lines"])["module_id"] == "custom"
    # applying again (now PT, no stairs) replaces its own lines, never adds to them
    out2 = ca.apply(db, CTX, est["id"], out["rev"], key, option="good", confirm=True)
    lines2 = [ln for s in out2["sections"] for ln in s["lines"]]
    assert len(lines2) == 3 and out2["applied"]["replaced"] == 4
    acts = [r[0] for r in db.execute("SELECT action FROM estimate_events WHERE estimate_id = ?", (est["id"],))]
    assert acts.count("company_assembly_applied") == 2


def test_measured_inputs_come_from_approved_measurements(db):
    key = ca.save(db, CTX, {}, from_starter="fl_bath_lvp", confirm=True)["key"]
    assert key == "fl_bath_lvp"
    est = service.create_estimate(db, CTX, "Bath")
    mid = ms.manual(db, CTX, est["id"], "flooring", feeds="area_sqft", qty="62", unit="sqft", kind="area",
                    confirm=True)["measurement"]["id"]
    with pytest.raises(ConfirmationRequired) as before:
        ca.apply(db, CTX, est["id"], est["rev"], key)
    assert before.value.details["sources"]["area_sqft"] == "default"          # proposed isn't used
    ms.confirm_measurements(db, CTX, [mid], confirm=True)
    with pytest.raises(ConfirmationRequired) as after:
        ca.apply(db, CTX, est["id"], est["rev"], key)
    d = after.value.details
    assert d["answers"]["area_sqft"] == "62" and d["sources"]["area_sqft"] == "measured (flooring.area_sqft)"
    assert ca.list_assemblies(db, CTX)["starters"][4]["copied"] is True


def test_archive_and_roles(db):
    key = ca.save(db, CTX, DECK, confirm=True)["key"]
    with pytest.raises(PermissionDenied):
        ca.save(db, FIELD, DECK, confirm=True)
    ca.save(db, CTX, key=key, archive=True, confirm=True)
    assert ca.list_assemblies(db, CTX)["company"] == []
    est = service.create_estimate(db, CTX, "x")
    with pytest.raises(NotFound):
        ca.apply(db, CTX, est["id"], est["rev"], key)
    back = ca.save(db, CTX, key=key, confirm=True)                          # saving again brings it back
    assert back["version"] == 2 and len(ca.list_assemblies(db, CTX)["company"]) == 1


def test_draft_gives_the_ai_price_items_and_rules(db):
    d = ca.draft(db, CTX, "Bathroom exhaust fan install", module_id="hvac")
    assert d["draft_only"] and any(p["price_key"] == "hv_labor_hr" for p in d["price_items"])
    assert any("from_measurement" in r for r in d["rules"]) and d["skeleton"]["name"] == "Bathroom exhaust fan install"
    loose = ca.draft(db, CTX, "Paint a garage door")
    assert any(p["price_key"].startswith("pt_door") or "door" in p["description"].lower() for p in loose["price_items"])
    assert db.execute("SELECT COUNT(*) FROM company_assemblies").fetchone()[0] == 0           # nothing saved


def test_the_four_tools(db, fake_host):
    lst = json.loads(t.assembly_list())
    assert lst["ok"] and len(lst["starters"]) >= 10
    ask = json.loads(t.assembly_save(assembly=json.dumps(DECK)))
    assert ask["error"] == "needs_confirmation" and ask["version"] == 1
    saved = json.loads(t.assembly_save(assembly=json.dumps(DECK), confirm=True))
    est = service.create_estimate(db, CTX, "Tool deck")
    applied = json.loads(t.assembly_apply(est["id"], est["rev"], saved["key"], answers='{"width_ft": 8}', confirm=True))
    assert applied["ok"] is not False and applied["applied"]["version"] == 1
    draft = json.loads(t.assembly_draft("Deck stairs", module_id="framing"))
    assert draft["draft_only"] is True
    bad = json.loads(t.assembly_save(assembly="not json"))
    assert bad["error"] == "invalid_input"
