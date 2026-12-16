"""Equipment on estimates (2026-12-16, Vicki: "for a quick quote or any estimate should there be a question about
equipment rental or usage (if the equipment is already owned?)" and "When I rent a concrete grinder, do I pay taxes on
that?").

13 trades ask about their machine: I own it (a day charge for wear - no sales tax, it was paid when bought), I rent it
(day rate + delivery, kind equipment: in Florida the contractor pays the rental's sales tax, which goes into the cost
and the markups), hired with an operator (a service: kind sub, no rental tax), or not needed. Lifts and scaffolding
(roofing, siding, painting, drywall) are not needed unless asked. Days are figured from the job size or typed in.
"""
from decimal import Decimal

import pytest

from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.modules.registry import ModuleRegistry
from estimator.pricing.stack import LineInput, Markups, price_line

CTX = personal_context()
REG = ModuleRegistry().load()
COAT = {"area_sqft": 850, "material": "coating_poly"}
MACHINE_TRADES = ("flooring", "concrete", "excavation", "asphalt", "demolition", "fencing", "landscaping")
ACCESS_TRADES = ("roofing", "siding", "painting", "drywall")


def _lines(db, module_id, answers):
    e = service.create_estimate(db, CTX, "equipment")
    e = quick.answer(db, CTX, e["id"], module_id, answers, e["rev"], REG)
    return {ln["calc"]["rule"]: ln for ln in e["sections"][0]["lines"]}, e


def test_every_trade_asks_about_its_equipment():
    for mid in MACHINE_TRADES + ACCESS_TRADES + ("masonry", "steel"):
        q = {x.id: x for x in REG.get(mid).questions}
        assert "equipment" in q, mid
        vals = [c["value"] for c in q["equipment"].choices]
        assert "own" in vals and "rent" in vals, mid
    for mid in ACCESS_TRADES:
        assert {x.id: x for x in REG.get(mid).questions}["equipment"].default == "none", mid
    assert {x.id: x for x in REG.get("steel").questions}["equipment"].default == "operated"


def test_grinding_own_rent_or_hired(db):
    own, _ = _lines(db, "flooring", COAT)
    # 850 sq ft at 800 a day = 2 days of your own grinder; grinding labor is the crew only; diamond tooling wear
    assert own["equip_own"]["kind"] == "other" and Decimal(own["equip_own"]["quantity"]) == 2
    assert own["coat_grind"]["unit_cost_cents"] == 45 and own["coat_tooling"]["kind"] == "material"
    rent, _ = _lines(db, "flooring", {**COAT, "equipment": "rent"})
    assert rent["equip_rent"]["kind"] == "equipment" and Decimal(rent["equip_rent"]["quantity"]) == 2
    assert rent["equip_delivery"]["kind"] == "equipment" and "equip_own" not in rent
    hired, _ = _lines(db, "flooring", {**COAT, "equipment": "operated"})
    assert hired["equip_operated"]["kind"] == "sub"
    typed, _ = _lines(db, "flooring", {**COAT, "equipment": "rent", "equip_days": 3})
    assert Decimal(typed["equip_rent"]["quantity"]) == 3
    none, _ = _lines(db, "flooring", {**COAT, "equipment": "none"})
    assert not {"equip_own", "equip_rent", "equip_operated"} & set(none)
    # acid etch needs no grinder
    etch, _ = _lines(db, "flooring", {**COAT, "coat_prep": "etch"})
    assert not {"equip_own", "coat_tooling"} & set(etch)


def test_lvp_floor_gets_no_grinder(db):
    lines, _ = _lines(db, "flooring", {"area_sqft": 500, "material": "lvp"})
    assert not {"equip_own", "equip_rent", "coat_tooling"} & set(lines)


def test_rental_tax_goes_into_the_cost_but_owned_and_operated_dont():
    m = Markups(Decimal("0.10"), Decimal("0.20"), Decimal(0), Decimal(0), ("material",), "cost", "collect")
    rule = dict(tax_rate=Decimal("0.065"), tax_payer="contractor", tax_kinds=("material", "equipment"))
    rent = price_line(LineInput("equipment", Decimal(2), "day", 25000, **rule), m)
    assert (rent.contractor_tax_cents, rent.tax_cents) == (3250, 0) and rent.cost_cents == 53250   # 6.5% of $500
    own = price_line(LineInput("other", Decimal(2), "day", 9500, **rule), m)
    hired = price_line(LineInput("sub", Decimal(1), "day", 65000, **rule), m)
    assert own.contractor_tax_cents == 0 and hired.contractor_tax_cents == 0


def test_access_equipment_only_when_asked(db):
    plain, _ = _lines(db, "painting", {"wall_sqft": 1200, "ceiling_sqft": 400})
    assert not {"equip_own", "equip_rent"} & set(plain)
    lift, _ = _lines(db, "painting", {"wall_sqft": 1200, "ceiling_sqft": 400, "equipment": "rent"})
    assert lift["equip_rent"]["kind"] == "equipment" and Decimal(lift["equip_rent"]["quantity"]) == 2


def test_steel_crane_with_operator_is_a_service(db):
    base = {"beam_lf": 24, "beam_plf": 21, "column_lf": 16, "crane_days": 1}
    hired, _ = _lines(db, "steel", base)
    assert hired["crane"]["kind"] == "sub" and "crane_rent" not in hired
    rented, _ = _lines(db, "steel", {**base, "equipment": "rent"})
    assert rented["crane_rent"]["kind"] == "equipment" and "crane" not in rented


def test_masonry_scaffold_rented_or_own(db):
    base = {"wall_sqft": 300, "material": "brick", "height": "high"}
    rented, _ = _lines(db, "masonry", base)
    assert rented["scaffold"]["kind"] == "equipment"
    own, _ = _lines(db, "masonry", {**base, "equipment": "own"})
    assert own["scaffold_own"]["kind"] == "other" and "scaffold" not in own


def test_the_tax_guide_taxes_the_rental_line(db, monkeypatch):
    """With the tax guide on (a home zip) and Florida's rule (contractor pays on material and rented equipment), the
    grinder rental carries the 6.5% in its cost; the owned grinder doesn't."""
    import json
    from compliance import ai
    from estimator.estimating import tax_guide, zip_lookup
    monkeypatch.setattr(zip_lookup, "lookup_zip", lambda z, conn=None: None)

    def ask(system, user, web):
        trades = [ln.split(":")[0].strip("- ").strip() for ln in user.splitlines() if ln.startswith("- ")]
        return json.dumps({"state": "FL", "county": "Volusia", "city": "NSB", "state_rate": "0.06",
                           "local_rate": "0.005", "rate": "0.065", "unsure": "",
                           "sources": [{"title": "FL DOR", "url": "https://floridarevenue.com"}],
                           "trades": [{"trade": t, "who_pays": "contractor", "taxed_kinds": ["material", "equipment"],
                                       "why": "Installer pays on materials and rentals.", "rule_ref": "12A-1.051, 12A-1.071"}
                                      for t in trades]}), {"input": 1, "output": 1, "web_searches": 1}, "test"
    monkeypatch.setattr(ai, "ASK", ask)
    tax_guide._last_problem.clear()
    tax_guide.save_settings(db, CTX, home_zip="32168")
    rent, e = _lines(db, "flooring", {**COAT, "equipment": "rent"})
    p = rent["equip_rent"]["calc"]["price"]
    assert p["contractor_tax_cents"] == 3250 and p["tax_cents"] == 0           # 2 days x $250 x 6.5%
    own, _ = _lines(db, "flooring", COAT)
    assert own["equip_own"]["calc"]["price"]["contractor_tax_cents"] == 0
