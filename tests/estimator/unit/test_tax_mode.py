"""Who pays the sales tax (2026-12-15, David: "make sure the final price charged to the customer makes up for the
sales tax the contractor is paying for materials").

collect     - the customer is charged sales tax on the taxed kinds (what every company had before).
contractor  - the contractor pays the tax on its materials (Florida R. 12A-1.051(4) and most states for real-property
              work); it goes into the line's cost, overhead and profit are figured on it, and the customer is charged
              no sales tax.
by_trade    - contractor for construction trades (flooring, fencing ...), collect for services (cleaning ...).
"""
import json
from decimal import Decimal

import pytest

from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.mcp_tools import est_tools as t
from estimator.modules.registry import ModuleRegistry
from estimator.pricing.stack import LineInput, Markups, PricingError, price_estimate, price_line

CTX = personal_context()
REG = ModuleRegistry().load()


def _mk(mode, tax="0.065"):
    return Markups(Decimal("0.10"), Decimal("0.20"), Decimal(0), Decimal(tax), ("material",), "cost", mode)


MAT = LineInput("material", Decimal(1), "ea", 10000, description="coating kit")


def test_collect_charges_the_customer():
    p = price_line(MAT, _mk("collect"))
    assert (p.cost_cents, p.overhead_cents, p.profit_cents, p.tax_cents, p.contractor_tax_cents) == (10000, 1000, 2200, 650, 0)
    assert p.total_cents == 13850


def test_contractor_pays_and_the_price_covers_it():
    p = price_line(MAT, _mk("contractor"))
    # $650 tax paid to the supplier is cost; overhead and profit are figured on it; the customer is charged no tax
    assert (p.contractor_tax_cents, p.cost_cents, p.overhead_cents, p.profit_cents, p.tax_cents) == (650, 10650, 1065, 2343, 0)
    assert p.total_cents == 14058 and p.total_cents - p.contractor_tax_cents > 13850 - 650   # the tax is covered


def test_by_trade_and_labor():
    m = _mk("by_trade")
    build = LineInput("material", Decimal(1), "ea", 10000, category="construction")
    svc = LineInput("material", Decimal(1), "ea", 10000, category="service")
    assert price_line(build, m).contractor_tax_cents == 650 and price_line(build, m).tax_cents == 0
    assert price_line(svc, m).tax_cents == 650 and price_line(svc, m).contractor_tax_cents == 0
    # labor taxed in the settings: the contractor never pays sales tax on its own labor, and the customer isn't charged
    lab = Markups(Decimal(0), Decimal(0), Decimal(0), Decimal("0.065"), ("material", "labor"), "cost", "contractor")
    p = price_line(LineInput("labor", Decimal(1), "hr", 5000), lab)
    assert (p.contractor_tax_cents, p.tax_cents, p.total_cents) == (0, 0, 5000)
    tot = price_estimate([build, svc], m)
    assert tot.contractor_tax_cents == 650 and tot.tax_cents == 650


def test_bad_mode_refused():
    with pytest.raises(PricingError):
        _mk("sometimes")


def test_settings_and_a_real_estimate(db):
    assert service.company_markups(db, CTX.company_id)[0].tax_mode == "collect" if \
        db.execute("SELECT 1 FROM markups").fetchone() else True
    out = json.loads(t.est_setup_step("tax", {"tax_pct": "0.065", "tax_mode": "by_trade"}))
    assert out.get("ok") is not False, out
    m, _ = service.company_markups(db, CTX.company_id)
    assert m.tax_mode == "by_trade" and m.tax_pct == Decimal("0.065")
    bad = json.loads(t.est_setup_step("tax", {"tax_mode": "sometimes"}))
    assert bad.get("ok") is False
    # a fence (construction): no sales tax charged, the tax on the materials is in the cost
    e = service.create_estimate(db, CTX, "Back yard fence")
    e = quick.answer(db, CTX, e["id"], "fencing", {"length_lf": 100, "material": "wood", "height": 6,
                                                   "walk_gates": 1, "drive_gates": 0}, e["rev"], REG)
    assert e["totals"]["tax_cents"] == 0 and e["totals"]["contractor_tax_cents"] > 0
    lines = [ln for s in e["sections"] for ln in s["lines"] if ln["kind"] == "material"]
    assert all(ln["calc"]["price"]["contractor_tax_cents"] > 0 for ln in lines if ln["calc"]["price"]["base_cents"])
    # house cleaning (a service): charged to the customer as before
    h = service.create_estimate(db, CTX, "Smith clean")
    h = quick.answer(db, CTX, h["id"], "house_cleaning", {"bedrooms": 3, "bathrooms": 2, "sqft": 1800}, h["rev"], REG)
    assert h["totals"]["contractor_tax_cents"] == 0
