"""Checks for what the Estimates walk-through found (human-style test plan §12, E1-E3, 2026-12-05)."""
import pytest

from estimator.api import router
from estimator.context import personal_context
from estimator.errors import ConfirmationRequired
from estimator.estimating import assemblies, service
from estimator.pricing import price_book

CTX = personal_context()


def _sample_key(unit="lf"):
    for key, (mod, sp) in price_book._module_defaults(None).items():
        if sp.unit == unit:
            return key, sp
    pytest.skip("no sample price per " + unit)


def test_a_line_added_from_a_trades_sample_price(db):          # E3
    key, sp = _sample_key()
    est = service.create_estimate(db, CTX, "Sample line")
    out = service.add_line_item(db, CTX, est["id"], est["rev"], kind=sp.kind, description=sp.description, quantity="2",
                                unit="linear ft", price_key=key)
    line = next(ln for s in out["sections"] for ln in s["lines"] if ln["price_key"] == key)
    assert line["unit_cost_cents"] == sp.cost_cents
    assert any("sample price" in w and key not in w for w in out.get("warnings", []))


def test_put_back_asks_in_words(db):                             # E1 (the question)
    from estimator.estimating import quick
    from estimator.modules import get_registry
    import yaml
    reg = get_registry()
    golden = yaml.safe_load((reg.get("flooring").folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]
    est = service.create_estimate(db, CTX, "Floor")
    quick.answer(db, CTX, est["id"], "flooring", golden["answers"], service.get_estimate(db, CTX, est["id"])["rev"], reg)
    e = service.get_estimate(db, CTX, est["id"])
    ln = next(s for s in e["sections"] if s["module_id"] == "flooring")["lines"][0]
    assemblies.update_line_item(db, CTX, e["id"], e["rev"], ln["id"], unit_cost_cents=ln["unit_cost_cents"] + 100,
                                reason="supplier went up", confirm=True)
    e = service.get_estimate(db, CTX, est["id"])
    with pytest.raises(ConfirmationRequired) as ask:
        assemblies.update_line_item(db, CTX, e["id"], e["rev"], ln["id"], revert=True)
    assert "back to how it was priced" in ask.value.message and "unit cost $" in ask.value.message
    assert "unit_cost_cents" not in ask.value.message


def _golden_first(reg, mid):
    import yaml
    f = reg.get(mid).folder / "tests" / "golden.yaml"
    if not f.exists():
        return None
    cases = yaml.safe_load(f.read_text(encoding="utf-8")) or []
    return cases[0] if cases else None


def test_a_freshly_priced_trade_is_never_flagged_as_old_prices(db):      # P1: no false "Price Book has changed"
    """What the estimate page compares (estimates.js stalePricesCard): each priced line's unit cost against the Price
    Book's cost for its key. Straight after pricing, every trade must match - else the page would cry wolf."""
    from estimator.estimating import quick
    from estimator.modules import get_registry
    reg = get_registry()
    priced = []
    for mid in sorted(reg.modules):
        case = _golden_first(reg, mid)
        if not case:
            continue
        est = service.create_estimate(db, CTX, "fresh " + mid)
        try:
            quick.answer(db, CTX, est["id"], mid, case["answers"], service.get_estimate(db, CTX, est["id"])["rev"], reg)
        except Exception:  # noqa: BLE001 - a case needing more setup is the module tests' business
            continue
        priced += [(mid, ln) for s in service.get_estimate(db, CTX, est["id"])["sections"] for ln in s["lines"]]
    book = {p["price_key"]: p["cost_cents"] for p in price_book.list_prices(db, CTX.company_id)["prices"]}
    assert len({m for m, _ in priced}) >= 20                     # most trades and services priced
    bad = [(mid, ln["price_key"], ln["unit_cost_cents"], book[ln["price_key"]]) for mid, ln in priced
           if ln["price_key"] in book and book[ln["price_key"]] != ln["unit_cost_cents"]]
    assert not bad, bad


def test_the_page_offers_put_back_and_hides_the_key():          # E1, E2
    js = (router.WEB_DIR / "estimates.js").read_text(encoding="utf-8")
    assert '"data-line-revert": ln.id' in js and "revert: true" in js and '"data-line-override": ln.id' in js
    assert 'id: "line-key-box"' in js and "Type a price book key instead" in js
    assert "Back to the module default" not in js and "(not in the price book)" not in js
