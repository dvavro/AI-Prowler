"""HVAC by brand and size (2026-12-03, David: Goodman, Trane and Carrier to compare; 2-5 tons; heat pumps and
AC with gas furnace). One matched system per job up to 5 tons, priced from the price book; over 5 tons per ton."""
import pytest

from estimator.context import personal_context
from estimator.estimating import quick, scenarios, service
from estimator.modules.registry import ModuleRegistry

CTX = personal_context()
REG = ModuleRegistry().load()


def _keys(obj):
    """Every price_key in an estimate, wherever the lines sit."""
    if isinstance(obj, dict):
        out = [obj["price_key"]] if obj.get("price_key") else []
        for v in obj.values():
            out += _keys(v)
        return out
    if isinstance(obj, list):
        return [k for v in obj for k in _keys(v)]
    return []


def _price(db, answers):
    e = service.create_estimate(db, CTX, "hvac")
    e = quick.answer(db, CTX, e["id"], "hvac", answers, e["rev"], REG)
    return e, [k for k in _keys(service.get_estimate(db, CTX, e["id"])) if k.startswith("hv_")]


def test_hvac_module_loads_with_brands():
    mod = REG.get("hvac")
    assert not REG.errors
    assert [s["id"] for s in mod.scenarios] == ["goodman", "trane", "carrier"]
    assert [c["value"] for c in mod.question("brand").choices] == ["goodman", "trane", "carrier"]
    for t in ("hp", "gas"):
        for b in ("goodman", "trane", "carrier"):
            for size in (2, 3, 4, 5):
                assert f"hv_{t}_{b}_{size}t" in mod.sample_prices


@pytest.mark.parametrize("answers, key", [
    ({"system": "heat_pump", "tons": 5}, "hv_hp_goodman_5t"),                      # brand defaults to Goodman
    ({"system": "heat_pump", "tons": 4, "brand": "trane"}, "hv_hp_trane_4t"),
    ({"system": "heat_pump", "tons": 2.5, "brand": "carrier"}, "hv_hp_carrier_3t"),  # sizes round up
    ({"system": "split", "tons": 3, "brand": "goodman"}, "hv_gas_goodman_3t"),
    ({"system": "split", "conditioned_sqft": 1000}, "hv_gas_goodman_2t"),          # 1000 / 500 = 2 tons
    ({"system": "split", "tons": 3.5, "brand": "trane"}, "hv_gas_trane_4t"),
])
def test_one_system_by_brand_and_size(db, answers, key):
    _, keys = _price(db, answers)
    equipment = [k for k in keys if k.startswith(("hv_hp_", "hv_gas_", "hv_split_", "hv_heat_pump_"))]
    assert equipment == [key]


def test_over_five_tons_prices_per_ton(db):
    _, keys = _price(db, {"system": "heat_pump", "tons": 7.5})
    assert "hv_heat_pump_ton" in keys and not [k for k in keys if k.startswith("hv_hp_")]


def test_customer_can_compare_brands(db):
    e, _ = _price(db, {"system": "heat_pump", "tons": 5})
    opts = {o["id"]: o for o in scenarios.price_options(db, CTX, e["id"], registry=REG)["options"]}
    assert set(opts) == {"goodman", "trane", "carrier"} and opts["goodman"]["current"]
    # sample prices: Trane RunTru $3,927 < Goodman $6,064.80 < Carrier $7,280 for the 5-ton system
    assert opts["trane"]["total_cents"] < opts["goodman"]["total_cents"] < opts["carrier"]["total_cents"]
