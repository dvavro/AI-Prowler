"""§5.3 Mobile reviews (build step 5): on a phone, a person approves the counted symbols one by one with a thumb.

The Smith power plan (fixtures/smith_set_E.pdf): the phone's review queue holds what's waiting; "✓ Approve the N sure
ones (80%+)…" takes the sure ones in one step (Mo1), then each ✓ Approve asks and moves to the next one, until "Nothing
waiting". Then the desktop's Reviews screen shows the same counts as the
plan (12 receptacles, 3 GFCI, 1 thermostat), all approved. The phone never scrolls sideways.
"""
import importlib.util

import pytest

from human import Walk

from estimator.context import personal_context
from estimator.drawing_model import engine, store
from estimator.estimating import service
from test_human_fixtures import FIX

CTX = personal_context()
_spec = importlib.util.spec_from_file_location("smith_plans", FIX / "plans.py")
PLANS = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(PLANS)


@pytest.fixture
def power(db, monkeypatch):
    pytest.importorskip("shapely")
    monkeypatch.setattr(engine, "RUN_INLINE", True)
    est = service.create_estimate(db, CTX, "Smith residence - power")
    service.add_trade(db, CTX, est["id"], "electrical", service.get_estimate(db, CTX, est["id"])["rev"])
    ps = store.upload(db, CTX, est["id"], str(FIX / "smith_set_E.pdf"), confirm=True)["plan_set_id"]
    engine.start(db, CTX, ps, confirm=True)
    db.commit()
    return {"estimate_id": est["id"], "plan_set_id": ps}


def _waiting(db, ps):
    db.rollback()
    return db.execute("SELECT COUNT(*) FROM symbol_detections WHERE plan_set_id = ? AND status = 'proposed'",
                      (ps,)).fetchone()[0]


def test_human_approve_symbols_on_a_phone(phone, page, db, power):
    ps = power["plan_set_id"]
    todo = _waiting(db, ps)
    assert todo > 0
    w = Walk(phone, "mobile", "Mobile reviews", "feature", "approve every symbol by thumb")
    phone.goto(phone.base + "?embed=1#/m/reviews?kind=symbol")
    phone.wait_for_selector("#mrev-card")
    w.routes.append("#/m/reviews")
    sideways = phone.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
    assert sideways <= 1, f"the phone scrolls sideways by {sideways} px"
    # Mo1: the sure ones in one step (asks first, saying how many).
    db.rollback()
    sure = db.execute("SELECT COUNT(*) FROM symbol_detections WHERE plan_set_id = ? AND status = 'proposed'"
                      " AND CAST(confidence AS REAL) >= 0.8", (ps,)).fetchone()[0]
    if sure >= 2:
        assert f"Approve the {sure} sure ones" in phone.inner_text("#mrev-approve-sure")
        phone.tap("#mrev-approve-sure")
        phone.wait_for_selector("#mrev-confirm")
        assert str(sure) in phone.inner_text("#mrev-confirm-box")
        phone.tap("#mrev-confirm")
        w.clicks += 2
        phone.wait_for_function(f"() => document.querySelector('#mrev-empty') || !document.querySelector('#mrev-approve-sure')",
                                timeout=20000)
        assert _waiting(db, ps) == todo - sure
    for i in range(_waiting(db, ps)):
        phone.wait_for_selector("#mrev-card")
        first = phone.get_attribute("#mrev-card", "data-id")
        phone.tap("#mrev-approve")
        phone.wait_for_selector("#mrev-confirm")
        phone.tap("#mrev-confirm")
        w.clicks += 2
        phone.wait_for_function(f"() => {{ const c = document.querySelector('#mrev-card');"
                                f" return document.querySelector('#mrev-empty') || (c && c.dataset.id !== '{first}'); }}",
                                timeout=20000)
    phone.wait_for_selector("#mrev-empty")
    assert "Nothing waiting" in phone.inner_text("#mrev-waiting")
    assert _waiting(db, ps) == 0

    # The desktop agrees: the plan's counts, all approved.
    want = PLANS.DESIGN["electrical"]
    page.goto(page.base + f"#/reviews/{ps}")
    page.wait_for_selector("#symrev-types")
    for item_type in ("duplex_receptacle", "duplex_receptacle_gfci", "thermostat"):
        n = int(page.inner_text(f"#symrev-types [data-type={item_type}] .num"))
        assert n == want[item_type], (item_type, n)
    assert "to check" not in page.inner_text("#symrev-types")
    w.reached(f"{todo} symbols approved on the phone")
