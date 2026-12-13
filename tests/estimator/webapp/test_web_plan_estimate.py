"""Web app: 📐 Estimate from the plans, trade by trade (2026-12-11, David). The routes behind the page; what the board
works out is tested in tests/estimator/unit/test_trade_board.py."""
API = "/estimator-api"


def test_plan_trades_lists_each_trade_and_measuring_from_the_model_is_routed(call):          # WPE-01
    e = call("POST", f"{API}/estimates", {"title": "NSB Home", "trades": ["framing", "roofing"]})
    assert e.status == 201, e.body
    eid = e.json()["id"]
    r = call("GET", f"{API}/estimates/{eid}/plan-trades")
    assert r.status == 200, r.body
    b = r.json()
    assert [t["module_id"] for t in b["trades"]] == ["framing", "roofing"] and b["sheets"] == 0
    assert b["trades"][0]["can_model"] and not b["trades"][1]["can_model"] and "ai" in b
    # The model doesn't measure roofing; framing with no plans read says so - both refused, nothing made.
    assert call("POST", f"{API}/estimates/{eid}/plan-trades/roofing/from-model", {}).status == 400
    assert call("POST", f"{API}/estimates/{eid}/plan-trades/framing/from-model", {}).status == 400
    assert call("DELETE", f"{API}/estimates/{eid}/plan-trades").status in (404, 405)


def test_the_page_and_its_buttons_are_in_the_app():                                              # WPE-02
    from pathlib import Path
    js = (Path(__file__).resolve().parents[3] / "estimator" / "ui" / "web" / "app.js").read_text(encoding="utf-8")
    assert '"plan-estimate"' in js and "plan_estimate: renderPlanEstimate" in js
    for b in ("/plan-trades/", "/from-model", "/auto-run", "/measurements/approve", "/use-measurements",
              "/trade-active", "project-plan-estimate"):
        assert b in js, b
