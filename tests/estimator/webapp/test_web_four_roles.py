"""David 2026-12-07: the four-role matrix at the HTTP layer — owner, manager and staff have
full access; field crew looks only, with no margins/profits shown."""
import json

API = "/estimator-api"


def test_settings_roles_list_is_exactly_the_four(call):
    s = call("GET", f"{API}/settings").json()
    assert [r["role"] for r in s["roles"]] == ["owner", "manager", "staff", "field"]
    field = next(r for r in s["roles"] if r["role"] == "field")
    assert field["screens"] == ["Dashboard", "Jobs board", "Projects", "Plans", "Plan symbol check", "Estimates", "Help"]
    assert field["see_margins"] is False
    for role in ("owner", "manager", "staff"):
        assert next(r for r in s["roles"] if r["role"] == role)["see_margins"] is True
    assert "four roles" in s["roles_note"] and "Estimating scope" not in s["roles_note"]


def test_field_crew_is_refused_everywhere_money_or_admin_lives(call, session_for):
    h = session_for("field")
    assert call("POST", f"{API}/quick", {"module_id": "pressure_washing", "answers": {"driveway_sqft": 400}},
                headers=h).status == 403
    assert call("POST", f"{API}/estimates", {"title": "x"}, headers=h).status == 403
    assert call("GET", f"{API}/price-book", headers=h).status == 403
    assert call("GET", f"{API}/settings", headers=h).status == 403
    assert call("GET", f"{API}/bids", headers=h).status == 403
    assert call("GET", f"{API}/reports/actuals", headers=h).status == 403
    assert call("GET", f"{API}/takeoffs", headers=h).status == 403


def test_field_crew_sees_estimates_without_margins(call, session_for):
    created = call("POST", f"{API}/estimates", {"title": "Patio"}).json()
    eid = (created.get("estimate") or created)["id"]
    rev = (created.get("estimate") or created)["rev"]
    r = call("POST", f"{API}/estimates/{eid}/lines",
             {"rev": rev, "kind": "material", "description": "Pavers",
              "quantity": "100", "unit": "sf", "unit_cost_cents": 450})
    assert r.status == 200
    got = call("GET", f"{API}/estimates/{eid}", headers=session_for("field")).json()
    assert "unit_cost_cents" not in json.dumps(got) and "cost_cents" not in json.dumps(got)
    assert got["totals"]["total_cents"] > 0
    detail = call("GET", f"{API}/estimates/{eid}/detail", headers=session_for("field"))
    assert detail.status == 200 and "unit_cost_cents" not in detail.body.decode()


def test_manager_and_staff_have_full_access(call, session_for):
    for role in ("manager", "staff"):
        h = session_for(role)
        assert call("POST", f"{API}/quick", {"module_id": "pressure_washing", "answers": {"driveway_sqft": 400}},
                    headers=h).status == 201
        assert call("GET", f"{API}/settings", headers=h).status == 200
        assert call("GET", f"{API}/price-book", headers=h).status == 200
        assert call("GET", f"{API}/bids", headers=h).status == 200


def test_director_approval_ask_carries_the_ai_warning(call):
    r = call("POST", f"{API}/quick", {"module_id": "pressure_washing", "answers": {"driveway_sqft": 400}}).json()
    ns = r.get("next_step") or {}
    assert "AI can make mistakes" in (ns.get("say") or "") + (ns.get("show") or "")
