"""David 2026-12-07: the Estimator has exactly four roles — owner, manager, staff, field crew.
Owner, manager and staff have full access; field crew looks only, with no margins/profits shown.
The Director's approval asks carry a short AI-mistakes warning."""
import json

import pytest

from estimator.api import nav, router
from estimator.context import ROLES, RequestContext, personal_context
from estimator.director import engine
from estimator.errors import PermissionDenied
from estimator.estimating import service
from estimator.modules.registry import ModuleRegistry

CTX = personal_context()
REG = ModuleRegistry().load()
FIELD = RequestContext(role="field", user_id="pat", mode="server")
MANAGER = RequestContext(role="manager", user_id="mo", mode="server")
STAFF = RequestContext(role="staff", user_id="sue", mode="server")
ROOF = {"roof_area_sqft": 2000, "pitch": "5/12", "material": "architectural"}


def test_role_list_is_exactly_the_four():
    assert ROLES == ("owner", "manager", "staff", "field")
    assert tuple(nav.ALL) == tuple(ROLES)


def test_field_crew_menu_is_view_only():
    assert [s["id"] for s in nav.menu_for("field")] == ["dashboard", "jobs", "projects", "plans", "reviews", "estimates", "help"]
    assert not any(nav.permissions("field").values())
    for role in ("owner", "manager", "staff"):
        assert all(nav.permissions(role).values())


def test_field_crew_cannot_write_estimates(db):
    e = service.create_estimate(db, CTX, "Patio")
    with pytest.raises(PermissionDenied):
        service.create_estimate(db, FIELD, "Shed")
    with pytest.raises(PermissionDenied):
        service.add_line_item(db, FIELD, e["id"], e["rev"], kind="other", description="d",
                              quantity="1", unit="ea", unit_cost_cents=1)


def test_manager_and_staff_have_full_access(db):
    for ctx in (MANAGER, STAFF):
        e = service.create_estimate(db, ctx, "Full access")
        assert e["status"] == "draft"
        service.add_line_item(db, ctx, e["id"], e["rev"], kind="other", description="d",
                              quantity="1", unit="ea", unit_cost_cents=1)
        assert nav.permissions(ctx.role)["see_margins"] is True


def test_margins_are_redacted_without_see_margins():
    data = {"total_cents": 1000, "cost_cents": 600,
            "lines": [{"description": "x", "unit_cost_cents": 60, "qty": 1}],
            "markups": {"profit_pct": "10"}}
    redacted = router.redact(data, False)
    text = json.dumps(redacted)
    assert "cost_cents" not in text and "unit_cost_cents" not in text and "profit_pct" not in text
    assert redacted["total_cents"] == 1000
    assert router.redact(data, True) is data


def test_field_crew_cannot_approve(db):
    r = engine.start(db, CTX, "pressure wash my driveway", answers={"driveway_sqft": 400}, registry=REG)
    assert r["job"]["stage"] == "approve"
    with pytest.raises(PermissionDenied, match="can look at jobs but not change them"):    # 2026-12-18: view only
        engine.next_step(db, FIELD, r["job"]["id"], approve=True, registry=REG)


def test_director_approval_ask_warns_that_ai_can_make_mistakes(db):
    r = engine.start(db, CTX, "pressure wash my driveway", answers={"driveway_sqft": 400}, registry=REG)
    assert r["job"]["stage"] == "approve"
    text = (r["next_step"].get("say") or "") + (r["next_step"].get("show") or "")
    assert "AI can make mistakes" in text


def test_director_review_ask_warns_that_ai_can_make_mistakes(db):
    r = engine.start(db, CTX, "replace the roof", answers=ROOF, registry=REG)
    assert r["job"]["stage"] == "review"
    text = (r["next_step"].get("say") or "") + (r["next_step"].get("show") or "")
    assert "AI can make mistakes" in text


def test_crops_ai_sending_is_owner_manager_staff_only(db):
    # 2026-12-07: the crops.py gates were the last place still using the old roles.
    # Sending plan images to the AI and seeing the AI send log are owner/manager/staff
    # only; field crew look only and never trigger AI work.
    from estimator.drawing_model import crops
    from estimator.errors import NotFound
    for ctx in (CTX, MANAGER, STAFF):
        assert crops.send_log(db, ctx)["ok"] is True
    with pytest.raises(PermissionDenied):
        crops.send_log(db, FIELD)
    with pytest.raises(PermissionDenied, match="send plan images"):
        crops.prepare(db, FIELD, sheet_id=1, purpose="is this a GFI outlet?")
    for ctx in (MANAGER, STAFF):
        # past the role gate: no sheet 1 in a fresh db, so NotFound, not PermissionDenied
        with pytest.raises(NotFound):
            crops.prepare(db, ctx, sheet_id=1, purpose="is this a GFI outlet?")
