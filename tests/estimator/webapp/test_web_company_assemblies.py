"""Company assemblies on the web (takeoff parity F5, 2026-12-03): the Assemblies page (from the Price Book) and
"🧩 Add a company assembly" on the estimate page, through the same functions as the assembly_* tools."""
import pytest

from estimator.api import nav, router

API = "/estimator-api"

PAD = {"name": "Generator pad", "description": "Small pad for a standby generator",
       "inputs": [{"id": "side_ft", "label": "Side", "type": "number", "unit": "ft", "default": 4, "min": 2}],
       "components": [{"id": "base", "price_key": "cc_base_sqft", "quantity": "side_ft * side_ft"},
                      {"id": "finish", "price_key": "cc_finish_sqft", "quantity": "side_ft * side_ft"}]}


def _estimate(call):
    r = call("POST", f"{API}/estimates", {"title": "Assembly job"})
    assert r.status in (200, 201), r.body
    e = r.json()
    return (e.get("estimate") or e)["id"]


def _rev(call, eid):
    return call("GET", f"{API}/estimates/{eid}/detail").json()["estimate"]["rev"]


def test_nav_and_pages_know_the_assembly_tools():                                            # WCA-01
    page = next(p for p in nav.PAGES if p["id"] == "assemblies")
    assert page["from"] == "price_book" and {"assembly_list", "assembly_save"} <= set(page["tools"])
    assert "assembly_apply" in next(p for p in nav.PAGES if p["id"] == "estimate")["tools"]
    app = (router.WEB_DIR / "app.js").read_text(encoding="utf-8")
    est = (router.WEB_DIR / "estimates.js").read_text(encoding="utf-8")
    assert "assemblies: renderAssemblies" in app and 'id: "pb-assemblies"' in app and '"/assemblies/save"' in app
    assert "companyAssemblyForm(d, " in est and '"/company-assembly"' in est and 'id: "ca-confirm"' in est


def test_list_copy_a_starter_and_save_asks_first(call):                                      # WCA-02
    r = call("GET", f"{API}/assemblies").json()
    assert r["company"] == [] and len(r["starters"]) >= 10 and r["can_save"] is True
    look = call("GET", f"{API}/assemblies/starter:cc_ac_pad").json()
    assert look["starter"] is True and look["preview"]
    ask = call("POST", f"{API}/assemblies/save", {"from_starter": "cc_ac_pad"}).json()
    assert ask["needs_confirmation"] is True and ask["version"] == 1 and "before markup" in ask["question"]
    done = call("POST", f"{API}/assemblies/save", {"from_starter": "cc_ac_pad", "confirm": True}).json()
    assert done["key"] == "cc_ac_pad"
    r = call("GET", f"{API}/assemblies").json()
    assert [a["key"] for a in r["company"]] == ["cc_ac_pad"]
    assert next(s for s in r["starters"] if s["key"] == "cc_ac_pad")["copied"] is True


def test_a_bad_assembly_is_refused_with_its_problems(call):                                  # WCA-03
    bad = call("POST", f"{API}/assemblies/save", {"assembly": {**PAD, "components": [
        {"id": "x", "price_key": "nope_sqft", "quantity": "side_ft"}]}, "confirm": True})
    assert bad.status == 400 and "no price 'nope_sqft'" in bad.json()["message"]
    assert call("POST", f"{API}/assemblies/save", {"assembly": "text"}).status == 400


def test_apply_to_an_estimate(call):                                                         # WCA-04
    key = call("POST", f"{API}/assemblies/save", {"assembly": PAD, "confirm": True}).json()["key"]
    eid = _estimate(call)
    path = f"{API}/estimates/{eid}/company-assembly"
    ask = call("POST", path, {"rev": _rev(call, eid), "key": key, "answers": {"side_ft": "5"}}).json()
    assert ask["needs_confirmation"] is True and [x["quantity"] for x in ask["lines"]] == ["25", "25"]
    assert ask["sources"]["side_ft"] == "given"
    done = call("POST", path, {"rev": _rev(call, eid), "key": key, "answers": {"side_ft": "5"}, "confirm": True}).json()
    assert done["applied"]["version"] == 1
    lines = [ln for s in call("GET", f"{API}/estimates/{eid}/detail").json()["estimate"]["sections"] for ln in s["lines"]]
    assert len(lines) == 2
    assert call("POST", path, {"key": key}).status == 400                                    # rev is required


def test_field_staff_cant_open_or_save(call, ctx_for):                                       # WCA-05
    from estimator.estimating import company_assemblies as ca
    from estimator.errors import PermissionDenied
    with pytest.raises(PermissionDenied):
        ca.save(None, ctx_for("field") if callable(ctx_for) else ctx_for, PAD, confirm=True)
