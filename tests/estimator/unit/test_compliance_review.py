"""The License & permit review (2026-12-09): est_compliance_review over the shared compliance package.

No network: the location services are faked. The compliance rules live in a throwaway job database.
Pins: Florida jobs get the Florida starter rules, a Texas job never does (unknown until researched),
missing licenses are called out, a business address adds business-location checks, and nothing changes.
"""
import pytest

from compliance import credentials, geo
from compliance import service as comp
from estimator.context import personal_context
from estimator.errors import InvalidInput
from estimator.estimating import compliance_review as cr
from estimator.estimating import service

CTX = personal_context()
NSB_ADDR = "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168"
HOU_ADDR = "901 Bagby St, Houston, TX 77002"

GEOS = {
    "new+smyrna": {"States": [{"STUSAB": "FL", "STATE": "12", "NAME": "Florida"}],
                   "Counties": [{"GEOID": "12127", "NAME": "Volusia County"}],
                   "Incorporated Places": [{"GEOID": "1248625", "NAME": "New Smyrna Beach city"}]},
    "houston": {"States": [{"STUSAB": "TX", "STATE": "48", "NAME": "Texas"}],
                "Counties": [{"GEOID": "48201", "NAME": "Harris County"}],
                "Incorporated Places": [{"GEOID": "4835000", "NAME": "Houston city"}]},
}


def _fake_fetch(url, headers=None):
    low = url.lower()
    for word, geos in GEOS.items():
        if "onelineaddress" in low and word in low:
            return {"result": {"addressMatches": [{"matchedAddress": "x", "coordinates": {"x": 0, "y": 0},
                                                   "geographies": geos}]}}
    return None


@pytest.fixture
def cdb(tmp_path, monkeypatch):
    path = str(tmp_path / "ai_prowler_jobs.db")
    monkeypatch.setattr(geo, "FETCH", _fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    monkeypatch.setenv("COMPLIANCE_DB_PATH", path)        # est_validate / the Director open the default database
    return path


def _estimate(db, address, module_id, cents=50000):
    e = service.create_estimate(db, CTX, "Test job", address=address)
    return service.add_line_item(db, CTX, e["id"], e["rev"], kind="labor", description="Work", quantity=1,
                                 unit="ea", unit_cost_cents=cents, module_id=module_id)


def test_florida_electrical_without_license_is_missing_and_needs_permit(db, cdb):
    e = _estimate(db, NSB_ADDR, "electrical")
    out = cr.run_review(db, CTX, e["id"], property_type="single_family", compliance_db=cdb)
    t = out["trades"][0]
    assert out["job_location"]["county_name"] == "Volusia County"
    assert t["license"]["status"] == "missing" and out["summary"]["blocking"] is True
    assert t["permit"]["status"] == "needed"                      # electrical is excluded from the $7,500 exemption
    assert any("subcontract" in s for s in out["say"])


def test_florida_small_siding_job_is_permit_exempt_with_flood_condition(db, cdb):
    e = _estimate(db, NSB_ADDR, "siding", cents=300000)
    t = cr.run_review(db, CTX, e["id"], property_type="single_family", compliance_db=cdb,
                      on_date="2026-12-09")["trades"][0]
    assert t["permit"]["status"] == "exempt" and any("flood" in c for c in t["permit"]["conditions"])


def test_texas_job_never_gets_florida_rules(db, cdb):
    e = _estimate(db, HOU_ADDR, "siding", cents=300000)
    out = cr.run_review(db, CTX, e["id"], property_type="single_family", compliance_db=cdb)
    t = out["trades"][0]
    assert out["job_location"]["state_code"] == "TX"
    assert t["license"]["status"] == "unknown" and t["permit"]["status"] == "unknown"
    assert "803" not in str(t) and t["needs_research"]


def test_license_on_file_is_met(db, cdb):
    with comp.open_db(cdb) as c:
        credentials.add_credential(c, kind="license", name="Certified electrical contractor", number="EC13000001",
                                   license_category="electrical", license_level="state_certified", valid_area=["12"],
                                   holder_role="owner_qualifier", print_on_bids=True)
    e = _estimate(db, NSB_ADDR, "electrical")
    t = cr.run_review(db, CTX, e["id"], compliance_db=cdb)["trades"][0]
    assert t["license"]["status"] == "met" and t["license"]["print_license"] == ["EC13000001"]


def test_company_address_adds_business_tax_receipt_checks(db, cdb):
    db.execute("INSERT INTO company_profile (company_id, name, address, updated_at) VALUES (?,?,?,?)"
               " ON CONFLICT(company_id) DO UPDATE SET address = excluded.address",
               (CTX.company_id, "Vavro Field Services", NSB_ADDR, "2026-12-09T00:00:00+00:00"))
    e = _estimate(db, NSB_ADDR, "window_cleaning")
    out = cr.run_review(db, CTX, e["id"], compliance_db=cdb)
    btr = [f for f in out["trades"][0]["license"]["findings"] if f["applies_by"] == "business_location"]
    assert {f["where"] for f in btr} == {"Volusia County", "New Smyrna Beach city"}
    assert out["business_location"]["county_name"] == "Volusia County"


def _codes(db, eid, level=None):
    from estimator.estimating import validate
    v = validate.validate(db, CTX, eid)
    return v, {f["code"] for f in v["findings"] if level is None or f["level"] == level}


def test_missing_license_blocks_validate_until_subcontracted(db, cdb):
    e = _estimate(db, NSB_ADDR, "electrical")
    v, codes = _codes(db, e["id"])
    assert "license_missing" not in codes                          # no review yet: nothing said
    cr.run_review(db, CTX, e["id"], compliance_db=cdb)
    v, errors = _codes(db, e["id"], "error")
    assert "license_missing" in errors and v["passed"] is False
    with pytest.raises(InvalidInput):
        cr.subcontract(db, CTX, e["id"], "electrical", name="Sparky LLC")          # no license number
    out = cr.subcontract(db, CTX, e["id"], "electrical", name="Sparky LLC", license_number="EC13001234",
                         license_category="electrical")
    assert out["subcontracted_to"]["license_number"] == "EC13001234"
    est = service.get_estimate(db, CTX, e["id"])
    assert all(ln["subcontracted_to"]["name"] == "Sparky LLC" for ln in est["sections"][0]["lines"])
    _, warns = _codes(db, e["id"], "warning")
    assert "license_review_stale" in warns                          # the subcontract changed what was reviewed
    r = cr.run_review(db, CTX, e["id"], compliance_db=cdb)
    assert r["trades"][0]["license"]["status"] == "met" and "Sparky" in r["trades"][0]["license"]["findings"][0]["reason"]
    v, errors = _codes(db, e["id"], "error")
    assert "license_missing" not in errors
    cr.subcontract(db, CTX, e["id"], "electrical", clear=True)
    assert "subcontracted_to" not in service.get_estimate(db, CTX, e["id"])["sections"][0]["lines"][0]


def test_override_needs_owner_or_manager_and_a_note(db, cdb):
    from dataclasses import replace
    from estimator.errors import PermissionDenied
    e = _estimate(db, NSB_ADDR, "electrical")
    cr.run_review(db, CTX, e["id"], compliance_db=cdb)
    with pytest.raises(PermissionDenied):
        cr.override(db, replace(CTX, role="staff"), e["id"], "electrical", note="customer pulls the permit")
    with pytest.raises(InvalidInput):
        cr.override(db, CTX, e["id"], "electrical", note="ok")
    cr.override(db, CTX, e["id"], "electrical", note="homeowner's own electrician does this part")
    v, codes = _codes(db, e["id"])
    assert v["passed"] and "license_overridden" in codes
    cr.override(db, CTX, e["id"], "electrical", clear=True)
    assert not _codes(db, e["id"])[0]["passed"]


def test_permit_lines_suggested_then_added_once(db, cdb):
    e = _estimate(db, NSB_ADDR, "electrical")
    r = cr.run_review(db, CTX, e["id"], compliance_db=cdb)
    pl = r["trades"][0]["permit_lines"]
    assert pl and pl[0]["permit_kind"] == "permit_fee"
    assert "permit_no_line" in _codes(db, e["id"], "warning")[1]
    out = cr.add_permit_lines(db, CTX, e["id"])
    assert len(out["added"]) == 1
    lines = service.get_estimate(db, CTX, e["id"])["sections"][0]["lines"]
    assert sum(1 for ln in lines if ln.get("permit_kind") == "permit_fee") == 1
    assert cr.add_permit_lines(db, CTX, e["id"])["added"] == []                     # never twice
    cr.run_review(db, CTX, e["id"], compliance_db=cdb)
    assert "permit_no_line" not in _codes(db, e["id"], "warning")[1]
    assert cr.run_review(db, CTX, e["id"], compliance_db=cdb)["trades"][0]["permit_lines"] == []


def test_revision_keeps_line_marks(db, cdb):
    e = _estimate(db, NSB_ADDR, "electrical")
    cr.subcontract(db, CTX, e["id"], "electrical", name="Sparky LLC", license_number="EC13001234")
    db.execute("UPDATE estimates SET status = 'approved' WHERE id = ?", (e["id"],))
    new = service.create_revision(db, CTX, e["id"], "customer changes")
    lines = service.get_estimate(db, CTX, new["id"])["sections"][0]["lines"]
    assert lines[0]["subcontracted_to"]["name"] == "Sparky LLC"


def test_intake_check_and_auto_review(db, cdb):
    lic = cr.intake_check(db, CTX, NSB_ADDR, ["electrical"])
    assert lic["trades"][0]["license"] == "missing" and "subcontract" in lic["notes"][0]
    assert cr.intake_check(db, CTX, "", ["electrical"]) == {"notes": [], "trades": []}
    assert cr.intake_check(db, CTX, HOU_ADDR, ["roofing"])["notes"] == []           # unknown: no false warning
    e = _estimate(db, NSB_ADDR, "electrical")
    est = service.get_estimate(db, CTX, e["id"])
    assert cr.auto_review(db, CTX, est)["summary"]["blocking"] is True
    assert cr.latest_review(db, CTX, e["id"]) is not None
    unknown = _estimate(db, "1 Nowhere Rd, Atlantis 00000", "roofing")
    assert cr.auto_review(db, CTX, service.get_estimate(db, CTX, unknown["id"])) is None   # not found: not saved
    assert cr.latest_review(db, CTX, unknown["id"]) is None


def test_director_start_warns_at_intake(db, cdb):
    from estimator.director import engine
    out = engine.start(db, CTX, "rewire the kitchen outlets", address=NSB_ADDR, module_id="electrical")
    assert out.get("license_check") and any("license" in n for n in out.get("notes") or [])


def test_read_only_and_input_checks(db, cdb):
    e = _estimate(db, NSB_ADDR, "roofing")
    before = service.get_estimate(db, CTX, e["id"])["rev"]
    cr.run_review(db, CTX, e["id"], compliance_db=cdb)
    assert service.get_estimate(db, CTX, e["id"])["rev"] == before
    with pytest.raises(InvalidInput):
        cr.run_review(db, CTX, e["id"], property_type="castle", compliance_db=cdb)
    with pytest.raises(InvalidInput):
        cr.run_review(db, CTX, e["id"], module_id="plumbing", compliance_db=cdb)
    blank = service.create_estimate(db, CTX, "No address")
    with pytest.raises(InvalidInput):
        cr.run_review(db, CTX, blank["id"], compliance_db=cdb)
