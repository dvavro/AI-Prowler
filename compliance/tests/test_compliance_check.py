import pytest

from compliance import check, credentials, rules, schema, seed_florida
from compliance.tests.conftest import loc

NSB = "100 Flagler Ave, NSB, FL 32168"
PALM = "1 Main St, palm coast, FL 32164"
HOU = "1 Main St, houston, TX 77002"
ATL = "1 Peachtree St, atlanta, GA 30303"


def roofing_license(conn, **over):
    f = dict(kind="license", name="Certified roofing contractor", number="CCC1234567", license_category="roofing",
             license_level="state_certified", valid_area=["12"], holder_name="David", holder_role="owner_qualifier",
             print_on_bids=True)
    f.update(over)
    return credentials.add_credential(conn, **f)


# -- seed ------------------------------------------------------------------------------------------

def test_florida_seed_is_florida_only_and_once(conn):
    first = seed_florida.seed(conn)
    assert first["license"] > 20 and first["permit"] > 20
    assert seed_florida.seed(conn)["already"] is True
    states = {r[0] for r in conn.execute("SELECT DISTINCT jurisdiction_fips FROM compliance_license_rules")}
    assert states == {"12"}


# -- 50 states: a Texas job never gets Florida rules ------------------------------------------------

def test_texas_job_gets_no_florida_rules(fl_conn, net):
    hou = loc(fl_conn, HOU)
    r = check.check_trade(fl_conn, "roofing", hou, loc(fl_conn, HOU), job_value=5000, property_type="single_family")
    assert r["license"]["status"] == "unknown" and "Texas" in r["license"]["reason"]
    assert r["permit"]["status"] == "unknown"
    assert r["needs_research"] == ["48", "48201", "4835000"]
    assert "803" not in str(r)


def test_texas_rules_apply_to_texas_once_researched(fl_conn, net):
    rules.add_license_rule(fl_conn, jurisdiction_fips="48201", work_type="roofing", license_needed="required",
                           license_name="Harris County roofing registration", license_category="roofing_tx")
    hou = loc(fl_conn, HOU)
    r = check.check_trade(fl_conn, "roofing", hou, hou)
    assert r["license"]["status"] == "missing"
    assert [f["where"] for f in r["license"]["findings"]] == ["Harris County"]


# -- licenses --------------------------------------------------------------------------------------

def test_missing_then_met_with_qualifier_license(fl_conn, net):
    nsb = loc(fl_conn, NSB)
    r = check.check_trade(fl_conn, "roofing", nsb, nsb)
    roof = [f for f in r["license"]["findings"] if f["license_category"] == "roofing"][0]
    assert roof["status"] == "missing" and roof["confirm"] is True
    roofing_license(fl_conn)
    r = check.check_trade(fl_conn, "roofing", nsb, nsb)
    roof = [f for f in r["license"]["findings"] if f["license_category"] == "roofing"][0]
    assert roof["status"] == "met" and "CCC1234567" in roof["reason"]
    assert r["license"]["print_license"] == ["CCC1234567"]


def test_employee_not_qualifier_is_gap_unless_setting(fl_conn, net):
    nsb = loc(fl_conn, NSB)
    roofing_license(fl_conn, holder_name="Sam", holder_role="employee_not_qualifier")
    roof = lambda: [f for f in check.check_trade(fl_conn, "roofing", nsb, nsb)["license"]["findings"]  # noqa: E731
                    if f["license_category"] == "roofing"][0]
    assert roof()["status"] == "gap" and "Sam" in roof()["reason"]
    schema.set_setting(fl_conn, "license:satisfied_by", "any_licensed_employee")
    assert roof()["status"] == "met"


def test_expired_license_is_gap(fl_conn, net):
    nsb = loc(fl_conn, NSB)
    roofing_license(fl_conn, expires_on="2026-01-01")
    f = [f for f in check.check_trade(fl_conn, "roofing", nsb, nsb, on_date="2026-12-09")["license"]["findings"]
         if f["license_category"] == "roofing"][0]
    assert f["status"] == "gap" and "expired" in f["reason"]


def test_local_license_does_not_cover_other_county(fl_conn, net):
    credentials.add_credential(fl_conn, kind="license", name="Volusia registered electrical", number="ER1",
                               license_category="electrical", license_level="state_registered",
                               valid_area=["12127"], holder_role="owner_qualifier")
    palm, nsb = loc(fl_conn, PALM), loc(fl_conn, NSB)
    find = lambda site: [f for f in check.check_trade(fl_conn, "electrical", site, nsb)["license"]["findings"]  # noqa
                         if f["license_category"] == "electrical"][0]
    assert find(palm)["status"] == "gap" and "Florida" in find(palm)["reason"]


def test_subcontracted_trade_is_met(fl_conn, net):
    nsb = loc(fl_conn, NSB)
    r = check.check_trade(fl_conn, "electrical", nsb, nsb,
                          subcontracted={"name": "Bright Electric", "license_number": "EC999",
                                         "license_category": "electrical"})
    f = [f for f in r["license"]["findings"] if f["license_category"] == "electrical"][0]
    assert f["status"] == "met" and "Bright Electric" in f["reason"]


def test_no_license_needed_counts_only_after_owner_confirms(fl_conn, net):
    nsb = loc(fl_conn, NSB)
    f = lambda: [x for x in check.check_trade(fl_conn, "window_cleaning", nsb, nsb)["license"]["findings"]  # noqa
                 if x["applies_by"] == "work_location"][0]
    assert f()["status"] == "unknown" and "confirm" in f()["reason"]
    rules.confirm_rule(fl_conn, "license", f()["rule_id"], "owner")
    assert f()["status"] == "not_needed"


def test_depends_is_unknown_with_note(fl_conn, net):
    nsb = loc(fl_conn, NSB)
    f = [x for x in check.check_trade(fl_conn, "pool_service", nsb, nsb)["license"]["findings"]
         if x["applies_by"] == "work_location"][0]
    assert f["status"] == "unknown" and "Cleaning" in f["reason"]


# -- business tax receipts: where the business is, on every job --------------------------------------

def test_business_tax_receipts_checked_at_business_location(fl_conn, net):
    nsb, palm = loc(fl_conn, NSB), loc(fl_conn, PALM)
    btr = lambda: [f for f in check.check_trade(fl_conn, "window_cleaning", palm, nsb)["license"]["findings"]  # noqa
                   if f["applies_by"] == "business_location"]
    assert {f["where"]: f["status"] for f in btr()} == {"Volusia County": "missing",
                                                         "New Smyrna Beach city": "missing"}
    credentials.add_credential(fl_conn, kind="license", name="Volusia BTR", license_category="business_tax_receipt",
                               license_level="business_tax_receipt", valid_area=["12127"], holder_role="company")
    credentials.add_credential(fl_conn, kind="license", name="NSB BTR", license_category="business_tax_receipt",
                               license_level="business_tax_receipt", valid_area=["1248625"], holder_role="company")
    assert {f["status"] for f in btr()} == {"met"}


# -- work in another state ----------------------------------------------------------------------------

def test_doing_business_in_another_state(fl_conn, net):
    rules.add_license_rule(fl_conn, jurisdiction_fips="13", work_type="*", applies_by="doing_business_in_state",
                           license_needed="required", license_name="Georgia foreign registration",
                           license_category="ga_registration")
    nsb, atl = loc(fl_conn, NSB), loc(fl_conn, ATL)
    r = check.check_trade(fl_conn, "window_cleaning", atl, nsb)
    assert any(f["license_name"] == "Georgia foreign registration" and f["status"] == "missing"
               for f in r["license"]["findings"])
    r2 = check.check_trade(fl_conn, "window_cleaning", atl, atl)      # a Georgia business: not needed
    assert not any(f["license_name"] == "Georgia foreign registration" for f in r2["license"]["findings"])


def test_value_threshold(conn, net):
    rules.add_license_rule(conn, jurisdiction_fips="48", work_type="fencing", license_needed="required",
                           license_name="Texas fence license", license_category="fence", value_threshold=1000)
    hou = loc(conn, HOU)
    assert check.check_trade(conn, "fencing", hou, hou, job_value=500)["license"]["status"] == "not_needed"
    assert check.check_trade(conn, "fencing", hou, hou, job_value=5000)["license"]["status"] == "missing"


# -- permits (Florida HB 803 is a Florida row) ----------------------------------------------------------

@pytest.mark.parametrize("work,value,ptype,cats,flood,day,expect", [
    ("siding", 5000, "single_family", [], False, "2026-12-09", "exempt"),
    ("siding", 5000, "single_family", [], None, "2026-12-09", "exempt"),        # with a flood condition
    ("siding", 5000, "single_family", [], True, "2026-12-09", "needed"),        # in a flood zone
    ("siding", 9000, "single_family", [], False, "2026-12-09", "needed"),       # over $7,500
    ("siding", 5000, "commercial", [], False, "2026-12-09", "needed"),
    ("siding", None, "single_family", [], False, "2026-12-09", "needed"),       # value unknown
    ("siding", 5000, "single_family", [], False, "2026-06-01", "needed"),       # before July 1, 2026
    ("electrical", 5000, "single_family", ["electrical"], False, "2026-12-09", "needed"),
])
def test_permit_exemption(fl_conn, net, work, value, ptype, cats, flood, day, expect):
    nsb = loc(fl_conn, NSB)
    p = check.check_trade(fl_conn, work, nsb, nsb, job_value=value, property_type=ptype, work_categories=cats,
                          flood_zone=flood, on_date=day)["permit"]
    assert p["status"] == expect
    if expect == "exempt" and flood is None:
        assert any("flood" in c for c in p["conditions"])


def test_local_permit_rule_beats_state(fl_conn, net):
    rules.add_permit_rule(fl_conn, jurisdiction_fips="1248625", work_type="pressure_washing",
                          permit_needed="required", permit_name="NSB commercial wash permit", status="owner_confirmed")
    nsb = loc(fl_conn, NSB)
    p = check.check_trade(fl_conn, "pressure_washing", nsb, nsb)["permit"]
    assert p["status"] == "needed" and p["permit_name"] == "NSB commercial wash permit"


# -- dated rules --------------------------------------------------------------------------------------

def test_superseded_rule_uses_the_rule_in_force_on_the_date(conn, net):
    rid = rules.add_license_rule(conn, jurisdiction_fips="48", work_type="painting", license_needed="none",
                                 status="owner_confirmed")
    new = rules.supersede_rule(conn, "license", rid, {"license_needed": "required", "license_name": "TX painter",
                                                     "license_category": "paint"}, "2027-01-01", "owner")
    hou = loc(conn, HOU)
    assert check.check_trade(conn, "painting", hou, hou, on_date="2026-12-15")["license"]["status"] == "not_needed"
    assert check.check_trade(conn, "painting", hou, hou, on_date="2027-02-01")["license"]["status"] == "missing"
    old = [r for r in rules.list_rules(conn, "license", "48", include_closed=True) if r["rule_id"] == rid][0]
    assert old["effective_to"] == "2026-12-31" and new != rid


def test_location_unknown(conn):
    r = check.check_trade(conn, "roofing", {}, None)
    assert r["license"]["status"] == "unknown" and "address" in r["notes"][-1]


def test_bad_rule_input_rejected(conn):
    with pytest.raises(rules.RuleError):
        rules.add_license_rule(conn, jurisdiction_fips="FL", work_type="x", license_needed="required")
    with pytest.raises(credentials.CredentialError):
        credentials.add_credential(conn, kind="license", name="x", valid_area=["Volusia"])
