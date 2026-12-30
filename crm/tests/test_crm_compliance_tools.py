"""CRM compliance tools: credentials, license / permit rules and the job check (2026-12-09)."""

import pytest

import crm_compliance_tools as ct
import crm_mcp_tools
from compliance import geo
from compliance.tests.conftest import FakeNet

NSB = "100 Flagler Ave, NSB, FL 32168"
HOU = "1 Main St, houston, TX 77002"


def tool(name):
    return {fn.__name__: fn for fn in ct.TOOLS}[name]


@pytest.fixture
def crm(db_path, monkeypatch):
    monkeypatch.setattr(ct, "_db", lambda: db_path)
    fake = FakeNet()
    monkeypatch.setattr(geo, "FETCH", fake)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    return db_path


def test_tools_registered_and_guarded():
    names = [fn.__name__ for fn in crm_mcp_tools.TOOLS]
    for n in ("crm_credentials", "crm_license_rules", "crm_compliance_check"):
        assert names.count(n) == 1
    assert {"crm_credentials", "crm_license_rules"} <= crm_mcp_tools.MANAGER_ONLY
    assert "crm_compliance_check" not in crm_mcp_tools.MANAGER_ONLY
    for fn in ct.TOOLS:
        assert fn.__doc__ and "Voice examples" in fn.__doc__


def test_credentials_add_list_update_retire(crm):
    creds = tool("crm_credentials")
    assert "No licenses" in creds()
    out = creds(action="add", kind="license", name="Certified roofing contractor", number="CCC1234567",
                license_category="roofing", license_level="state_certified", valid_area="12",
                holder_name="David", holder_role="owner_qualifier", print_on_bids=True)
    assert out.startswith("Added credential #")
    listed = creds()
    assert "CCC1234567" in listed and "area 12" in listed and "(v1)" in listed
    assert "Updated" in creds(action="update", credential_id=1, expires_on="2028-08-31", version=1)
    assert "Someone else changed" in creds(action="update", credential_id=1, number="X", version=1)
    assert "retired" in creds(action="retire", credential_id=1)
    assert "No licenses" in creds()
    assert "RETIRED" in creds(include_retired=True)


def test_credentials_bad_input_is_a_message(crm):
    creds = tool("crm_credentials")
    assert "Could not do that" in creds(action="add", kind="license", name="x", valid_area="Florida")
    assert "Could not do that" in creds(action="add", kind="spaceship", name="x")
    assert "credential_id" in creds(action="retire")
    assert "any_licensed_employee" in creds(action="setting", setting="license:satisfied_by", value="anyone")
    assert "set to any_licensed_employee" in creds(action="setting", setting="license:satisfied_by",
                                                   value="any_licensed_employee")


def test_check_roofing_in_florida_missing_then_met(crm):
    check = tool("crm_compliance_check")
    out = check(work_type="roofing", address=NSB)
    assert "Volusia County" in out and "MISSING" in out and "Business address not set" in out
    tool("crm_credentials")(action="add", kind="license", name="Certified roofing contractor", number="CCC1234567",
                            license_category="roofing", license_level="state_certified", valid_area="12",
                            holder_name="David", holder_role="owner_qualifier", print_on_bids=True)
    out = check(work_type="roofing", address=NSB)
    assert "[ok]" in out and "Put on the bid: license CCC1234567" in out


def test_check_texas_job_gets_no_florida_rules(crm):
    out = tool("crm_compliance_check")(work_type="roofing, painting", address=HOU, job_value=5000,
                                       property_type="single_family")
    assert "TX" in out and "No license rules researched for Texas" in out
    assert "7,500" not in out and "803" not in out
    assert "Not researched yet for: 48, 48201, 4835000" in out


def test_check_small_job_exemption_florida_only(crm):
    small = dict(work_type="roofing", job_value=5000, property_type="single_family", flood_zone="no")
    assert "Exempt from the permit" in tool("crm_compliance_check")(address=NSB, **small)
    assert "Permit needed" in tool("crm_compliance_check")(address=NSB, **{**small, "job_value": 9000})
    assert "Exempt" not in tool("crm_compliance_check")(address=HOU, **small)
    assert "Permit needed" in tool("crm_compliance_check")(address=NSB, **{**small, "work_type": "electrical"})


def test_rules_add_list_confirm_for_texas(crm):
    lr = tool("crm_license_rules")
    assert "No license rules for 48201" in lr(place="48201")
    out = lr(action="add", place="48201", work_type="roofing", needed="required",
             name="Harris County roofing registration", source_url="https://example.gov/roofing")
    assert "Added license rule #" in out and "AI researched" in out
    rid = int(out.split("#")[1].split()[0])
    listed = lr(place="48201")
    assert "Harris County roofing registration" in listed and "ai_researched" in listed
    assert "confirmed" in lr(action="confirm", rule_id=rid)
    assert " confirmed" in lr(place="48201")
    # an address works as the place (its most specific level - the city)
    assert "Added permit rule" in lr(action="add", kind="permit", place=HOU, work_type="roofing", needed="required",
                                     name="Houston building permit")
    assert "4835000" in lr(kind="permit", place="4835000")
    assert "needed must be" in lr(action="add", place="48", work_type="roofing", needed="maybe") \
        or "license_needed must be" in lr(action="add", place="48", work_type="roofing", needed="maybe")


def test_unknown_place_goes_on_research_list_and_agents_tool(crm, monkeypatch):
    from compliance import ai
    monkeypatch.setattr(ai, "ASK", None)
    monkeypatch.setattr(ai, "provider", lambda: "chat_only")
    out = tool("crm_compliance_check")(work_type="roofing", address=HOU)
    assert "can make mistakes" in out
    assert "added to the License Research list (3 new)" in out
    assert "already on the License Research list" in tool("crm_compliance_check")(work_type="roofing", address=HOU)
    agents = tool("crm_compliance_agents")
    st = agents()
    assert "3 waiting" in st and "not running" in st and "API key" in st
    assert "didn't run" in agents(action="research")
    assert "added to the research list" in agents(action="queue", place="12127", work_type="roofing")
    assert "Watching #" in agents(action="watch_add", url="https://www.thumbtack.com/pro", kind="provider",
                                  label="Thumbtack")
    assert "Thumbtack" in agents(action="sources")
    assert "No proposals" in agents(action="proposals")
    assert "proposal_id" in agents(action="apply")
    assert "crm_compliance_agents" in crm_mcp_tools.MANAGER_ONLY


def test_business_address_saved(crm):
    out = tool("crm_credentials")(action="business_address", business_address=NSB)
    assert "Business address saved" in out and "Volusia County" in out
    assert "Business address not set" not in tool("crm_compliance_check")(work_type="roofing", address=NSB)
