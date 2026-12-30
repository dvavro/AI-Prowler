"""The Inspector agent: editions, prompts, parsing, running and applying.

A fake provider stands in for Claude, Grok and Muse: no real API calls, no
token cost. The zip lookup is served from the seeded zip_cache: no network.
"""
import json
import urllib.error
import urllib.request
from datetime import date

import pytest

from estimator.agents import providers, roles
from estimator.context import RequestContext, personal_context
from estimator.errors import InvalidInput, NotFound, PermissionDenied
from estimator.estimating import inspection_refs
from estimator.estimating import inspection_review as ir
from estimator.estimating import quick, service
from estimator.estimating.zip_lookup import code_edition, nec_edition

CTX = personal_context()
MANAGER = RequestContext(user_id="olga", role="manager")
FIELD = RequestContext(user_id="fred", role="field")
NOW = "2026-11-18T10:00:00+00:00"
ON_DATE = date(2026, 11, 18)          # Florida is on the 2020 NEC / FBC 8th Edition that day
ELEC = {"outlets": 10, "switches": 4, "lights": 6, "gfci": 0}
ROOF = {"roof_area_sqft": 2000, "pitch": "5/12", "material": "architectural"}
ADDR = "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168"


class FakeTextProvider:
    """Answers like Claude or Grok would. replies[provider] is a list of texts
    (or exceptions) used in order. ask_vision must never be called - the
    inspection review is text-only, no images."""

    def __init__(self):
        self.keys = {"claude_api": True, "grok_api": True, "muse_api": True}
        self.replies = {"claude_api": [], "grok_api": [], "muse_api": []}
        self.calls = []

    def ready(self, provider):
        return (True, "") if self.keys.get(provider) else (False, "no API key saved")

    def model_for(self, provider):
        return {"claude_api": "claude-sonnet-5-5", "grok_api": "grok-4.3",
                "muse_api": "muse-spark-1.3"}[provider]

    def ask(self, provider, system, user, model=""):
        self.calls.append({"provider": provider, "system": system, "user": user, "model": model})
        r = self.replies[provider].pop(0) if self.replies[provider] else "{}"
        if isinstance(r, Exception):
            raise r
        return r, {"input": 3000, "output": 200}

    def ask_vision(self, provider, system, user, images, model=""):
        raise AssertionError("the inspection review must use ask, not ask_vision")

    def cost(self, model, usage):           # $2 / $10 per 1M tokens, like Sonnet
        return round((usage["input"] * 2 + usage["output"] * 10) / 1_000_000, 5)


@pytest.fixture
def fake():
    f = FakeTextProvider()
    providers.set_provider(f)
    yield f
    providers.set_provider(None)


def _cache_nsb(db):
    """32168 in the zip cache with its county (2026-12-01), so nothing goes to the network."""
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county, county_fips,"
               " looked_up_at) VALUES ('32168', 'New Smyrna Beach', 'Florida', 'FL', '29.0258', '-80.9270',"
               " 'Volusia County', '12127', ?)", (NOW,))


@pytest.fixture
def elec(db):
    """An electrical estimate in New Smyrna Beach, with the zip cached (no network)."""
    _cache_nsb(db)
    e = service.create_estimate(db, CTX, "Electrical test", address=ADDR)
    return quick.answer(db, CTX, e["id"], "electrical", ELEC, e["rev"])


@pytest.fixture
def multi(db):
    """An electrical + roofing estimate in New Smyrna Beach, zip cached."""
    _cache_nsb(db)
    e = service.create_estimate(db, CTX, "Two trades", address=ADDR)
    e = quick.answer(db, CTX, e["id"], "electrical", ELEC, e["rev"])
    return quick.answer(db, CTX, e["id"], "roofing", ROOF, e["rev"])


def _on(db, provider="claude_api", **extra):
    return roles.update_role(db, CTX, "inspector", {"provider": provider, **extra}, confirm=True)


def _reply(*items):
    return json.dumps({"checklist": list(items)})


GFCI_ITEM = {"id": "gfci", "description": "GFCI protection in bathrooms, kitchens, garage, laundry, outdoors",
             "code_ref": "210.8", "status": "missing", "note": "no GFCI outlets priced",
             "suggested_action": {"price_key": "el_gfci_ea", "quantity": 2, "unit": "ea",
                                  "description": "GFCI outlets"}}
AFCI_ITEM = {"id": "afci", "description": "AFCI protection on bedroom and living-area circuits",
             "code_ref": "210.12", "status": "flag", "note": "bedroom circuits not broken out"}
SURGE_ITEM = {"id": "surge_protection", "description": "Whole-house surge protection device",
              "code_ref": "230.67", "status": "pass", "note": "surge protector priced"}
ROOF_ITEM = {"id": "underlayment", "description": "Underlayment per R905.1.1",
             "code_ref": "R905.1.1", "status": "pass", "note": "self-adhering underlayment priced"}


def _section(est, module_id):
    return next(s for s in est["sections"] if s["module_id"] == module_id)


# ------------------------------------------------------------------ the role and the edition

def test_inspector_role_exists_starts_off_and_works_now(db):
    meta = roles.ROLES["inspector"]
    assert meta["label"] == "Inspector" and meta["works_now"] is True
    got = roles.get_role(db, "default", "inspector")
    assert got["provider"] == "off" and got["ready"] is False
    assert "inspector" in {r["role"] for r in roles.overview(db, "default")["roles"]}


def test_nec_edition_florida_switches_on_dec_31_2026():
    assert nec_edition("FL", date(2026, 6, 1)) == {"edition": "2020", "code": "FBC 8th Edition",
                                                   "note": "Florida Building Code 8th Edition adopts the 2020 NEC"
                                                           " until December 30, 2026."}
    assert nec_edition("FL", date(2026, 12, 30))["edition"] == "2020"
    assert nec_edition("FL", date(2026, 12, 31)) == {"edition": "2023", "code": "FBC 9th Edition",
                                                     "note": "Florida Building Code 9th Edition adopts the 2023 NEC"
                                                             " from December 31, 2026."}
    assert nec_edition("FL", date(2027, 1, 1))["edition"] == "2023"
    assert nec_edition("fl", "2026-11-18")["edition"] == "2020"          # lowercase and ISO strings work


def test_nec_edition_unknown_state_is_a_fallback():
    for state in ("GA", "TX", "", None):
        out = nec_edition(state)
        assert out["edition"] is None and out["code"] is None
        assert "not in the local table" in out["note"] and "AHJ" in out["note"]


# ------------------------------------------------------------------ the prompt and the parsing

def test_prompt_carries_answers_lines_jurisdiction_edition_and_reference(db, elec):
    est = service.get_estimate(db, CTX, elec["id"])
    system, user = ir.build_prompt(
        est, _section(est, "electrical"),
        {"zip": "32168", "city": "New Smyrna Beach", "state": "Florida", "state_abbr": "FL",
         "verified": True},
        code_edition("FL", "electrical", ON_DATE), "electrical")
    assert "Outlets (standard duplex): 10" in user and "GFCI outlets: 0" in user       # the electrical answers
    assert "Outlets and plates" in user                               # the line items
    assert "New Smyrna Beach, Florida (FL)" in user                   # the jurisdiction
    assert "2020 NEC under FBC 8th Edition" in user                  # the NEC edition
    assert "permit application date" in user                          # how the edition was picked
    for ref in ("210.8", "230.67", "210.12", "110.26", "NFPA 72"):   # the reference requirements
        assert ref in user, ref
    assert "verify with the AHJ" in user and "verify with the AHJ" in system
    assert "ONLY one JSON object" in system
    assert "electrical inspection assistant" in system and "National Electrical Code" in system


def test_prompt_is_per_trade(db, multi):
    est = service.get_estimate(db, CTX, multi["id"])
    system, user = ir.build_prompt(
        est, _section(est, "roofing"),
        {"zip": "32168", "city": "New Smyrna Beach", "state": "Florida", "state_abbr": "FL",
         "verified": True},
        code_edition("FL", "roofing", ON_DATE), "roofing")
    assert "Roofing answers:" in user
    assert "Roof area seen from above (include overhangs): 2000" in user
    assert "Florida Building Code 8th Edition" in user               # the FBC edition, not an NEC year
    assert "2020 NEC" not in user
    for ref in ("R905.1.1", "R905.2.2", "R806.2", "R903.2"):          # the roofing references
        assert ref in user, ref
    assert "210.8" not in user                                        # no electrical references leak in
    assert "roofing inspection assistant" in system and "Florida Building Code" in system


def test_prompt_reviews_permitting_for_the_zip_code(db, multi):
    """2026-12-01 (David): the review also checks permitting - who issues the permit for this zip, whether the work
    needs one, the fee, the license, the Notice of Commencement, and (roofing, windows) the product approvals."""
    est = service.get_estimate(db, CTX, multi["id"])
    jur = {"zip": "32168", "city": "New Smyrna Beach", "state": "Florida", "state_abbr": "FL", "verified": True}
    system, user = ir.build_prompt(est, _section(est, "roofing"), jur, code_edition("FL", "roofing", ON_DATE),
                                   "roofing")
    assert "Permitting — review these for this job's zip code (zip 32168 — New Smyrna Beach, FL)" in user
    for pid in ("permit_authority", "permit_required", "permit_exemption", "permit_fee", "permit_contractor",
                "permit_noc", "permit_product_approval"):
        assert f"[{pid}]" in user, pid
    assert "Never state a fee amount, a phone number or a web address" in user
    assert "permitting items for the job's zip code" in system
    _, euser = ir.build_prompt(est, _section(est, "electrical"), jur, code_edition("FL", "electrical", ON_DATE),
                               "electrical")
    assert "[permit_required]" in euser and "[permit_product_approval]" not in euser   # no approvals for wiring
    _, unknown = ir.build_prompt(est, _section(est, "roofing"),
                                 {"zip": "32168", "city": None, "state": None, "state_abbr": None},
                                 code_edition(None, "roofing", ON_DATE), "roofing")
    assert "zip 32168 (city and county unverified)" in unknown


STATES = {   # 2026-12-01 (David: "the whole inspection must be zip code based ... across all 50 states")
    "FL": {"zip": "32168", "city": "New Smyrna Beach", "state": "Florida", "state_abbr": "FL",
           "county": "Volusia County", "verified": True},
    "CA": {"zip": "92314", "city": "Big Bear City", "state": "California", "state_abbr": "CA",
           "county": "San Bernardino County", "verified": True},
    "MN": {"zip": "55802", "city": "Duluth", "state": "Minnesota", "state_abbr": "MN",
           "county": "Saint Louis County", "verified": True},
    "TX": {"zip": "77550", "city": "Galveston", "state": "Texas", "state_abbr": "TX",
           "county": "Galveston County", "verified": True},
    "AZ": {"zip": "85001", "city": "Phoenix", "state": "Arizona", "state_abbr": "AZ",
           "county": "Maricopa County", "verified": True},
}


@pytest.mark.parametrize("st", sorted(STATES))
def test_the_review_works_for_any_states_zip_code(db, multi, st):
    est = service.get_estimate(db, CTX, multi["id"])
    jur = STATES[st]
    system, user = ir.build_prompt(est, _section(est, "roofing"), jur, code_edition(st, "roofing", ON_DATE), "roofing")
    assert f"Jurisdiction: {jur['city']}, {jur['state']} ({st})" in user
    assert f"County: {jur['county']} (from the zip code's center" in user
    for jid in ("jurisdiction_codes", "jurisdiction_climate_zone", "jurisdiction_design_loads"):
        assert f"[{jid}]" in user, jid
    assert "R905.2.6.1" in user and "R905.1.2" in user                 # the IRC section numbers stand everywhere
    if st == "FL":
        assert "Florida Building Code" in system and "8th Edition" in user
    else:
        assert "Florida" not in system and f"as adopted in {jur['state']}" in system
        assert "International Residential Code (IRC)" in system
        assert "not in the local table — name the edition this state" in user
        assert "Rule 61G20-3" not in user and "F.S. 713.13" not in user
    assert ("[ca_wui_roof]" in user) == (st == "CA")                   # California's wildfire rules
    assert ("[permit_windstorm]" in user) == (st == "TX")              # the Texas coast windstorm program


def test_energy_items_go_by_the_climate_zone_not_florida():
    for m in ("insulation", "windows_doors"):
        text = json.dumps(inspection_refs.code_requirements(m, "MN"))
        assert "for the job's climate zone" in text and "(Climate Zone 2)" not in text
    assert "FBC" not in json.dumps(inspection_refs.REFERENCE_REQUIREMENTS)          # model-code numbers only
    assert [r["id"] for r in inspection_refs.jurisdiction_requirements("electrical")] == ["jurisdiction_codes"]
    assert {r["id"] for r in inspection_refs.jurisdiction_requirements("windows_doors")} == {
        "jurisdiction_codes", "jurisdiction_climate_zone", "jurisdiction_design_loads"}


def test_a_missing_county_is_left_to_the_ai_to_name(db, multi):
    est = service.get_estimate(db, CTX, multi["id"])
    jur = {**STATES["MN"], "county": None}
    _, user = ir.build_prompt(est, _section(est, "roofing"), jur, code_edition("MN", "roofing", ON_DATE), "roofing")
    assert "County: not looked up - name the county this zip code is in and flag it to verify" in user


def test_jurisdiction_items_are_their_own_group():
    item = {"id": "jurisdiction_climate_zone", "description": "Climate zone", "code_ref": "IECC Table R301.1",
            "status": "pass", "note": "Volusia County is climate zone 2A"}
    out = ir.parse_review_response(_reply(item, ROOF_ITEM))
    assert [i["group"] for i in out] == ["jurisdiction", "code"]


def test_permit_items_follow_the_state():
    """2026-12-01 (David: sold nationwide): FL# / NOA and the Florida statutes only in Florida; the IRC-based list
    everywhere else; Texas adds the TDI windstorm item on the coast trades."""
    def ids(m, s):
        return {r["id"]: r for r in inspection_refs.permit_requirements(m, s)}
    fl, ga, tx = ids("windows_doors", "FL"), ids("windows_doors", "GA"), ids("windows_doors", "tx")
    assert "permit_product_approval" in fl and fl["permit_noc"]["code_ref"] == "F.S. 713.13"
    for other in (ga, tx, ids("windows_doors", None)):
        text = json.dumps(other)
        assert "permit_product_approval" not in other and "Miami-Dade" not in text and "F.S." not in text
        assert other["permit_product_label"]["code_ref"].startswith("IRC R609") and "permit_lien_notice" in other
    assert "permit_windstorm" in tx and "permit_windstorm" not in ga
    assert "permit_windstorm" not in ids("electrical", "TX")              # wiring isn't in the windstorm program


def test_prompt_uses_the_zips_state_for_permits(db, multi):
    est = service.get_estimate(db, CTX, multi["id"])
    jur = {"zip": "77550", "city": "Galveston", "state": "Texas", "state_abbr": "TX", "verified": True}
    _, user = ir.build_prompt(est, _section(est, "roofing"), jur, code_edition("TX", "roofing", ON_DATE), "roofing")
    assert "(zip 77550 — Galveston, TX)" in user and "[permit_windstorm]" in user
    assert "Rule 61G20-3" not in user and "F.S. 713.13" not in user
    _, unknown = ir.build_prompt(est, _section(est, "roofing"),
                                 {"zip": "32168", "city": None, "state": None, "state_abbr": None},
                                 code_edition(None, "roofing", ON_DATE), "roofing")
    assert "the general US items" in unknown and "[permit_product_label]" in unknown


def test_permit_items_are_their_own_group():
    permit = {"id": "permit_required", "description": "A building permit is required", "code_ref": "FBC-B 105.1",
              "status": "missing", "note": "window replacement needs a permit in New Smyrna Beach",
              "suggested_action": {"price_key": "rf_permit_ea", "quantity": 1, "unit": "ea", "description": "Permit"}}
    out = ir.parse_review_response(_reply(ROOF_ITEM, permit))
    assert [(i["id"], i["group"]) for i in out] == [("underlayment", "code"), ("permit_required", "permit")]
    assert all(r["id"].startswith("permit_") and r["code_ref"]
               for m in ("windows_doors", "roofing", "electrical") for r in inspection_refs.permit_requirements(m))
    assert {r["id"] for r in inspection_refs.permit_requirements("windows_doors")} >= {
        "permit_product_approval", "permit_drawings"}


def test_reference_requirements_cover_the_residential_list():
    refs = {r["id"]: r for r in inspection_refs.REFERENCE_REQUIREMENTS["electrical"]}
    assert len(refs) == 18 and refs["gfci"]["code_ref"] == "210.8"
    assert refs["surge_protection"]["code_ref"] == "230.67"
    assert refs["kitchen_circuits"]["code_ref"] == "210.11(C)(1)"
    assert refs["wire_gauge"]["code_ref"].startswith("240.4")
    assert all(r["description"] and r["code_ref"]
               for r in inspection_refs.REFERENCE_REQUIREMENTS["electrical"])


def test_parse_valid_review():
    out = ir.parse_review_response(_reply(GFCI_ITEM, AFCI_ITEM, SURGE_ITEM))
    assert [i["status"] for i in out] == ["missing", "flag", "pass"]
    assert out[0]["suggested_action"] == {"price_key": "el_gfci_ea", "quantity": 2, "unit": "ea",
                                          "description": "GFCI outlets"}
    assert "suggested_action" not in out[1]
    # code fences around the JSON are tolerated
    assert ir.parse_review_response("```json\n" + _reply(AFCI_ITEM) + "\n```")[0]["id"] == "afci"


@pytest.mark.parametrize("bad", ["not json", "", "{}", '{"checklist": []}', '{"checklist": "no"}',
                                 '{"checklist": [{"id": "x"}]}',
                                 '{"checklist": [{"id": "x", "description": "d", "code_ref": "1", "status": "ok"}]}',
                                 '{"checklist": [{"id": "x", "description": "d", "code_ref": "1", "status": "pass",'
                                 ' "suggested_action": {"quantity": 1}}]}',
                                 '{"checklist": [{"id": "x", "description": "d", "code_ref": "1", "status": "pass"},'
                                 ' {"id": "x", "description": "d2", "code_ref": "2", "status": "pass"}]}'])
def test_parse_rejects_bad_answers(bad):
    with pytest.raises(ir.InspectionReviewError):
        ir.parse_review_response(bad)


# ------------------------------------------------------------------ running

def test_run_review_stores_a_review(db, elec, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(GFCI_ITEM, AFCI_ITEM)]
    out = ir.run_review(db, CTX, elec["id"], on_date=ON_DATE)
    assert len(out["reviews"]) == 1
    review = out["reviews"][0]
    assert review["module_id"] == "electrical"
    assert review["zip_code"] == "32168" and review["status"] == "complete"
    assert review["jurisdiction"]["city"] == "New Smyrna Beach"
    assert review["jurisdiction"]["verified"] is True
    assert review["jurisdiction"]["edition"]["code"] == "FBC 8th Edition"
    assert review["code_edition"] == "2020"
    assert [i["id"] for i in review["checklist"]] == ["gfci", "afci"]
    assert ir.latest_review(db, "default", elec["id"])["id"] == review["id"]
    assert len(fake.calls) == 1 and fake.calls[0]["model"] == "claude-sonnet-5-5"
    assert fake.calls[0]["provider"] == "claude_api"


def test_run_review_reviews_every_trade_on_a_multi_trade_estimate(db, multi, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(GFCI_ITEM), _reply(ROOF_ITEM)]
    out = ir.run_review(db, CTX, multi["id"], on_date=ON_DATE)
    assert [r["module_id"] for r in out["reviews"]] == ["electrical", "roofing"]
    assert [r["checklist"][0]["id"] for r in out["reviews"]] == ["gfci", "underlayment"]
    assert out["reviews"][1]["code_edition"] == "8th Edition"
    assert out["reviews"][1]["jurisdiction"]["edition"]["code"] == "Florida Building Code 8th Edition"
    rows = db.execute("SELECT module_id FROM inspection_reviews ORDER BY id").fetchall()
    assert [r["module_id"] for r in rows] == ["electrical", "roofing"]   # one stored row per trade
    assert len(fake.calls) == 2                                          # one LLM call per trade
    assert "210.8" in fake.calls[0]["user"] and "R905.2.2" in fake.calls[1]["user"]
    assert fake.calls[1]["system"] != fake.calls[0]["system"]            # a prompt per trade
    log = db.execute("SELECT purpose FROM ai_log ORDER BY id").fetchall()
    assert [r["purpose"] for r in log] == ["Inspection review (Electrical)",
                                          "Inspection review (Roofing)"]


def test_run_review_with_module_id_reviews_one_trade(db, multi, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(ROOF_ITEM)]
    out = ir.run_review(db, CTX, multi["id"], module_id="roofing", on_date=ON_DATE)
    assert [r["module_id"] for r in out["reviews"]] == ["roofing"]
    assert len(fake.calls) == 1
    assert db.execute("SELECT COUNT(*) FROM inspection_reviews").fetchone()[0] == 1


def test_run_review_is_atomic_when_one_trade_fails_to_parse(db, multi, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(GFCI_ITEM), "not json"]
    with pytest.raises(ir.InspectionReviewError, match="Roofing"):
        ir.run_review(db, CTX, multi["id"], on_date=ON_DATE)
    assert db.execute("SELECT COUNT(*) FROM inspection_reviews").fetchone()[0] == 0
    assert ir.latest_review(db, "default", multi["id"]) is None          # nothing stored from the run
    row = db.execute("SELECT ok, error FROM ai_log ORDER BY id DESC LIMIT 1").fetchone()
    assert row["ok"] == 0 and "JSON" in row["error"]


def test_latest_review_filters_by_trade_and_latest_reviews_groups(db, multi, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(GFCI_ITEM), _reply(ROOF_ITEM)]
    ir.run_review(db, CTX, multi["id"], on_date=ON_DATE)
    assert ir.latest_review(db, "default", multi["id"], "roofing")["checklist"][0]["id"] == "underlayment"
    assert ir.latest_review(db, "default", multi["id"], "electrical")["checklist"][0]["id"] == "gfci"
    assert ir.latest_review(db, "default", multi["id"], "plumbing") is None
    by_trade = ir.latest_reviews(db, "default", multi["id"])
    assert sorted(by_trade) == ["electrical", "roofing"]
    assert by_trade["roofing"]["module_id"] == "roofing"


def test_reviewable_on_lists_the_trades_with_checklists(db, multi):
    est = service.get_estimate(db, CTX, multi["id"])
    assert ir.reviewable_on(est) == ["electrical", "roofing"]


def test_run_review_logs_usage_and_the_ai_log(db, elec, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(AFCI_ITEM)]
    ir.run_review(db, CTX, elec["id"], on_date=ON_DATE)
    usage = db.execute("SELECT role, task_id, ok FROM agent_usage").fetchall()
    assert [(r["role"], r["task_id"], r["ok"]) for r in usage] == [("inspector", None, 1)]
    log = db.execute("SELECT role, purpose, estimate_id, ok FROM ai_log").fetchall()
    assert [(r["role"], r["purpose"], r["estimate_id"], r["ok"]) for r in log] == [
        ("inspector", "Inspection review (Electrical)", elec["id"], 1)]


def test_run_review_uses_the_backup_provider(db, elec, fake):
    _on(db, fallback_provider="grok_api")
    fake.replies["claude_api"] = [RuntimeError("boom")]
    fake.replies["grok_api"] = [_reply(AFCI_ITEM)]
    out = ir.run_review(db, CTX, elec["id"], on_date=ON_DATE)
    assert out["reviews"][0]["checklist"][0]["id"] == "afci"
    assert [c["provider"] for c in fake.calls] == ["claude_api", "grok_api"]
    assert sorted(r["ok"] for r in db.execute("SELECT ok FROM agent_usage")) == [0, 1]


def test_run_review_works_when_the_zip_lookup_is_unreachable(db, fake, monkeypatch):
    e = service.create_estimate(db, CTX, "Orlando job", address="9 Pine St, Orlando, FL 32801")
    e = quick.answer(db, CTX, e["id"], "electrical", ELEC, e["rev"])
    _on(db)
    fake.replies["claude_api"] = [_reply(AFCI_ITEM)]

    def down(url, timeout=None):
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(urllib.request, "urlopen", down)
    out = ir.run_review(db, CTX, e["id"], on_date=ON_DATE)
    review = out["reviews"][0]
    assert review["jurisdiction"]["verified"] is False and review["jurisdiction"]["city"] is None
    assert review["code_edition"] is None and review["checklist"][0]["id"] == "afci"


def test_run_review_refuses_when_the_role_is_off(db, elec, fake):
    with pytest.raises(InvalidInput, match="off"):
        ir.run_review(db, CTX, elec["id"])


def test_run_review_refuses_when_the_provider_isnt_ready(db, elec, fake):
    _on(db)
    fake.keys["claude_api"] = False
    with pytest.raises(InvalidInput, match="can't run yet"):
        ir.run_review(db, CTX, elec["id"])


def test_run_review_refuses_a_services_only_estimate(db, fake):
    e = service.create_estimate(db, CTX, "Windows")
    e = quick.answer(db, CTX, e["id"], "window_cleaning", {"windows": 10}, e["rev"])
    _on(db)
    with pytest.raises(InvalidInput, match="no trade with an inspection checklist"):
        ir.run_review(db, CTX, e["id"])
    assert fake.calls == []                                     # refused before any LLM call


def test_run_review_refuses_a_trade_without_a_checklist(db, elec, fake):
    e = quick.answer(db, CTX, elec["id"], "painting", {"wall_sqft": 1000}, elec["rev"])
    _on(db)
    with pytest.raises(InvalidInput, match="no inspection checklist"):
        ir.run_review(db, CTX, e["id"], module_id="painting")
    assert fake.calls == []


def test_run_review_refuses_a_module_id_not_on_the_estimate(db, elec, fake):
    _on(db)
    with pytest.raises(InvalidInput, match="has no Roofing section"):
        ir.run_review(db, CTX, elec["id"], module_id="roofing")


def test_run_review_refuses_without_a_zip(db, fake):
    e = service.create_estimate(db, CTX, "No address")
    e = quick.answer(db, CTX, e["id"], "electrical", ELEC, e["rev"])
    _on(db)
    with pytest.raises(InvalidInput, match="no zip code"):
        ir.run_review(db, CTX, e["id"])
    with pytest.raises(InvalidInput, match="isn't a zip code"):
        ir.run_review(db, CTX, e["id"], zip_code="123")


def test_run_review_refuses_when_the_budget_is_used_up(db, elec, fake):
    _on(db)
    roles.update_budget(db, CTX, {"daily_cents": 0}, confirm=True)
    with pytest.raises(ir.InspectionReviewError, match="budget"):
        ir.run_review(db, CTX, elec["id"], on_date=ON_DATE)


def test_run_review_requires_an_edit_role(db, elec, fake):
    _on(db)
    with pytest.raises(PermissionDenied):
        ir.run_review(db, FIELD, elec["id"], on_date=ON_DATE)


def test_run_review_with_an_unusable_answer_logs_the_failure(db, elec, fake):
    _on(db)
    fake.replies["claude_api"] = ["not json"]
    with pytest.raises(ir.InspectionReviewError, match="didn't answer with JSON"):
        ir.run_review(db, CTX, elec["id"], on_date=ON_DATE)
    assert ir.latest_review(db, "default", elec["id"]) is None      # no partial review stored
    row = db.execute("SELECT ok, error FROM ai_log").fetchone()
    assert row["ok"] == 0 and "JSON" in row["error"]


def test_a_cut_off_answer_still_counts_what_it_cost(db, elec, fake):
    """2026-11-20 (David: "the AI couldn't answer: ... cut off at the 1500-token limit (0 characters came back)"):
    the tokens of a cut-off answer are paid for, so the AI Log and the daily budget count them."""
    class Cut(RuntimeError):
        usage = {"input": 3000, "output": 32000}
    _on(db)
    fake.replies["claude_api"] = [Cut("the AI's answer was cut off at the 32000-token limit (0 characters came back)")]
    with pytest.raises(ir.InspectionReviewError, match="cut off"):
        ir.run_review(db, CTX, elec["id"], on_date=ON_DATE)
    row = db.execute("SELECT ok, input_tokens, output_tokens, cost_micros FROM ai_log").fetchone()
    assert row["ok"] == 0 and (row["input_tokens"], row["output_tokens"]) == (3000, 32000) and row["cost_micros"] > 0
    spent = db.execute("SELECT SUM(cost_micros) FROM agent_usage").fetchone()[0]
    assert spent == row["cost_micros"]                               # the budget meter sees it too


def test_inspector_setting(db, fake):
    assert ir.inspector_setting(db, "default")["enabled"] is False
    _on(db)
    s = ir.inspector_setting(db, "default")
    assert s["enabled"] is True and s["provider"] == "claude_api" and s["ready"] is True
    assert s["provider_label"] == "Claude API key" and s["why_not"] == ""


# ------------------------------------------------------------------ applying

def _reviewed(db, elec, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply(GFCI_ITEM, AFCI_ITEM)]
    return ir.run_review(db, CTX, elec["id"], on_date=ON_DATE)["reviews"][0]


def test_apply_adds_the_suggested_item_as_a_hand_line(db, elec, fake):
    review = _reviewed(db, elec, fake)
    out = ir.apply_item(db, CTX, elec["id"], review["id"], "gfci", elec["rev"])
    custom = next(s for s in out["sections"] if s["module_id"] == "custom")
    line = next(ln for ln in custom["lines"] if ln["price_key"] == "el_gfci_ea")
    assert line["description"] == "GFCI outlets" and line["quantity"] == "2" and line["unit"] == "ea"


def test_an_applied_line_survives_a_re_price(db, elec, fake):
    review = _reviewed(db, elec, fake)
    after = ir.apply_item(db, CTX, elec["id"], review["id"], "gfci", elec["rev"])
    repriced = quick.answer(db, CTX, elec["id"], "electrical", ELEC, after["rev"])
    custom = next(s for s in repriced["sections"] if s["module_id"] == "custom")
    assert any(ln["price_key"] == "el_gfci_ea" for ln in custom["lines"])


def test_apply_refuses_an_unknown_price_key(db, elec, fake):
    _on(db)
    fake.replies["claude_api"] = [_reply({**GFCI_ITEM, "suggested_action": {"price_key": "el_nope_ea"}})]
    review = ir.run_review(db, CTX, elec["id"], on_date=ON_DATE)["reviews"][0]
    with pytest.raises(NotFound, match="el_nope_ea"):
        ir.apply_item(db, CTX, elec["id"], review["id"], "gfci", elec["rev"])


def test_an_item_not_in_the_price_book_can_be_picked_or_priced(db, elec, fake):
    """2026-11-23 (David: "when I review the inspection and click add to the estimate, nothing happens"): the AI named
    items that aren't in the price book (subpanel_100a, ground_rod). The review says so, with the closest real items
    (a close one first and marked strong), and the person adds a picked item or types a unit cost."""
    _on(db)
    sub = {"id": "subpanel", "description": "Neutral and ground separated in subpanels", "code_ref": "250.24(A)(5)",
           "status": "missing", "note": "", "suggested_action": {"price_key": "subpanel_100a", "quantity": 1,
                                                                 "unit": "ea", "description": "100 Amp subpanel"}}
    rod = {"id": "rods", "description": "Grounding electrode system", "code_ref": "250.50", "status": "missing",
           "note": "", "suggested_action": {"price_key": "ground_rod", "quantity": 2, "unit": "ea",
                                            "description": "8 ft ground rods to the shed subpanel"}}
    fake.replies["claude_api"] = [_reply(GFCI_ITEM, sub, rod)]
    review = ir.run_review(db, CTX, elec["id"], on_date=ON_DATE)["reviews"][0]
    # the AI was given the trade's real items
    assert "- el_subpanel_100a_ea — 100 Amp subpanel" in fake.calls[-1]["user"]
    acts = {i["id"]: i["suggested_action"] for i in review["checklist"]}
    assert acts["gfci"]["in_price_book"] is True and acts["gfci"]["price"]["unit"] == "ea"
    assert acts["subpanel"]["in_price_book"] is False
    assert acts["subpanel"]["matches"][0]["price_key"] == "el_subpanel_100a_ea" and acts["subpanel"]["matches"][0]["strong"]
    assert not any(m["strong"] for m in acts["rods"]["matches"])           # nothing close: the person types a price
    # adding it as is: refused with the closest items, the message says what to do
    with pytest.raises(NotFound, match="pick an item from your price book or type a unit cost") as e:
        ir.apply_item(db, CTX, elec["id"], review["id"], "subpanel", elec["rev"])
    assert e.value.details["matches"][0]["price_key"] == "el_subpanel_100a_ea"
    out = ir.apply_item(db, CTX, elec["id"], review["id"], "subpanel", elec["rev"], price_key="el_subpanel_100a_ea")
    out = ir.apply_item(db, CTX, elec["id"], review["id"], "rods", out["rev"], unit_cost_cents=3500, quantity="3")
    custom = next(s for s in out["sections"] if s["module_id"] == "custom")
    got = {(ln["price_key"], ln["quantity"], ln["unit_cost_cents"]) for ln in custom["lines"]}
    assert ("el_subpanel_100a_ea", "1", custom["lines"][0]["unit_cost_cents"]) in got
    assert (None, "3", 3500) in got


def test_the_prompt_lists_the_trades_price_book(db, elec):
    est = service.get_estimate(db, CTX, elec["id"])
    prices = ir.trade_prices(db, CTX.company_id, "electrical")
    assert any(p["price_key"] == "el_gfci_ea" for p in prices)
    _system, user = ir.build_prompt(est, _section(est, "electrical"),
                                    {"zip": "32168", "city": "New Smyrna Beach", "state": "Florida",
                                     "state_abbr": "FL", "verified": True},
                                    code_edition("FL", "electrical", ON_DATE), "electrical", prices=prices)
    assert "MUST be one of these" in user and "- el_gfci_ea — GFCI outlet" in user
    # an item nothing in the book fits: price_key "" with a description is accepted
    out = ir.parse_review_response(_reply({**GFCI_ITEM, "suggested_action": {"price_key": "", "quantity": 2,
                                                                            "description": "8 ft ground rods"}}))
    assert out[0]["suggested_action"]["price_key"] == "" and out[0]["suggested_action"]["description"]


def test_apply_refuses_an_item_with_no_suggestion(db, elec, fake):
    review = _reviewed(db, elec, fake)
    with pytest.raises(InvalidInput, match="no item to add"):
        ir.apply_item(db, CTX, elec["id"], review["id"], "afci", elec["rev"])
    with pytest.raises(NotFound, match="isn't in review"):
        ir.apply_item(db, CTX, elec["id"], review["id"], "nope", elec["rev"])


def test_mcp_tool_runs_a_review(db, elec, fake):
    from estimator.mcp_tools import est_tools as t

    _on(db)
    fake.replies["claude_api"] = [_reply(AFCI_ITEM)]
    out = json.loads(t.est_inspection_review(elec["id"]))
    assert "AI can make mistakes" in out["ai_warning"] and "building department" in out["ai_warning"]
    assert out["reviews"][0]["checklist"][0]["id"] == "afci" and out["reviews"][0]["zip_code"] == "32168"


def test_mcp_tool_reviews_one_trade(db, multi, fake):
    from estimator.mcp_tools import est_tools as t

    _on(db)
    fake.replies["claude_api"] = [_reply(ROOF_ITEM)]
    out = json.loads(t.est_inspection_review(multi["id"], module_id="roofing"))
    assert [r["module_id"] for r in out["reviews"]] == ["roofing"]
    assert len(fake.calls) == 1
