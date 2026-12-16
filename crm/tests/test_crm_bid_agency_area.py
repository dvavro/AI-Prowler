"""2026-12-14 (David): a bid that lists no worksite uses its bid site's (the agency's) area; a worksite the owner set
survives the next read; and "Find bid sites" also reads shared bid platforms' public buyer lists (VendorLink).
No network, no AI."""

import datetime
import json

import pytest

import crm_bid_scout
import crm_bids
import crm_leads_bids_tools as lbt
from compliance import ai, geo

TODAY = datetime.date.today()

# home 32168 (NSB); DeLand 32720 (~22 mi); Holly Hill 32117 (~20 mi); "far" 32801 (~70 mi)
ZIPS = {"32168": (29.02, -80.93), "32720": (29.03, -81.30), "32117": (29.24, -81.04), "32801": (28.20, -81.60)}
CITIES = {"fl/holly%20hill": "32117", "fl/deland": "32720"}


def fake_fetch(url, headers=None):
    if "zippopotam" in url:
        tail = url.split("/us/", 1)[-1]
        if tail in CITIES:
            return {"places": [{"post code": CITIES[tail], "latitude": "0", "longitude": "0"}]}
        z = url.rsplit("/", 1)[-1]
        if z in ZIPS:
            lat, lon = ZIPS[z]
            return {"places": [{"latitude": str(lat), "longitude": str(lon), "state abbreviation": "FL",
                                "state": "Florida", "place name": "x"}]}
        return {}
    if "coordinates" in url:
        return {"result": {"geographies": {"States": [{"STUSAB": "FL", "STATE": "12", "NAME": "Florida"}],
                                           "Counties": [{"GEOID": "12127", "NAME": "Volusia County"}]}}}
    return None


@pytest.fixture
def db(db_path, monkeypatch):
    monkeypatch.setattr(geo, "FETCH", fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    crm_bids.save_settings(db_path, home_zip="32168", radius_miles="50", trades="window cleaning, pressure washing")
    return db_path


def day(n):
    return (TODAY + datetime.timedelta(days=n)).isoformat()


def tool(name):
    return {fn.__name__: fn for fn in lbt.TOOLS}[name]


def _bid(title="Window washing services", ref="RFP-27-1", **extra):
    return {"title": title, "external_ref": ref, "due_at": day(25), "scope": "Exterior window washing", **extra}


def test_agency_site_reads_the_area(db):
    assert crm_bids.agency_site(db, "DeLand, Volusia County, FL 32720") == {
        "site_city": "DeLand", "site_county": "Volusia County", "site_state": "FL", "site_zip": "32720"}
    assert crm_bids.agency_site(db, "Brevard County, FL") == {"site_county": "Brevard County", "site_state": "FL"}
    assert crm_bids.agency_site(db, "Holly Hill, FL") == {"site_city": "Holly Hill", "site_state": "FL",
                                                          "site_zip": "32117"}      # the city's ZIP looked up
    assert crm_bids.agency_site(db, "") == {}


def test_no_worksite_uses_the_agency_area(db):
    src = crm_bids.add_source(db, "City of DeLand (VendorLink)", "https://www.myvendorlink.com/external/bids?a=369",
                              level="city", area="DeLand, Volusia County, FL 32720", status="approved")
    r = crm_bids.save_bid(db, src["source_id"], _bid())
    b = crm_bids.get_bid(db, r["bid_id"])
    assert b["area_status"] == "inside" and b["location_from"] == "agency" and b["site_zip"] == "32720"
    assert b["area_reason"].startswith(crm_bids.AGENCY_WORDS) and b["fit_score"] is not None
    # a bid that does list its worksite keeps it
    r2 = crm_bids.save_bid(db, src["source_id"], _bid(ref="RFP-2", site_zip="32117"))
    b2 = crm_bids.get_bid(db, r2["bid_id"])
    assert b2["site_zip"] == "32117" and b2["location_from"] != "agency"
    # a site with no area: still no worksite (hidden by the default setting)
    bare = crm_bids.add_source(db, "No area", "https://bare.example/bids", status="approved")
    assert crm_bids.save_bid(db, bare["source_id"], _bid(ref="X-1"))["area_status"] == "no_site"


def test_owner_worksite_survives_the_next_read(db):
    src = crm_bids.add_source(db, "Port", "https://www.myvendorlink.com/external/bids?a=312", status="approved")
    bid_id = crm_bids.save_bid(db, src["source_id"], _bid())["bid_id"]
    assert crm_bids.get_bid(db, bid_id)["area_status"] == "no_site"
    tool("crm_bids")(bid_id=bid_id, zip_code="32117")
    assert crm_bids.get_bid(db, bid_id)["area_status"] == "inside"
    crm_bids.save_bid(db, src["source_id"], _bid())                 # the Bid Scout reads the page again
    b = crm_bids.get_bid(db, bid_id)
    assert b["area_status"] == "inside" and b["site_zip"] == "32117" and b["location_from"] == "owner"


def test_set_area_moves_open_bids_with_no_worksite(db):
    src = crm_bids.add_source(db, "Holly Hill", "https://www.myvendorlink.com/external/bids?a=171", status="approved")
    bid_id = crm_bids.save_bid(db, src["source_id"], _bid())["bid_id"]
    assert crm_bids.get_bid(db, bid_id)["area_status"] == "no_site"
    out = tool("crm_bid_sources")(action="area", source_id=src["source_id"], area="Holly Hill, FL")
    assert "1 open bid(s) with no worksite moved" in out
    b = crm_bids.get_bid(db, bid_id)
    assert b["area_status"] == "inside" and b["site_zip"] == "32117" and b["location_from"] == "agency"
    assert crm_bids.get_source(db, src["source_id"])["area"] == "Holly Hill, FL"
    assert "Give source_id" in tool("crm_bid_sources")(action="area")


def test_approve_can_switch_a_site_to_page(db):
    src = crm_bids.add_source(db, "NSB Utilities", "https://www.myvendorlink.com/external/bids?a=358",
                              read_method="email_alert", status="approved")
    assert "(page)" in tool("crm_bid_sources")(action="approve", source_id=src["source_id"], read_method="page")
    assert "(page)" in tool("crm_bid_sources")(action="approve", source_id=src["source_id"])   # left out = unchanged
    add = tool("crm_bid_sources")(action="add", name="Plain", url="https://plain.example/bids")
    plain = next(x for x in crm_bids.list_sources(db) if x["name"] == "Plain")
    assert "Added" in add and plain["read_method"] == "page"


VL_HTML = """<select id="ddlAgency"><option value=""></option>
<option value="369">City of DeLand</option>
<option value="171">City of Holly Hill</option>
<option value="25">Orlando Utilities Commission</option>
<option value="43">Volusia County School Board Procurement</option>
<option value="323">Osceola County School Board (now on vendorlink.osceola.org)</option>
<option value="148">VendorLink</option></select>"""


def test_find_bid_sites_reads_vendorlink(db, monkeypatch, tmp_path):
    crm_bids.add_source(db, "VCSB", "https://www.myvendorlink.com/external/bids?a=43", status="approved")
    asked = []

    def ask(system, user, web):
        asked.append(user)
        return json.dumps({"buyers": [{"id": "369", "area": "DeLand, FL 32720", "level": "city"},
                                      {"id": "171", "area": "Holly Hill, FL", "level": "city"},
                                      {"id": "25", "area": "Orlando, FL 32801", "level": "utility"},  # ~70 mi: out
                                      {"id": "999", "area": "Nowhere, FL 32720"}]}), {"input": 10, "output": 5}, "m"
    monkeypatch.setattr(ai, "ASK", ask)
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "agent.db"))
    monkeypatch.setattr(crm_bid_scout, "PLATFORM_FETCH", lambda url: VL_HTML)
    s, h = crm_bids.get_settings(db), crm_bids.home(db)
    out = crm_bid_scout.platform_sources(db, s, h)
    assert out["added"] == 2
    prompt = asked[0]
    assert "369: City of DeLand" in prompt and "43:" not in prompt and "323:" not in prompt and "148:" not in prompt
    names = {x["name"]: x for x in crm_bids.list_sources(db, status="proposed")}
    assert set(names) == {"City of DeLand (VendorLink)", "City of Holly Hill (VendorLink)"}
    d = names["City of DeLand (VendorLink)"]
    assert d["url"] == "https://www.myvendorlink.com/external/bids?a=369" and d["read_method"] == "page"
    assert d["area"] == "DeLand, FL 32720" and "no sign-in" in d["why"]
    assert crm_bid_scout.platform_sources(db, s, h)["added"] == 0                      # never proposed twice


def test_find_buyers_on_sign_up_platforms(db, monkeypatch, tmp_path):
    """2026-12-14 (David): find DemandStar, OpenGov, BidNet ... buyers and MyFloridaMarketPlace."""
    import crm_bid_mail
    crm_bids.add_source(db, "City of Orlando (OpenGov)", "https://procurement.opengov.com/portal/orlando")
    answer = {"buyers": [
        {"name": "City of DeLand", "platform": "DemandStar", "area": "DeLand, FL 32720", "level": "city",
         "url": "https://www.demandstar.com/app/agencies/florida/city-of-deland/procurement-opportunities/x/"},
        {"name": "Volusia County", "platform": "demandstar", "area": "DeLand, FL 32720", "level": "county",
         "url": "https://www.volusia.org/purchasing"},                   # its own page: alerts still from DemandStar
        {"name": "Far City", "platform": "OpenGov", "area": "Orlando, FL 32801", "url": "https://x.example"},  # ~70 mi
        {"name": "City of Orlando", "platform": "OpenGov", "url": "https://procurement.opengov.com/portal/orlando"},
        {"name": "Made up", "platform": "SomePlatform", "url": "https://made.example"},
        {"name": "No link", "platform": "BidNet Direct", "url": "bidnet"}]}
    seen = []
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: seen.append((u, w)) or (json.dumps(answer), {"input": 10, "output": 5}, "m"))
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "agent.db"))
    s, h = crm_bids.get_settings(db), crm_bids.home(db)
    out = crm_bid_scout.platform_buyers(db, s, h)
    assert out["added"] == 3 and seen[0][1] is True                      # a web search
    assert "City of Orlando (OpenGov)" in seen[0][0]                      # told what's already listed
    got = {x["name"]: x for x in crm_bids.list_sources(db, status="proposed")}
    assert {"City of DeLand (DemandStar)", "Volusia County (DemandStar)",
            "MyFloridaMarketPlace - State of Florida agencies"} <= set(got)
    assert "Far City (OpenGov)" not in got and not any("Made up" in n or "No link" in n for n in got)
    vol = got["Volusia County (DemandStar)"]
    assert vol["read_method"] == "email_alert" and "one free DemandStar vendor account" in vol["why"]
    assert "demandstar.com" in crm_bid_mail.alert_senders(db, vol)
    mfmp = got["MyFloridaMarketPlace - State of Florida agencies"]
    assert mfmp["read_method"] == "email_alert" and mfmp["level"] == "state"
    assert crm_bid_scout.platform_buyers(db, s, h)["added"] == 0                 # never proposed twice


def test_alert_goes_to_the_buyer_it_names():
    import crm_bid_mail
    cands = [{"source_id": 1, "name": "Volusia County (DemandStar)"},
             {"source_id": 2, "name": "Volusia County School Board (DemandStar)"},
             {"source_id": 3, "name": "City of DeLand (DemandStar)"}]
    pick = crm_bid_mail._best_source
    assert pick("New bid from City of DeLand: window cleaning", cands)["source_id"] == 3
    assert pick("Volusia County School Board - ITB 27-01 pressure washing", cands)["source_id"] == 2
    assert pick("Volusia County - RFQ roof repair", cands)["source_id"] == 1
    assert pick("Your DemandStar daily digest", cands)["source_id"] == 1                # none named: the first


def test_sign_up_platform_pages_are_email_alert():
    """2026-12-14: the general search listed OpenGov portals as pages - OpenGov refuses to be read (403)."""
    plat = crm_bid_scout._alert_platform
    assert plat("https://procurement.opengov.com/portal/edgewater") == "OpenGov"
    assert plat("https://www.demandstar.com/app/agencies/florida/x") == "DemandStar"
    assert plat("https://www.bidnetdirect.com/florida/x") == "BidNet Direct"
    assert plat("https://www.myvendorlink.com/external/bids?a=43") == ""        # readable: stays a page
    assert plat("https://www.deland.org/301/Purchasing-Bids") == ""


def test_find_bid_sites_is_progressive(db, monkeypatch, tmp_path):
    """2026-12-14 (David): each run searches new kinds of buyer, learns from what was turned down, never repeats."""
    old = crm_bids.add_source(db, "Volusia County Purchasing", "https://www.volusia.org/bids", status="approved")
    nope = crm_bids.add_source(db, "Wells Built Museum", "https://museum.example/bids", status="proposed")
    crm_bids.set_source_status(db, nope["source_id"], "retired")
    asked = []

    def ask(system, user, web):
        asked.append(user)
        if "Shared bid platform" in user or "platforms" in system[:200] and "buyers" in system[:400]:
            return json.dumps({"buyers": []}), {"input": 1, "output": 1}, "m"
        n = len(asked)
        return json.dumps({"sources": [
            {"name": "Volusia County Purchasing", "url": f"https://other.example/{n}"},       # same buyer, new link
            {"name": f"Buyer number {n}", "url": f"https://buyer{n}.example/bids", "level": "city"}]}), \
            {"input": 10, "output": 5}, "m"
    monkeypatch.setattr(ai, "ASK", ask)
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "agent.db"))
    assert crm_bid_scout.next_lanes(db) == ["broad"]
    r1 = crm_bid_scout.build_sources(db)
    assert r1["lanes"] == ["broad"]
    assert "turned these down" in asked[0] and "Wells Built Museum" in asked[0] and "THIS SEARCH" not in asked[0]
    r2 = crm_bid_scout.build_sources(db)
    assert r2["lanes"] == ["local_gov", "schools"]
    lane_prompts = [u for u in asked if "THIS SEARCH" in u]
    assert len(lane_prompts) == 2 and "school districts" in lane_prompts[1] and "dig deeper" not in lane_prompts[0]
    names = [x["name"] for x in crm_bids.list_sources(db)]
    assert names.count("Volusia County Purchasing") == 1                     # never the same buyer twice
    assert crm_bid_scout.build_sources(db)["lanes"] == ["districts", "private"]
    assert crm_bid_scout.build_sources(db)["lanes"] == ["contractors", "state_federal"]
    assert crm_bid_scout.build_sources(db)["lanes"] == ["local_gov", "schools"]      # round again: the oldest
    assert "dig deeper" in [u for u in asked if "THIS SEARCH" in u][-1]
    assert crm_bids.get_source(db, old["source_id"])["status"] == "approved"
