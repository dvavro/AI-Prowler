"""2026-12-15 (David: "why do we have 2 pressure washing from the same port"): one solicitation found on a site's page
and in an alert email is one bid; a bid from a shared-platform alert takes the alert site's area only when it is that
site's own agency; the agency's own city and state place it otherwise. No network, no AI."""

import datetime

import pytest

import crm_bid_scout
import crm_bids
from compliance import ai, geo

TODAY = datetime.date.today()
ZIPS = {"32168": (29.02, -80.93), "32920": (28.40, -80.60), "30328": (33.93, -84.38), "32720": (29.03, -81.30)}
CITIES = {"fl/cape%20canaveral": "32920", "ga/sandy%20springs": "30328", "fl/deland": "32720"}


def fake_fetch(url, headers=None):
    if "zippopotam" in url:
        tail = url.split("/us/", 1)[-1]
        if tail in CITIES:
            return {"places": [{"post code": CITIES[tail], "latitude": "0", "longitude": "0"}]}
        z = url.rsplit("/", 1)[-1]
        if z in ZIPS:
            lat, lon = ZIPS[z]
            st = "GA" if z.startswith("30") else "FL"
            return {"places": [{"latitude": str(lat), "longitude": str(lon), "state abbreviation": st,
                                "state": st, "place name": "x"}]}
        return {}
    return None


@pytest.fixture
def db(db_path, monkeypatch):
    monkeypatch.setattr(geo, "FETCH", fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    crm_bids.save_settings(db_path, home_zip="32168", radius_miles="100", trades="pressure washing")
    return db_path


def _bid(ref="RFP-27-2", agency="Canaveral Port Authority", **extra):
    return {"title": "Pressure Washing Services (IDIQ)", "external_ref": ref, "agency": agency,
            "due_at": (TODAY + datetime.timedelta(days=20)).isoformat(), "scope": "Pressure washing", **extra}


def _count(db):
    with crm_bids.reading(db) as conn:
        return conn.execute("SELECT COUNT(*) FROM crm_bids").fetchone()[0]


def test_same_solicitation_from_page_and_email_is_one_bid(db):
    page = crm_bids.add_source(db, "Canaveral Port Authority (VendorLink)",
                               "https://www.myvendorlink.com/external/bids?a=312", status="approved",
                               area="Cape Canaveral, FL 32920")
    mail = crm_bids.add_source(db, "VendorLink (Platform)", "https://www.myvendorlink.com", status="approved",
                               read_method="email_alert")
    first = crm_bids.save_bid(db, page["source_id"], _bid())
    again = crm_bids.save_bid(db, mail["source_id"], _bid(ref="RFP 27-2", url="https://x/biddetails?i=206569"))
    assert again["bid_id"] == first["bid_id"] and not again["new"] and _count(db) == 1
    b = crm_bids.get_bid(db, first["bid_id"])
    assert b["source_id"] == page["source_id"] and b["site_zip"] == "32920"     # the page's copy stays in charge
    # a different agency with the same number is a different bid
    other = crm_bids.save_bid(db, mail["source_id"], _bid(agency="City of DeLand"))
    assert other["new"] and _count(db) == 2


def test_alert_bid_of_another_agency_does_not_take_the_site_area(db):
    mail = crm_bids.add_source(db, "Canaveral Port Authority (VendorLink)", "https://www.myvendorlink.com/x",
                               status="approved", area="Cape Canaveral, FL 32920", read_method="email_alert")
    r = crm_bids.save_bid(db, mail["source_id"], _bid(ref="B-77", agency="Pasco County"))
    assert crm_bids.get_bid(db, r["bid_id"])["site_zip"] in (None, "")
    # the agency's own city and state (from the AI) place it - far away, outside the work area
    r2 = crm_bids.save_bid(db, mail["source_id"], _bid(ref="SS-26-1", agency="City of Sandy Springs",
                                                       agency_city="Sandy Springs", agency_state="GA"))
    b2 = crm_bids.get_bid(db, r2["bid_id"])
    assert b2["site_state"] == "GA" and b2["area_status"] == "outside" and b2["location_from"] == "agency"


def test_merge_duplicates_keeps_the_worked_copy(db):
    a = crm_bids.add_source(db, "Port A", "https://a.example/bids", status="approved")
    b = crm_bids.add_source(db, "Port B", "https://b.example/bids", status="approved")
    keep = crm_bids.save_bid(db, a["source_id"], _bid())["bid_id"]
    with crm_bids.transaction(db) as conn:                 # an old copy saved before the dedupe existed
        conn.execute("INSERT INTO crm_bids (source_id, external_ref, title, agency, status, found_at) VALUES"
                     " (?, ?, ?, ?, ?, ?)", (b["source_id"], "RFP-27-2", "Pressure Washing", "Canaveral Port Authority",
                                             "found", "2026-12-15T00:00:00"))
        conn.execute("UPDATE crm_bids SET status = 'reviewing' WHERE bid_id = ?", (keep,))
    assert crm_bids.merge_duplicates(db) == 1 and _count(db) == 1
    assert crm_bids.get_bid(db, keep)["status"] == "reviewing"


def test_locate_agencies_asks_once(db, monkeypatch):
    src = crm_bids.add_source(db, "VendorLink (Platform)", "https://www.myvendorlink.com", status="approved")
    bid_id = crm_bids.save_bid(db, src["source_id"], _bid(ref="SS-9", agency="City of Sandy Springs"))["bid_id"]
    calls = []

    def fake_ask(agent, system, user, **kw):
        calls.append(user)
        return {"agencies": [{"id": str(bid_id), "city": "Sandy Springs", "state": "GA"}]}, {"cost": 0.002}

    monkeypatch.setattr(ai, "ask_json", fake_ask)
    s = crm_bids.get_settings(db)
    assert crm_bid_scout.locate_agencies(db, s)["located"] == 1
    assert crm_bids.get_bid(db, bid_id)["area_status"] == "outside"
    assert crm_bid_scout.locate_agencies(db, s)["located"] == 0 and len(calls) == 1
