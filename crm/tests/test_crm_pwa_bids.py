"""Public bids in the CRM app (2026-12-09): the bids list, one bid, Go after it (asks first) with its Estimator bid
package, Start bid package for a bid pursued without one, Not for us / Remind me, Today's bid items, and the
screens in the Jobs page and the built CRM page. No network, no AI: the location lookups and the Estimator are faked.
"""
import datetime
import json
import os

import pytest

import crm_bids
import crm_pwa_api as api
from compliance import geo

HERE = os.path.dirname(os.path.abspath(__file__))
CRM_DIR = os.path.dirname(HERE)
APP = os.path.dirname(CRM_DIR)
TODAY = datetime.date.today()


def day(n):
    return (TODAY + datetime.timedelta(days=n)).isoformat()


def fake_fetch(url, headers=None):
    if "zippopotam" in url:
        z = url.rsplit("/", 1)[-1]
        pts = {"32168": (29.02, -80.93, "New Smyrna Beach"), "32720": (29.03, -81.30, "DeLand")}
        if z in pts:
            lat, lon, name = pts[z]
            return {"places": [{"latitude": str(lat), "longitude": str(lon), "state abbreviation": "FL", "state": "FL",
                                "place name": name}]}
        return {}
    if "coordinates" in url:
        return {"result": {"geographies": {"States": [{"STUSAB": "FL", "STATE": "12", "NAME": "FL"}],
                                           "Counties": [{"GEOID": "12127", "NAME": "Volusia County"}]}}}
    return None


@pytest.fixture
def db(db_path, monkeypatch):
    monkeypatch.setattr(geo, "FETCH", fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    crm_bids.save_settings(db_path, home_zip="32168", radius_miles="50", trades="window cleaning")
    return db_path


@pytest.fixture
def estimator(monkeypatch):
    seen = {"start": [], "package": []}
    monkeypatch.setattr(crm_bids, "ESTIMATOR_START",
                        lambda *a: seen["start"].append(a) or {"estimate_id": 42, "job_id": 7})
    monkeypatch.setattr(crm_bids, "ESTIMATOR_PACKAGE",
                        lambda **kw: seen["package"].append(kw) or {"id": 9, "estimate_id": kw["estimate_id"] or 43})
    return seen


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


def _bid(db, ref="ITB-1", **extra):
    raw = {"title": "City Hall window cleaning", "external_ref": ref, "agency": "City of DeLand",
           "url": "https://deland.example/bids/" + ref, "due_at": day(20), "site_zip": "32720",
           "scope": "Exterior window cleaning, twice a year", **extra}
    return crm_bids.save_bid(db, None, raw)["bid_id"]


def test_list_and_one_bid(db):
    bid_id = _bid(db)
    out = call("bids")
    assert out["ok"] and [b["bid_id"] for b in out["data"]["bids"]] == [bid_id]
    assert out["data"]["bids"][0]["package_link"] == ""
    one = call("bid", bid_id=bid_id)["data"]["bid"]
    assert one["title"] == "City Hall window cleaning" and one["package"] is None and one["scope"].startswith("Exterior")
    assert call("bids", status="won")["data"]["bids"] == []


def test_bid_number_to_search_the_bid_site(db):
    """2026-12-17 (David): bid sites open on their search, so each bid shows its number with 📋 Copy - but not when the
    alert gave none and the saved 'number' is really the bid's link or title."""
    import crm_pwa_bids
    num = _bid(db, "20271066")
    one = call("bid", bid_id=num)["data"]["bid"]
    assert one["bid_number"] == "20271066"
    assert next(b for b in call("bids")["data"]["bids"] if b["bid_id"] == num)["bid_number"] == "20271066"
    for ref in ("https://deland.example/bids/9", "www.deland.example/bids/9", "City Hall window cleaning", ""):
        assert crm_pwa_bids.bid_number({"external_ref": ref, "title": "City Hall window cleaning"}) == ""
    page = open(os.path.join(CRM_DIR, "index.html"), encoding="utf-8").read()
    for needle in ("function _crgBidNumber(b)", "h += _crgBidNumber(b);", "crg-bid-number-copy", "crg-bid-name-copy",
                   "function crgBidPageOpen(url, text, isNumber)", "onclick=\"crgBidPageOpen(",
                   "b.bid_number ? '#' + b.bid_number : ''"):
        assert needle in page, needle


def test_go_after_it_asks_first_then_starts_the_package(db, estimator):
    bid_id = _bid(db)
    ask = call("bid_pursue", bid_id=bid_id)["data"]
    assert ask["confirm_needed"] and "bid package" in ask["question"] and "confirm=true" not in ask["question"]
    assert estimator["start"] == [] and estimator["package"] == []
    done = call("bid_pursue", bid_id=bid_id, confirm=True)["data"]
    assert done["package_id"] == 9 and done["package_link"] == "/estimator/#/bid_packages?id=9"
    kw = estimator["package"][0]
    assert kw["estimate_id"] == 42 and kw["crm_bid_id"] == bid_id and kw["solicitation_no"] == "ITB-1"
    assert kw["url"].startswith("https://deland.example") and kw["address"].endswith("32720")
    card = call("bids")["data"]["bids"][0]
    assert card["status"] == "estimating" and card["estimator_bid_id"] == 9 and card["package_link"]


def test_start_package_for_a_bid_pursued_without_one(db, estimator, monkeypatch):
    bid_id = _bid(db)
    monkeypatch.setattr(crm_bids, "ESTIMATOR_PACKAGE", lambda **kw: (_ for _ in ()).throw(RuntimeError("offline")))
    done = call("bid_pursue", bid_id=bid_id, confirm=True)["data"]
    assert done["package_id"] is None and "couldn't be started" in done["message"]
    assert crm_bids.get_bid(db, bid_id)["estimator_bid_id"] is None
    monkeypatch.setattr(crm_bids, "ESTIMATOR_PACKAGE", lambda **kw: {"id": 11, "estimate_id": kw["estimate_id"]})
    out = call("bid_package_start", bid_id=bid_id)["data"]
    assert out["package_id"] == 11 and out["package_link"].endswith("id=11")
    assert crm_bids.get_bid(db, bid_id)["estimator_bid_id"] == 11
    assert "already has bid package 11" in call("bid_package_start", bid_id=bid_id)["data"]["message"]


def test_start_package_needs_the_bid_pursued_first(db, estimator):
    bid_id = _bid(db)
    out = call("bid_package_start", bid_id=bid_id)
    assert out["ok"] is False and "Go after bid" in out["error"]


def test_staff_cannot_go_after_a_bid(db, estimator):
    bid_id = _bid(db)
    out = call("bid_pursue", role="staff", bid_id=bid_id, confirm=True)
    assert out["ok"] is False and estimator["start"] == []
    assert call("bid", role="staff", bid_id=bid_id)["ok"]                         # staff can look


def test_not_for_us_needs_a_reason_and_remind(db):
    bid_id = _bid(db)
    v = crm_bids.get_bid(db, bid_id)["version"]
    out = call("bid_status", bid_id=bid_id, status="no_bid", version=v)
    assert out["ok"] is False and "Say why" in out["error"]
    out = call("bid_status", bid_id=bid_id, status="remind", version=v)["data"]
    assert "remind you on" in out["message"] and out["bid"]["status"] == "reviewing"
    out = call("bid_status", bid_id=bid_id, status="no_bid", reason="too far", version=out["bid"]["version"])["data"]
    assert out["bid"]["status"] == "no_bid"
    assert call("bid_status", bid_id=bid_id, status="pursuing")["ok"] is False         # only through Go after it


def test_schedule_days():
    """daily / weekdays / weekly / monthly, and a missed search (PC off on the day) runs at the next chance."""
    wed = datetime.date(2026, 12, 9)                                         # a Wednesday
    s = {"on": "on", "schedule": "daily", "run_day": ""}
    assert crm_bids.search_due(s, "", wed) and crm_bids.search_due(s, "2026-12-08", wed)
    assert not crm_bids.search_due(s, "2026-12-09", wed)
    assert crm_bids.next_search(s, "2026-12-09", wed) == "2026-12-10"
    s = {"on": "on", "schedule": "weekdays", "run_day": ""}
    sat = datetime.date(2026, 12, 12)
    assert not crm_bids.search_due(s, "2026-12-11", sat) and crm_bids.next_search(s, "2026-12-11", sat) == "2026-12-14"
    s = {"on": "on", "schedule": "weekly", "run_day": "mon"}
    assert not crm_bids.search_due(s, "2026-12-07", wed)                       # Monday's search is done
    assert crm_bids.search_due(s, "2026-12-01", wed)                           # missed Monday: catch up today
    assert crm_bids.next_search(s, "2026-12-07", wed) == "2026-12-14"
    assert crm_bids.schedule_words(s) == "every Monday"
    s = {"on": "on", "schedule": "monthly", "run_day": "15"}
    assert not crm_bids.search_due(s, "2026-11-15", wed)                       # Dec 15 not here yet
    assert crm_bids.next_search(s, "2026-11-15", wed) == "2026-12-15"
    assert crm_bids.search_due(s, "2026-11-14", wed)                           # missed Nov 15
    assert crm_bids.schedule_words({"schedule": "monthly", "run_day": "1"}) == "every month on the 1st"
    assert crm_bids.next_search({"on": "off", "schedule": "daily"}, "", wed) == ""


def test_schedule_settings_and_the_daily_job(db, monkeypatch):
    import crm_bid_scout
    crm_bids.save_settings(db, on="on", schedule="weekly", run_day="Friday")
    s = crm_bids.get_settings(db)
    assert s["schedule"] == "weekly" and s["run_day"] == "fri"
    crm_bids.save_settings(db, schedule="monthly", run_day="1st")
    assert crm_bids.get_settings(db)["run_day"] == "1"
    for bad in ({"schedule": "hourly"}, {"schedule": "monthly", "run_day": "31"},
                {"schedule": "weekly", "run_day": "someday"}, {"schedule": "daily", "run_day": "mon"}):
        with pytest.raises(crm_bids.CRMError):
            crm_bids.save_settings(db, **bad)
    searched = []
    monkeypatch.setattr(crm_bid_scout, "search", lambda d: searched.append(1) or {"bids": 0})
    monkeypatch.setattr(crm_bid_scout, "build_sources", lambda d: {"added": 0})
    crm_bids.save_settings(db, schedule="weekly", run_day="mon")
    mon, tue = datetime.date(2026, 12, 14), datetime.date(2026, 12, 15)
    assert crm_bid_scout.daily(db, mon)["search"] == {"bids": 0} and crm_bid_scout.last_search(db) == "2026-12-14"
    assert "not due" in crm_bid_scout.daily(db, tue)["skipped"] and searched == [1]
    crm_bids.save_settings(db, on="off")
    assert crm_bid_scout.daily(db, datetime.date(2026, 12, 21)) == {"skipped": "Bid Scout is off"}


def test_scout_card_actions(db):
    out = call("bid_scout")["data"]["scout"]
    assert out["on"] == "off" and out["schedule"] == "daily" and out["next_search"] == ""
    r = call("bid_scout_save", on="on", schedule="weekly", run_day="wed")
    assert r["ok"] and "every Wednesday" in r["data"]["message"] and r["data"]["scout"]["next_search"]
    assert call("bid_scout_save", role="staff", on="off")["ok"] is False         # owners and managers only
    assert call("bid_scout_save")["ok"] is False                                 # nothing to change
    assert "every Wednesday" in tool_settings()


def test_run_now(db, monkeypatch):
    import crm_bid_scout
    from compliance import ai
    monkeypatch.setattr(crm_bid_scout, "BACKGROUND", False)
    monkeypatch.setattr(ai, "ready", lambda: (False, "no agent API key saved"))
    out = call("bid_scout_run")["data"]
    assert out["started"] is False and "no agent API key" in out["message"]
    monkeypatch.setattr(ai, "ready", lambda: (True, ""))
    did = []
    monkeypatch.setattr(crm_bid_scout, "build_sources", lambda d: did.append("build") or {"added": 2})
    monkeypatch.setattr(crm_bid_scout, "search", lambda d: did.append("search") or {})
    out = call("bid_scout_run")["data"]                                      # no sites at all: build the list first
    assert out["started"] and "Building your list" in out["message"] and did == ["build"]
    src = crm_bids.add_source(db, "City of DeLand Purchasing", "https://deland.example/bids", status="proposed")
    out = call("bid_scout_run")["data"]                                      # proposed only: approve them first
    assert out["started"] is False and "approve" in out["message"]
    crm_bids.set_source_status(db, src["source_id"], "approved")
    out = call("bid_scout_run")["data"]
    assert out["started"] and "Searching 1 bid site" in out["message"] and did == ["build", "search"]
    assert crm_bid_scout.last_search(db) == ""                               # Run now doesn't move the schedule
    assert call("bid_scout_run", role="staff")["ok"] is False                # owners and managers only
    run_id = crm_bid_scout._run_start(db, "search")                         # one still going: no second run
    assert call("bid_scout")["data"]["scout"]["running"] is True
    assert "already running" in call("bid_scout_run")["data"]["message"]
    crm_bid_scout._run_end(db, run_id, "ok", sources_checked=1, bids_found=3, bids_new=1)
    sc = call("bid_scout")["data"]["scout"]
    assert sc["running"] is False and sc["last_run"]["bids_new"] == 1


def test_bid_sites_tab(db, monkeypatch):
    import crm_bid_scout
    from compliance import ai
    sites = call("bid_sites")["data"]
    assert sites["counts"] == {"proposed": 0, "approved": 0, "paused": 0, "retired": 0}
    assert ["company", "Company supplier portal"] in sites["levels"] and ["contractor", "General contractor"] in sites["levels"]
    out = call("bid_site_add", name="Acme Corp supplier portal", url="https://suppliers.acme.example", level="company",
               read_method="manual")
    assert out["ok"] and out["data"]["site"]["status"] == "approved" and out["data"]["site"]["level_words"] == "Company supplier portal"
    assert "already on the list" in call("bid_site_add", name="Acme", url="https://suppliers.acme.example")["data"]["message"]
    assert call("bid_site_add", name="No link", url="acme")["ok"] is False
    sid = out["data"]["site"]["source_id"]
    prop = crm_bids.add_source(db, "Volusia Purchasing", "https://vol.example/bids", status="proposed", actor="bid_scout")
    assert call("bid_scout")["data"]["scout"]["sites_to_approve"] == 1
    assert "searched from the next run" in call("bid_site_status", source_id=prop["source_id"], status="approved")["data"]["message"]
    assert call("bid_site_status", source_id=sid, status="paused")["data"]["site"]["status"] == "paused"
    assert call("bid_site_status", source_id=sid, status="nope")["ok"] is False
    assert call("bid_site_status", role="staff", source_id=sid, status="approved")["ok"] is False      # managers only
    assert "checked today" in call("bid_site_checked", source_id=sid)["data"]["message"]
    counts = call("bid_sites")["data"]["counts"]
    assert counts["approved"] == 1 and counts["paused"] == 1
    monkeypatch.setattr(crm_bid_scout, "BACKGROUND", False)
    monkeypatch.setattr(ai, "ready", lambda: (True, ""))
    did = []
    monkeypatch.setattr(crm_bid_scout, "build_sources", lambda d: did.append("build") or {})
    out = call("bid_sites_find")["data"]                                       # Find more sites even with sites approved
    assert out["started"] and "public and private buyers" in out["message"] and did == ["build"]
    assert "supplier / vendor registration portals" in crm_bid_scout.SYSTEM_SOURCES
    assert "general contractors" in crm_bid_scout.SYSTEM_SOURCES and "|company|contractor|" in crm_bid_scout.SYSTEM_SOURCES


def test_search_area_on_the_tab(db):
    """2026-12-09 (David): ZIP and miles right on the Public bids tab; saving re-checks the area."""
    sc = call("bid_scout")["data"]["scout"]
    assert sc["home_found"] and sc["home_zip_used"] == "32168" and "FL" in sc["home_place"]
    out = call("bid_area_save", home_zip="32720", radius_miles="25", states="FL")["data"]
    assert "25 miles of 32720" in out["message"] and "Find sites" in out["message"]          # few sites yet: say so
    s = crm_bids.get_settings(db)
    assert (s["home_zip"], s["radius_miles"], s["states"]) == ("32720", "25", "FL")
    assert call("bid_area_save", home_zip="3272")["ok"] is False                             # 5 digits
    assert call("bid_area_save", radius_miles="far")["ok"] is False
    assert call("bid_area_save")["ok"] is False                                              # nothing to change
    assert call("bid_area_save", role="staff", home_zip="32168")["ok"] is False              # managers only
    out = call("bid_area_save", home_zip="99999")["data"]                                    # not a real ZIP
    assert "couldn't be found" in out["message"] and out["scout"]["home_found"] is False


def test_no_work_area_no_site_search(db, monkeypatch):
    """Without a ZIP the AI could only find SAM.gov (what happened on 2026-12-09) - so it asks for the ZIP first."""
    import crm_bid_scout
    from compliance import ai
    monkeypatch.setattr(crm_bid_scout, "BACKGROUND", False)
    monkeypatch.setattr(ai, "ready", lambda: (True, ""))
    asked = []
    monkeypatch.setattr(ai, "ask_json", lambda *a, **k: asked.append(1) or ({"sources": []}, {"cost": 0}))
    crm_bids.save_settings(db, home_zip="")
    out = call("bid_sites_find")["data"]
    assert out["started"] is False and "ZIP" in out["message"]
    assert call("bid_scout_run")["data"]["started"] is False                                 # no sites, no ZIP
    r = crm_bid_scout.build_sources(db)
    assert r["added"] == 0 and "ZIP" in r["stopped"] and asked == []
    assert "EVERY county inside the radius" in crm_bid_scout.SYSTEM_SOURCES and "15 to 30" in crm_bid_scout.SYSTEM_SOURCES


def test_site_account_and_api_key_no_password(db, monkeypatch):
    """2026-12-09: a site's account and API key are entered in the CRM app. 2026-12-12 (David): no site passwords -
    the Bid Scout never signs in - but API sites must stay searchable with their key."""
    import sqlite3
    import crm_bid_scout
    sid = crm_bids.add_source(db, "SAM.gov", "https://sam.gov/", level="federal", read_method="api",
                              status="approved")["source_id"]
    refused = call("bid_site_login_save", source_id=sid, login_user="david@example.com", password="Pa55-word!")
    assert refused["ok"] is False and "doesn't keep site passwords" in json.dumps(refused)
    out = call("bid_site_login_save", source_id=sid, login_user="david@example.com",
               api_key="SAMKEY-1234567890abcd", login_note="vendor 77")
    assert out["ok"] and "encrypted" in out["data"]["message"]
    site = out["data"]["site"]
    assert not site["has_password"] and site["has_api_key"] and site["login_user"] == "david@example.com"
    listed = json.dumps(call("bid_sites")["data"])
    assert "SAMKEY" not in listed and "dpapi:" not in listed
    conn = sqlite3.connect(db)
    raw = conn.execute("SELECT login_secret, api_key_secret FROM crm_bid_sources WHERE source_id = ?", (sid,)).fetchone()
    conn.close()
    assert raw[0] is None and raw[1].startswith("dpapi:")
    shown = call("bid_site_login", source_id=sid)["data"]["login"]
    assert "password" not in shown and shown["api_key"] == "SAMKEY-1234567890abcd" and shown["login_note"] == "vendor 77"
    assert call("bid_site_login", role="staff", source_id=sid)["ok"] is False               # managers only
    assert call("bid_site_login_save", role="staff", source_id=sid, api_key="x")["ok"] is False
    # the API site is still searched with its saved key
    seen = []
    monkeypatch.setattr(crm_bid_scout, "SAM_FETCH", lambda url: seen.append(url) or {"opportunitiesData": []})
    crm_bid_scout.search(db)
    assert seen and "api_key=SAMKEY-1234567890abcd" in seen[0]
    assert call("bid_site_login_save", source_id=sid)["ok"] is False                        # nothing to change


def test_schema_11_erases_saved_site_passwords_and_keeps_api_keys(db):
    import sqlite3
    import crm_schema
    sid = crm_bids.add_source(db, "Volusia", "https://vol.example/bids", status="approved")["source_id"]
    crm_bids.set_source_login(db, sid, login_user="me@example.com", api_key="KEY-1")
    conn = sqlite3.connect(db)
    conn.execute("UPDATE crm_bid_sources SET login_secret = 'dpapi:old' WHERE source_id = ?", (sid,))
    conn.execute("UPDATE crm_lead_sources SET login_secret = 'dpapi:old' WHERE source_key = 'angi'")
    conn.execute("UPDATE crm_meta SET value = '10' WHERE key = 'schema_version'")
    conn.commit()
    conn.close()
    assert crm_schema.apply_crm_schema(db, make_backup=False)["changed"]
    conn = sqlite3.connect(db)
    left = conn.execute("SELECT COUNT(*) FROM crm_bid_sources WHERE login_secret IS NOT NULL").fetchone()[0] + \
        conn.execute("SELECT COUNT(*) FROM crm_lead_sources WHERE login_secret IS NOT NULL").fetchone()[0]
    conn.close()
    assert left == 0
    lg = crm_bids.source_login(db, sid)
    assert lg["api_key"] == "KEY-1" and lg["login_user"] == "me@example.com"


def test_add_a_site_with_its_url_and_api_key(db):
    """2026-12-09 (David): store your own bid site's web address and API passkey in the CRM tab, in one step."""
    assert call("bid_site_add", name="DemandStar", url="https://www.demandstar.com", password="s3cret!")["ok"] is False
    assert not crm_bids.list_sources(db)                                                     # refused before adding
    out = call("bid_site_add", name="DemandStar", url="https://www.demandstar.com", level="private", read_method="manual",
               login_user="bids@vavro.example", api_key="DS-KEY-0987654321zz")
    assert out["ok"] and "kept encrypted" in out["data"]["message"]
    site = out["data"]["site"]
    assert site["url"] == "https://www.demandstar.com" and not site["has_password"] and site["has_api_key"]
    lg = crm_bids.source_login(db, site["source_id"])
    assert (lg["login_user"], lg["api_key"]) == ("bids@vavro.example", "DS-KEY-0987654321zz")
    plain = call("bid_site_add", name="Plain", url="https://plain.example/bids")["data"]["site"]
    assert not plain["has_password"] and not plain["has_api_key"]


def test_trades_and_services_are_picked_in_the_crm(db, monkeypatch):
    """2026-12-09 (David): real trades and services, more than one, picked in the CRM's own settings - never the Jobs
    app's service types (some users don't use the Jobs app)."""
    import sqlite3
    import crm_bid_scout
    from compliance import ai
    con = sqlite3.connect(db)                                         # job types like "Both" must not be used
    con.execute("INSERT INTO jobs VALUES ('JOB-77', 'CUST-0001', '2026-12-01', 'Both', 'Completed', 1)")
    con.commit()
    con.close()
    crm_bids.save_settings(db, trades="")
    t = call("trades")["data"]
    assert t["picked"] == [] and len(t["choices"]) >= 25 and t["max"] == 25
    assert any(c["name"] == "Window cleaning" and "window washing" in c["words"] for c in t["choices"])
    assert crm_bids.trade_words(crm_bids.get_settings(db)) == []                           # nothing from Jobs
    monkeypatch.setattr(crm_bid_scout, "BACKGROUND", False)
    monkeypatch.setattr(ai, "ready", lambda: (True, ""))
    out = call("bid_sites_find")["data"]
    assert out["started"] is False and "Trades & services" in out["message"]                # pick first
    assert "Trades & services" in crm_bid_scout.build_sources(db)["stopped"]

    out = call("trades_save", picked=["window cleaning", "Pressure washing", "Hood cleaning", "Pressure washing"],
               keywords="storefront")["data"]
    assert out["picked"] == ["Window cleaning", "Pressure washing", "Hood cleaning"] and out["own"] == ["Hood cleaning"]
    assert "Saved 3 trades" in out["message"]
    s = crm_bids.get_settings(db)
    words = crm_bids.trade_words(s)
    assert "window washing" in words and "power washing" in words and "hood cleaning" in words and "storefront" in words
    assert crm_bids.trade_naics(s) == ("561720", "561790")
    assert "Window cleaning (window cleaning, window washing" in crm_bid_scout._trades(s) and "Hood cleaning" in crm_bid_scout._trades(s)
    fit, why = crm_bids.score({"title": "Annual power washing of city buildings", "scope": ""}, s)
    assert "power washing" in why
    assert call("bid_scout")["data"]["scout"]["trades_list"] == ["Window cleaning", "Pressure washing", "Hood cleaning"]
    assert call("trades_save", role="staff", picked=["Roofing"])["ok"] is False                 # managers only
    assert call("trades", role="staff")["ok"]                                                   # everyone can look
    assert call("trades_save", picked=[f"Trade {i}" for i in range(26)])["ok"] is False         # 25 at most
    assert call("trades_save")["ok"] is False                                                   # nothing to change
    assert "Trades and services: Window cleaning, Pressure washing, Hood cleaning" in tool_settings()


def test_sam_searches_the_picked_trades_codes(db, monkeypatch):
    import crm_bid_scout
    crm_bids.save_settings(db, trades="Roofing, Painting")
    urls = []
    rows = [{"title": "Roof", "solicitationNumber": "R-1", "naicsCode": "238160"},
            {"title": "Paint", "solicitationNumber": "P-1", "naicsCode": "238320"},
            {"title": "Software", "solicitationNumber": "S-1", "naicsCode": "541511"},
            {"title": "BB CLC Hospice Roof Repairs", "solicitationNumber": "V-1", "naicsCode": "236220"}]
    monkeypatch.setattr(crm_bid_scout, "SAM_FETCH", lambda url: urls.append(url) or {"opportunitiesData": rows})
    monkeypatch.setattr(crm_bid_scout, "sam_key", lambda: "K")
    bids = crm_bid_scout.read_sam(db, crm_bids.get_settings(db))
    # 2026-12-12 (SAM.gov's 10-requests-a-day keys): one call, the picked trades' codes matched on our side
    assert len(urls) == 1 and "ncode" not in urls[0]
    assert sorted(b["external_ref"] for b in bids) == ["P-1", "R-1", "V-1"]      # V-1: "Roof" in the title, other code


def test_sam_reads_with_the_key_saved_on_the_site(db, monkeypatch):
    import crm_bid_scout
    monkeypatch.setattr(crm_bid_scout, "sam_key", lambda: "")
    urls = []
    monkeypatch.setattr(crm_bid_scout, "SAM_FETCH", lambda url: urls.append(url) or {"opportunitiesData": []})
    src = crm_bids.add_source(db, "SAM.gov", "https://sam.gov/", level="federal", read_method="api", status="approved")
    r = crm_bid_scout.search(db)
    assert "Account & key" in r["errors"][0] and urls == []                                 # no key: says where to add it
    crm_bids.set_source_login(db, src["source_id"], api_key="SAMKEY-abc123")
    r = crm_bid_scout.search(db)
    assert r["errors"] == [] and urls and all("api_key=SAMKEY-abc123" in u for u in urls)


def test_busy_bar_shows_what_the_scout_is_doing(db, monkeypatch):
    """2026-12-09 (David): a busy indicator for the site search and the bid checks."""
    import crm_bid_scout
    from compliance import ai
    monkeypatch.setattr(ai, "ready", lambda: (True, ""))
    for n in ("Volusia Purchasing", "City of DeLand"):
        crm_bids.add_source(db, n, f"https://{n.split()[0].lower()}.example/bids", status="approved")
    seen = []

    def read_page(src, **_kw):
        seen.append(crm_bid_scout.progress(db))
        seen.append(call("bid_scout")["data"]["scout"])
        return [], 0.0
    monkeypatch.setattr(crm_bid_scout, "read_page", read_page)
    crm_bid_scout.search(db)
    assert seen[0] == "Checking City of DeLand (1 of 2)" and seen[2] == "Checking Volusia Purchasing (2 of 2)"
    sc = seen[1]
    assert sc["running"] and sc["running_kind"] == "search" and sc["progress"] == "Checking City of DeLand (1 of 2)"
    assert crm_bid_scout.progress(db) == "" and call("bid_scout")["data"]["scout"]["progress"] == ""


def tool_settings():
    import crm_leads_bids_tools as lbt
    return {fn.__name__: fn for fn in lbt.TOOLS}["crm_bid_settings"]()


def test_screens_are_in_the_crm_source_and_the_crm_page():
    for page in (os.path.join(CRM_DIR, "crm_screens.html"), os.path.join(CRM_DIR, "index.html")):
        with open(page, encoding="utf-8") as f:
            text = f.read()
        for needle in ("'bids'", "function _crgBids(", "function crgBidSheet(", "crg-bid-pursue", "crg-bid-open-package",
                       "crg-bid-package-start", "['bids', 'Public bids']", "'sales', 'bids', 'sources', 'marketing'",
                       "var BID_WIZ = [", "crg-bids-wizard", "_crmWizSteps = which === 'bids' ? BID_WIZ : CRM_WIZ",
                       "function _crmItemBid(", "function _crgScoutCard(", "crg-scout-save", "'bid_scout_save'", "crg-scout-run",
                       "crmApi('bid_scout_run'", "function _crgBidSites(", "crg-sub-sites", "crg-sites-find",
                       "crg-sites-add", "crg-site-approve", "'bid_site_add'", "'bid_sites_find'",
                       # 2026-12-09: busy bar, search area on the tab, a site's sign-in and key
                       "function _crgBusyBar(", "crg-scout-busy", "<div class=\"spinner\"></div>", "}, 5000);",
                       "function _crgAreaCard(", "crg-area-zip", "crg-area-miles", "crmApi('bid_area_save'",
                       "crg-site-login", "crmApi('bid_site_login'", "crmApi('bid_site_login_save'",
                       "crg-site-add-key", "crg-site-add-user", "Account &amp; key",
                       # 2026-12-09: trades & services on the Settings tab and in the Search area
                       "function _crmTradesCard(", "_crmTradesCard(tr)", "crm-trades-change", "function crmTradesSheet(",
                       "crmApi('trades_save'", "crm-trades-own", "crg-area-trades", "crg-area-trades-change",
                       "if (['bid', 'bid_due', 'bid_manual', 'bid_mailbox', 'bid_signup'].indexOf(it.type) >= 0) return _crmItemBid(it);",
                       "function crgSignupSheet(", "_crgDo('bid_site_signup'", "crg-site-signup",
                       # 2026-12-15 (David): a busy sign for anything that takes time; the Bid documents step line
                       "var _CRM_BUSY_WORDS = {", "function crmBusyShow(", "function crmBusyHide(", "crm-busy",
                       "if (!_crmBusyN) crmBusyHide();", "function _crgDocBusy(", "crg-bid-doc-busy",
                       "_crgDocBusy('Uploading ' + f.name", "The AI is reading",
                       # 2026-12-15 (David): status marks on each bid row; Interested on the bid sheet
                       "function _crgDocChip(", "function _crgBidChips(", "crg-bid-chip", "📄 Docs uploaded (",
                       "✅ Analyzed", "crg-bid-interested", "reviewing: '⭐ Interested'", "no_bid: '🚫 Not interested'"):
            assert needle in text, (page, needle)


def test_bid_rows_carry_document_marks(db):
    """2026-12-15 (David): the list shows Docs uploaded / Analyzed next to New / Interested / Not interested."""
    import crm_bid_docs
    b1, b2 = _bid(db, "ITB-1"), _bid(db, "ITB-2")
    crm_bid_docs.add_document(db, b1, "scope.txt", b"Exterior window cleaning of City Hall, twice a year.")
    rows = {r["bid_id"]: r for r in call("bids", status="all")["data"]["bids"]}
    assert rows[b1]["doc_count"] == 1 and rows[b2]["doc_count"] == 0
    assert rows[b1]["doc_match"] == "" and rows[b1]["doc_status"] in (None, "")
    with __import__("sqlite3").connect(db) as con:
        con.execute("UPDATE crm_bids SET doc_status = 'read', doc_review = ? WHERE bid_id = ?",
                    ('{"trade_match": "strong", "docs": ["scope.txt"]}', b1))
    rows = {r["bid_id"]: r for r in call("bids", status="all")["data"]["bids"]}
    assert rows[b1]["doc_status"] == "read" and rows[b1]["doc_match"] == "strong"
    out = call("bid_status", bid_id=b2, status="reviewing")["data"]
    assert out["message"] == "Marked interested." and out["bid"]["status"] == "reviewing"
    assert call("bid_status", bid_id=b2, status="no_bid", reason="too far")["data"]["message"] == "Marked not interested."


def test_unchanged_pages_are_not_read_again(db, monkeypatch):
    """2026-12-15 (David: "skip unchanged page to cut daily search cost")."""
    import datetime
    import crm_bid_scout
    from compliance import ai, web
    monkeypatch.setattr(ai, "ready", lambda: (True, ""))
    src = crm_bids.add_source(db, "City of DeLand", "https://deland.example/bids", status="approved")
    page = {"text": "Bid ITB-1 City Hall window cleaning due 2027-01-20"}
    monkeypatch.setattr(web, "FETCH_TEXT", lambda url: (page["text"], ""))
    asked = []

    def ask(agent, system, user, **kw):
        asked.append(user)
        return {"bids": [{"title": "City Hall window cleaning", "external_ref": "ITB-1", "due_at": "2027-01-20"}]}, {"cost": 0.02}
    monkeypatch.setattr(ai, "ask_json", ask)
    monkeypatch.setattr(crm_bid_scout, "locate_agencies", lambda db, s: {"located": 0, "cost": 0.0})
    first = crm_bid_scout.search(db)
    assert len(asked) == 1 and first["bids_found"] == 1 and "unchanged" not in first["note"]
    again = crm_bid_scout.search(db)                                            # same page: no AI
    assert len(asked) == 1 and again["ai_cost"] == 0 and "1 page(s) unchanged since last read - skipped" in again["note"]
    assert crm_bid_scout.search(db, source_ids=[src["source_id"]])["ai_cost"] > 0   # run for that one site: read anyway
    page["text"] = "Bid ITB-1 City Hall window cleaning due 2027-01-20. Addendum 1 posted."
    crm_bid_scout.search(db)                                                    # the page changed: read
    assert len(asked) == 3
    old = (datetime.date.today() - datetime.timedelta(days=crm_bid_scout.PAGE_RECHECK_DAYS)).isoformat()
    seen = crm_bid_scout._page_seen(db, src["source_id"])
    crm_bid_scout._page_mark(db, src["source_id"], seen["fp"])
    with __import__("sqlite3").connect(db) as con:                              # a week old: read again
        con.execute("UPDATE crm_meta SET value = ? WHERE key = ?",
                    ('{"fp": "%s", "at": "%s"}' % (seen["fp"], old), f"bid_scout:page:{src['source_id']}"))
    crm_bid_scout.search(db)
    assert len(asked) == 4
