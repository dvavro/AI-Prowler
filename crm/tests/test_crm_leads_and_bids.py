"""Schema 8 (2026-12-09): lead sources and intake, lead emails, the Thumbtack webhook, the reply timer, the sources
report, and public bids (work area, requirements, score, Bid Scout, Go after it). No network, no AI."""

import asyncio
import datetime
import json
import sqlite3

import pytest

import crm_bid_scout
import crm_bids
import crm_comm_sync
import crm_lead_intake as li
import crm_lead_mail
import crm_leads_bids_tools as lbt
import crm_mcp_tools
import crm_today
import crm_webhooks
from compliance import ai, credentials, geo, schema, web

TODAY = datetime.date.today()


def tool(name):
    return {fn.__name__: fn for fn in lbt.TOOLS}[name]


def day(n):
    return (TODAY + datetime.timedelta(days=n)).isoformat()


# --- fake location services: home 32168 (NSB), DeLand 32720 (~25 mi), Orlando 32801 (~55 mi), Valdosta GA 31601 ---
ZIPS = {"32168": (29.02, -80.93, "FL", "New Smyrna Beach"), "32720": (29.03, -81.30, "FL", "DeLand"),
        "32801": (28.20, -81.60, "FL", "Far away"), "31601": (30.83, -83.28, "GA", "Valdosta")}


def fake_fetch(url, headers=None):
    if "zippopotam" in url:
        z = url.rsplit("/", 1)[-1]
        if z in ZIPS:
            lat, lon, st, name = ZIPS[z]
            return {"places": [{"latitude": str(lat), "longitude": str(lon), "state abbreviation": st,
                                "state": st, "place name": name}]}
        return {}
    if "coordinates" in url:
        st = "GA" if "-83.28" in url else "FL"
        return {"result": {"geographies": {"States": [{"STUSAB": st, "STATE": "13" if st == "GA" else "12",
                                                       "NAME": st}],
                                           "Counties": [{"GEOID": "13185" if st == "GA" else "12127",
                                                         "NAME": "Lowndes County" if st == "GA" else "Volusia County"}]}}}
    return None


@pytest.fixture
def db(db_path, monkeypatch):
    monkeypatch.setattr(geo, "FETCH", fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    return db_path


# -- lead intake ------------------------------------------------------------------------------------

def test_schema_8_sources_and_lead_columns(db):
    names = {r["source_key"] for r in li.list_sources(db)}
    assert {"thumbtack", "angi", "yelp", "google_lsa", "public_bid", "referral"} <= names
    con = sqlite3.connect(db)
    cols = {r[1] for r in con.execute("PRAGMA table_info(crm_leads)")}
    con.close()
    assert {"source_key", "external_id", "received_at", "reply_due_at", "first_reply_at", "lead_cost"} <= cols


def test_ingest_new_lead_repeat_and_known_customer(db):
    r = li.ingest(db, "thumbtack", "TT-1", {"name": "Jane Doe", "phone": "386-555-1111", "service": "Window cleaning"},
                  received_at="2026-12-09T15:00:00+00:00", cost=18)
    assert r["status"] == "new_lead" and r["reply_due_at"].startswith("2026-12-09T15:15")
    assert li.ingest(db, "thumbtack", "TT-1", {"name": "Jane Doe"})["status"] == "duplicate"
    again = li.ingest(db, "angi", "AN-9", {"name": "Jane D", "phone": "(386) 555-1111"})
    assert again["status"] == "known_lead" and again["lead_id"] == r["lead_id"]
    c = li.ingest(db, "yelp", "Y-1", {"name": "Maria", "phone": "602 555 0101", "service": "Gutters"})
    assert c["status"] == "customer" and c["customer_id"] == "CUST-0001" and c["request_id"]
    no_contact = li.ingest(db, "thumbtack", "TT-2", {"name": "Thumbtack customer", "service": "Pressure washing"})
    assert no_contact["status"] == "new_lead"
    assert [e["status"] for e in li.events(db)][:1] == ["ok"]


def test_reply_timer_counts_down_and_stops(db):
    r = li.ingest(db, "thumbtack", "TT-5", {"name": "Bob", "phone": "386-555-2222"})
    items = [i for i in crm_today.extra_items(db) if i["type"] == "lead_reply"]
    assert items and "Reply to Bob from Thumbtack" in items[0]["title"] and "min left" in items[0]["title"]
    con = sqlite3.connect(db)          # a text to Bob from AI-Prowler (the sync keeps it in Unmatched)
    con.execute("INSERT INTO crm_unmatched (source_ref, channel, direction, address, summary, occurred_at, reason,"
                " created_at) VALUES ('smsout:1','sms','out','+13865552222','Hi Bob', ?, 'x', ?)",
                (datetime.datetime.now(datetime.timezone.utc).isoformat(), "now"))
    con.commit()
    con.close()
    assert li.reply_items(db) == []
    late = li.ingest(db, "angi", "AN-2", {"name": "Late Larry", "email": "larry@example.org"},
                     received_at="2020-01-01T00:00:00+00:00")
    assert li.reply_items(db)[0]["late"] is True
    assert "timer stopped" in tool("crm_lead_replied")(lead_id=late["lead_id"])
    assert "No new leads" in tool("crm_lead_replied")(list_waiting=True)


def test_sources_report_and_spend(db):
    month = TODAY.strftime("%Y-%m")
    r = li.ingest(db, "thumbtack", "TT-9", {"name": "Ann", "phone": "386-555-3333"}, cost=20)
    con = sqlite3.connect(db)
    con.execute("UPDATE crm_leads SET customer_id = 'CUST-0002', first_reply_at = received_at WHERE lead_id = ?",
                (r["lead_id"],))
    con.execute("INSERT INTO jobs VALUES ('JOB-9','CUST-0002', ?, 'Windows','Completed',300)", (TODAY.isoformat(),))
    con.execute("INSERT INTO invoices (invoice_id, customer_id, invoice_date, total_due, amount_paid, payment_status)"
                " VALUES ('INV-9','CUST-0002', ?, 300, 300, 'Paid')", (TODAY.isoformat(),))
    con.commit()
    con.close()
    li.add_spend(db, "thumbtack", month, 100)
    rep = li.sources_report(db)
    tt = next(s for s in rep["sources"] if s["source_key"] == "thumbtack")
    assert tt["leads"] == 1 and tt["replied_in_time"] == 1 and tt["booked_jobs"] == 1 and tt["revenue"] == 300
    assert tt["spend"] == 120 and tt["cost_per_booked_job"] == 120 and tt["return"] == 2.5
    assert "Where my jobs come from" in crm_mcp_tools.TOOLS[[f.__name__ for f in crm_mcp_tools.TOOLS]
                                                            .index("crm_marketing_results")](kind="jobs_by_source")
    with pytest.raises(Exception):
        li.add_spend(db, "thumbtack", "Dec", 5)


# -- lead emails ------------------------------------------------------------------------------------

THUMBTACK_MAIL = """You have a new lead!
Customer: Carla Gomez
Phone: (386) 555-4444
Service: House washing
Location: New Smyrna Beach, FL 32168
Details:
Two story house, needs soft wash before the holidays.
View the lead: https://www.thumbtack.com/pro/leads/ABC12345
"""


def test_lead_mail_parse_and_sync(db, tmp_path, monkeypatch):
    f = crm_lead_mail.parse(THUMBTACK_MAIL, "noreply@thumbtack.com")
    assert f["name"] == "Carla Gomez" and f["phone"] == "3865554444" and f["external_id"] == "ABC12345"
    assert crm_lead_mail.source_for("leads@angi.com") == "angi"
    assert crm_lead_mail.source_for("x@google.com", "New lead from Local Services") == "google_lsa"
    assert crm_lead_mail.source_for("friend@gmail.com") is None
    items = [{"source_ref": "ticket:T1", "channel": "note", "direction": "internal", "email": "noreply@thumbtack.com",
              "name": "Thumbtack", "summary": "New lead", "body": THUMBTACK_MAIL, "occurred_at": "2026-12-09T15:00:00Z",
              "ticket_customer": None},
             {"source_ref": "ticket:T2", "channel": "note", "direction": "internal", "email": "no-reply@yelp.com",
              "name": "Yelp", "summary": "Weekly stats", "body": "Your page had 40 views this week.",
              "occurred_at": "2026-12-09T15:00:00Z", "ticket_customer": None}]
    monkeypatch.setattr(crm_comm_sync, "_sms_items", lambda: iter(()))
    monkeypatch.setattr(crm_comm_sync, "_call_items", lambda: iter(()))
    monkeypatch.setattr(crm_comm_sync, "_ticket_items", lambda: iter(items))
    out = crm_comm_sync.sync_messages(db)
    assert out["leads"] == 1
    con = sqlite3.connect(db)
    lead = con.execute("SELECT name, source_key, external_id FROM crm_leads WHERE name = 'Carla Gomez'").fetchone()
    um = dict(con.execute("SELECT source_ref, status FROM crm_unmatched").fetchall())
    con.close()
    assert lead == ("Carla Gomez", "thumbtack", "ABC12345")
    assert um == {"ticket:T1": "ignored", "ticket:T2": "open"}            # not understood -> Unmatched
    assert crm_comm_sync.sync_messages(db).get("leads", 0) == 0          # read once


# -- webhook ----------------------------------------------------------------------------------------

def _post(path, body):
    sent = []

    async def receive():
        return {"type": "http.request", "body": json.dumps(body).encode(), "more_body": False}

    async def send(msg):
        sent.append(msg)
    asyncio.run(crm_webhooks.asgi({"type": "http", "method": "POST", "path": path}, receive, send))
    return sent[0]["status"]


def test_thumbtack_webhook(db):
    good = crm_webhooks.path_for(db, "thumbtack")
    assert _post("/crm-webhook/thumbtack/wrong", {}) == 404
    assert _post("/crm-webhook/nobody/x", {}) == 404
    ev = {"eventType": "NewLead", "data": {"leadID": "L-77", "customer": {"firstName": "Dan", "lastName": "Ruiz",
                                                                           "phone": "386-555-7777"},
                                           "request": {"category": {"name": "Window Cleaning"},
                                                       "location": {"city": "Edgewater", "zipCode": "32132"},
                                                       "description": "12 windows"}}}
    assert _post(good, ev) == 200
    assert _post(good, ev) == 200                                         # repeat: ignored
    con = sqlite3.connect(db)
    rows = con.execute("SELECT name, interest, external_id FROM crm_leads WHERE source_key='thumbtack'").fetchall()
    con.close()
    assert rows == [("Dan Ruiz", "Window Cleaning", "L-77")]
    assert "crm-webhook/thumbtack/" in tool("crm_lead_sources")(action="webhook", public_url="https://x.example")
    old = good
    tool("crm_lead_sources")(action="new_webhook")
    assert _post(old, ev) == 404


# -- bids ---------------------------------------------------------------------------------------------

def _setup_area(db):
    crm_bids.save_settings(db, home_zip="32168", radius_miles="50", trades="window cleaning, pressure washing")


def test_work_area_inside_outside_and_other_state(db):
    _setup_area(db)
    s = crm_bids.get_settings(db)
    assert crm_bids.area_check(db, {"site_zip": "32720"}, s)["area_status"] == "inside"
    out = crm_bids.area_check(db, {"site_zip": "32801"}, s)
    assert out["area_status"] == "outside" and "your limit is 50" in out["area_reason"]
    ga = crm_bids.area_check(db, {"site_zip": "31601", "site_state": "GA"}, s)
    assert ga["area_status"] == "outside" and "FL only" in ga["area_reason"]
    assert crm_bids.area_check(db, {}, s)["area_status"] == "no_site"
    crm_bids.save_settings(db, extra_areas="32801")
    assert crm_bids.area_check(db, {"site_zip": "32801"}, crm_bids.get_settings(db))["area_status"] == "inside"


def test_save_bid_requirements_score_today_and_repeat(db):
    _setup_area(db)
    sch = schema.connect(db)
    credentials.add_credential(sch, kind="insurance", name="General liability", limit_each=1_000_000,
                               limit_total=2_000_000)
    sch.close()
    raw = {"title": "Ocean Center window cleaning", "external_ref": "26-B-123", "agency": "Volusia County",
           "url": "https://www.volusia.org/bids/26-B-123", "due_at": day(20), "site_zip": "32720",
           "scope": "Exterior window cleaning and pressure washing, quarterly",
           "requirements": [{"item": "General liability insurance $1,000,000", "kind": "insurance",
                             "amount": "$1,000,000"},
                            {"item": "Performance bond", "kind": "bond"}]}
    src = crm_bids.add_source(db, "Volusia County Purchasing", "https://www.volusia.org/bids", status="approved")
    r = crm_bids.save_bid(db, src["source_id"], raw)
    b = crm_bids.get_bid(db, r["bid_id"])
    assert r["new"] and b["area_status"] == "inside" and b["fit_score"] >= 60
    assert [q["met"] for q in b["requirements"]] == ["yes", "no"]
    assert any(i["type"] == "bid" and "Ocean Center" in i["title"] for i in crm_today.extra_items(db))
    r2 = crm_bids.save_bid(db, src["source_id"], {**raw, "due_at": day(25)})
    assert not r2["new"] and r2["changed"]
    far = crm_bids.save_bid(db, src["source_id"], {**raw, "external_ref": "26-B-999", "site_zip": "32801"})
    assert far["area_status"] == "outside" and far["fit_score"] is None
    assert not any("26-B-999" in str(i) for i in crm_today.extra_items(db))
    assert [x["bid_id"] for x in crm_bids.list_bids(db, screen="all_met")] == []
    out = tool("crm_bids")(bid_id=r["bid_id"])
    assert "[no] Performance bond" in out and "official solicitation wins" in out
    assert "Say why" in tool("crm_bids")(bid_id=r["bid_id"], set_status="no_bid")
    crm_bids.save_settings(db, radius_miles="20")                       # narrower area takes it off
    assert crm_bids.get_bid(db, r["bid_id"])["area_status"] == "outside"


def test_adding_credentials_rechecks_and_reranks_bids(db):
    """2026-12-16 (David): the CRM app's fit ranking uses the licenses, insurance and bonds on file - adding one later
    flips the bid's requirement to met, raises its fit score, and the readiness summary shows the gap closing."""
    import crm_compliance_tools
    _setup_area(db)
    raw = {"title": "Ocean Center window cleaning", "external_ref": "26-B-500", "agency": "Volusia County",
           "due_at": day(20), "site_zip": "32720", "scope": "Exterior window cleaning, quarterly",
           "requirements": [{"item": "General liability insurance $2,000,000", "kind": "insurance",
                             "amount": "$2,000,000"},
                            {"item": "Performance bond $50,000", "kind": "bond", "amount": "$50,000"}]}
    bid = crm_bids.save_bid(db, None, raw)["bid_id"]
    before = crm_bids.get_bid(db, bid)
    assert [q["met"] for q in before["requirements"]] == ["no", "no"]
    assert "requirements 0/2 met" in before["fit_reason"] and "missing:" in before["fit_reason"]
    ready = crm_bids.bid_readiness(db)
    assert ready["totals"]["missing"] == 1 and ready["credentials"] == 0
    assert [g["kind"] for g in ready["gaps"]] == ["bond", "insurance"]
    assert "none on file" in crm_bids.gap_line(ready["gaps"][1]) and "$2,000,000" in crm_bids.gap_line(ready["gaps"][1])

    sch = schema.connect(db)                                             # too small a policy: still not met
    cid = credentials.add_credential(sch, kind="insurance", name="General liability", limit_each=1_000_000)
    sch.close()
    assert "Re-checked 1 bid" in crm_compliance_tools.recheck_bids(db)
    mid = crm_bids.get_bid(db, bid)
    assert [q["met"] for q in mid["requirements"]] == ["no", "no"]
    assert "you have $1,000,000" in crm_bids.gap_line(crm_bids.bid_readiness(db)["gaps"][1])

    sch = schema.connect(db)
    credentials.update_credential(sch, cid, limit_each=2_000_000)
    credentials.add_credential(sch, kind="bond", name="Bonding capacity", limit_each=100_000)
    sch.close()
    crm_compliance_tools.recheck_bids(db)
    after = crm_bids.get_bid(db, bid)
    assert [q["met"] for q in after["requirements"]] == ["yes", "yes"]
    assert after["fit_score"] >= before["fit_score"] + 30                # +20 for all met, the -10 penalty gone
    assert "requirements 2/2 met" in after["fit_reason"] and "missing:" not in after["fit_reason"]
    ready = crm_bids.bid_readiness(db)
    assert ready["totals"]["ready"] == 1 and ready["gaps"] == []
    assert [x["bid_id"] for x in crm_bids.list_bids(db, screen="all_met")] == [bid]


def test_pursue_needs_confirm_and_hands_off(db, monkeypatch):
    _setup_area(db)
    calls = []
    monkeypatch.setattr(crm_bids, "ESTIMATOR_START", lambda *a: calls.append(a) or {"estimate_id": 42, "job_id": 7})
    pkgs = []
    monkeypatch.setattr(crm_bids, "ESTIMATOR_PACKAGE", lambda **kw: pkgs.append(kw) or {"id": 5, "estimate_id": 42})
    r = crm_bids.save_bid(db, None, {"title": "School pressure washing", "external_ref": "RFQ-9", "agency":
                                     "Volusia County Schools", "due_at": day(15), "site_zip": "32720",
                                     "contact": {"name": "Pat Buyer", "email": "pat@vcs.example"}})
    assert "confirm=true" in tool("crm_bid_pursue")(bid_id=r["bid_id"])
    assert calls == [] and pkgs == []
    out = tool("crm_bid_pursue")(bid_id=r["bid_id"], confirm=True)
    assert "estimate 42" in out and calls and calls[0][2] == day(13)
    # 2026-12-09: the bid package goes on the Director's estimate, linked back to this bid
    assert pkgs[0]["estimate_id"] == 42 and pkgs[0]["crm_bid_id"] == r["bid_id"] and pkgs[0]["solicitation_no"] == "RFQ-9"
    assert "bid package 5" in out
    b = crm_bids.get_bid(db, r["bid_id"])
    assert b["status"] == "estimating" and b["lead_id"] and b["deal_id"] and b["estimator_bid_id"] == 5
    assert "already has bid package 5" in crm_bids.start_package(db, r["bid_id"])["say"]
    con = sqlite3.connect(db)
    assert con.execute("SELECT source_key FROM crm_leads WHERE lead_id = ?", (b["lead_id"],)).fetchone()[0] == "public_bid"
    con.close()
    assert "already estimating" in tool("crm_bid_pursue")(bid_id=r["bid_id"], confirm=True)


def test_bid_scout_build_and_search_with_fake_ai(db, monkeypatch, tmp_path):
    _setup_area(db)
    answers = [{"sources": [{"name": "Volusia County Purchasing", "level": "county", "url": "https://www.volusia.org/bids",
                             "read_method": "page", "why": "county buildings"},
                            {"name": "SAM.gov", "level": "federal", "url": "https://sam.gov", "read_method": "api"},
                            {"name": "bad", "url": "not a url"}]},
               {"buyers": []},                                   # 2026-12-14: the sign-up platforms' search
               {"bids": [{"title": "Ocean Center window cleaning", "external_ref": "26-B-1", "due_at": day(30),
                          "site_zip": "32720", "scope": "window cleaning"}]}]
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: (json.dumps(answers.pop(0)), {"input": 10, "output": 5}, "m"))
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "agent.db"))
    monkeypatch.setattr(web, "FETCH_TEXT", lambda url: ("Bid 26-B-1 Ocean Center window cleaning due ...", ""))
    assert "proposed 3 new bid site" in tool("crm_bid_scout_run")(step="build_sources")   # + MyFloridaMarketPlace
    assert any(s["name"].startswith("MyFloridaMarketPlace") and s["read_method"] == "email_alert"
               for s in crm_bids.list_sources(db, status="proposed"))
    assert "Checked 0 site" in tool("crm_bid_scout_run")(step="search")         # nothing approved yet
    srcs = crm_bids.list_sources(db, status="proposed")
    vol = next(s for s in srcs if "volusia" in s["url"])
    tool("crm_bid_sources")(action="approve", source_id=vol["source_id"])
    out = tool("crm_bid_scout_run")(step="search")
    assert "1 bid(s) read, 1 new" in out
    assert crm_bids.list_bids(db)[0]["title"] == "Ocean Center window cleaning"
    assert "search [ok]" in tool("crm_bid_scout_run")(step="runs")


def test_sam_reader(db, monkeypatch):
    _setup_area(db)
    monkeypatch.setattr(crm_bid_scout, "sam_key", lambda: "KEY")
    seen = []

    def fake(url):
        seen.append(url)
        return {"opportunitiesData": [{"title": "VA clinic window washing", "solicitationNumber": "36C24826Q0001",
                                       "uiLink": "https://sam.gov/opp/1", "fullParentPathName": "VETERANS AFFAIRS",
                                       "responseDeadLine": day(20), "placeOfPerformance": {"city": {"name": "DeLand"},
                                                                                          "state": {"code": "FL"},
                                                                                          "zip": "32720"}}]}
    monkeypatch.setattr(crm_bid_scout, "SAM_FETCH", fake)
    bids = crm_bid_scout.read_sam(db, crm_bids.get_settings(db))
    assert bids[0]["external_ref"] == "36C24826Q0001" and "state=FL" in seen[0] and "api_key=KEY" in seen[0]


def test_sam_terms_one_call_per_state_budget_and_no_page_reading(db, monkeypatch):
    """SAM.gov (terms David pasted 2026-12-12): data only through the official API with the owner's key, never its
    web pages; personal keys of accounts with no role get 10 requests a day."""
    _setup_area(db)
    crm_bids.save_settings(db, states="FL, GA")
    monkeypatch.setattr(crm_bid_scout, "sam_key", lambda: "KEY")
    monkeypatch.setattr(crm_bids, "trade_naics", lambda s: ["561720", "5617"])
    seen = []

    def fake(url):
        seen.append(url)
        return {"totalRecords": 2, "opportunitiesData": [
            {"title": "VA clinic window washing", "solicitationNumber": "A-1", "naicsCode": "561720",
             "placeOfPerformance": {"state": {"code": "FL"}, "zip": "32720"}},
            {"title": "Jet engine parts", "solicitationNumber": "B-2", "naicsCode": "336412"}]}
    monkeypatch.setattr(crm_bid_scout, "SAM_FETCH", fake)
    bids = crm_bid_scout.read_sam(db, crm_bids.get_settings(db))
    assert len(seen) == 2 and "state=FL" in seen[0] and "state=GA" in seen[1]          # one call per state
    assert all("ncode" not in u and "api_key=KEY" in u and "api.sam.gov/opportunities/v2/search" in u for u in seen)
    assert [b["external_ref"] for b in bids] == ["A-1", "A-1"]                          # trade codes matched here
    yesterday = (TODAY - datetime.timedelta(days=1)).strftime("%m/%d/%Y")
    crm_bid_scout.read_sam(db, crm_bids.get_settings(db))                               # from the last check, not 30 days
    assert "postedFrom=" + yesterday.replace("/", "%2F") in seen[2]
    monkeypatch.setattr(crm_bid_scout, "SAM_DAILY_CALLS", 4)
    with pytest.raises(RuntimeError, match="budget for today"):
        crm_bid_scout.read_sam(db, crm_bids.get_settings(db))                           # 4 calls used today
    assert len(seen) == 4
    with pytest.raises(RuntimeError, match="only through its official API"):
        crm_bid_scout.read_page({"name": "SAM.gov", "url": "https://sam.gov/search/?index=opp"})


def test_tools_registered_and_guarded():
    names = [fn.__name__ for fn in crm_mcp_tools.TOOLS]
    for n in ("crm_lead_sources", "crm_lead_replied", "crm_bid_settings", "crm_bid_sources", "crm_bid_scout_run",
              "crm_bids", "crm_bid_pursue"):
        assert names.count(n) == 1
    assert {"crm_bid_pursue", "crm_bid_scout_run", "crm_bid_settings"} <= crm_mcp_tools.MANAGER_ONLY
    assert "crm_bids" not in crm_mcp_tools.MANAGER_ONLY and "crm_lead_replied" not in crm_mcp_tools.MANAGER_ONLY
    for fn in lbt.TOOLS:
        assert "Voice examples" in fn.__doc__
