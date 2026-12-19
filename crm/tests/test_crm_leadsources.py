"""Lead sources tab and the Request-a-bid page (2026-12-10, David; spec 9.14)."""
import datetime
import json
import os
import sqlite3

import pytest

import crm_bids
import crm_lead_catalog as cat
import crm_lead_intake as li
import crm_lead_mail
import crm_pwa_api as api
import crm_pwa_leadsources as ls
import crm_request
import crm_signup
import crm_webhooks
from compliance import geo

HERE = os.path.dirname(os.path.abspath(__file__))
CRM_DIR = os.path.dirname(HERE)
APP = os.path.dirname(CRM_DIR)
TODAY = datetime.date.today()


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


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
    crm_signup.reset_limits()
    return db_path


# -- catalog and schema ---------------------------------------------------------------------------------

def test_catalog_has_every_source_with_its_words(db):
    have = {s["source_key"] for s in li.list_sources(db, include_inactive=True)}
    for key in cat.ORDER:
        e = cat.entry(key)
        assert e["what"] and e["charges"] and e["suits"] and e["steps"] and e["cost_words"], key
        assert e["group"] in {g for g, _, _ in cat.GROUPS} and e["connection"], key
        assert key in have, key                                           # every catalog source is in the database
    for key in ("bark", "porch", "networx", "homeguide", "houzz", "hd_pro_referral", "servicechannel", "property_mgr",
                "bid_request"):
        assert key in have
    assert any("{webhook:zapier}" in s for s in cat.entry("bark")["steps"])        # Bark: Zapier steps added
    assert any("{webhook:thumbtack}" in s for s in cat.entry("thumbtack")["steps"])
    assert "crmintegrations@angi.com" in " ".join(cat.entry("angi")["steps"])
    assert cat.entry("thumbtack")["checked"] == cat.CHECKED and cat.entry("google_profile")["checked"] == ""
    assert cat.starting_order(["Window cleaning"])[:1] == ["google_profile"] and "thumbtack" in cat.starting_order(
        ["Window cleaning"]) and "servicechannel" in cat.starting_order(["Window cleaning"])
    assert "angi" in cat.starting_order(["Roofing"]) and "thumbtack" not in cat.starting_order(["Roofing"])


# -- the tab ------------------------------------------------------------------------------------------

def test_tab_groups_plan_and_gaps(db):
    out = call("lead_sources", role="staff")                               # everyone can look
    assert out["ok"], out
    d = out["data"]
    groups = {g["key"]: [c["key"] for c in g["cards"]] for g in d["groups"]}
    assert groups["free"][:2] == ["google_profile", "bid_request"] and "thumbtack" in groups["per_lead"]
    assert "servicechannel" in groups["commercial"] and "google_ads" in groups["ads"]
    assert "other" not in json.dumps(groups) and "repeat" not in sum(groups.values(), [])
    card = next(c for g in d["groups"] for c in g["cards"] if c["key"] == "thumbtack")
    assert card["status"] == "not_tried" and card["cost_words"] == "Pay per lead" and "$15-$70" in card["typical"]
    gaps = " ".join(d["plan"]["gaps"])
    assert "Google Business Profile" in gaps and "Request-a-bid page" in gaps
    assert d["request_page"]["on"] is False and d["plan"]["order"][0]["key"] == "google_profile"


def test_one_card_in_full(db):
    s = call("lead_source", key="bark")["data"]["source"]
    assert "credits" in s["charges"].lower() and s["steps"] and s["links"] and s["zapier"] is True
    assert ["zapier", ls.cat.CONNECTION_WORDS["zapier"]] in s["connections"]
    assert s["leads"] == [] and s["webhook_provider"] == ""
    assert call("lead_source", key="thumbtack")["data"]["source"]["webhook_provider"] == "thumbtack"
    assert call("lead_source", key="nope")["ok"] is False


def test_connect_addresses_are_for_managers_only(db):
    t = call("lead_source_connect", key="thumbtack")["data"]["paths"]
    assert t["thumbtack"].startswith("/crm-webhook/thumbtack/")
    b = call("lead_source_connect", key="bark")["data"]["paths"]
    assert list(b) == ["zapier"] and b["zapier"].startswith("/crm-webhook/zapier/")
    a = call("lead_source_connect", key="angi")["data"]["paths"]
    assert a["angi"].startswith("/crm-webhook/angi/")
    assert call("lead_source_connect", role="staff", key="thumbtack")["ok"] is False
    assert "/crm-webhook/" not in json.dumps(call("lead_source", role="staff", key="thumbtack"))


def test_trial_start_today_reminder_keep_and_stop(db):
    out = call("lead_source_trial", key="thumbtack", step="start", days=2, budget="150", goal="2 booked jobs")
    assert out["ok"] and "Trying Thumbtack" in out["data"]["message"]
    s = out["data"]["source"]
    assert s["status"] == "trying" and s["trial_budget"] == 150 and s["trial_goal"] == "2 booked jobs"
    items = [i for i in call("today")["data"]["items"] if i["type"] == "source_trial"]
    assert items and items[0]["id"] == "thumbtack" and "keep it?" in items[0]["title"] and "Goal" in items[0]["note"]
    plan = call("lead_sources")["data"]["plan"]
    assert plan["trying"][0]["key"] == "thumbtack" and plan["trying"][0]["days_left"] == 2
    call("lead_source_trial", key="bark", step="start", days=30)
    assert "same time" in " ".join(call("lead_sources")["data"]["plan"]["gaps"])     # two paid trials at once
    ext = call("lead_source_trial", key="thumbtack", step="extend", days=10)["data"]["source"]
    assert ext["trial_end"] == (TODAY + datetime.timedelta(days=12)).isoformat()
    assert not [i for i in call("today")["data"]["items"] if i["type"] == "source_trial" and i["id"] == "thumbtack"]
    assert call("lead_source_trial", key="thumbtack", step="keep")["data"]["source"]["status"] == "using"
    assert call("lead_source_trial", key="bark", step="stop")["data"]["source"]["status"] == "stopped"
    assert call("lead_source_trial", key="bark", step="dance")["ok"] is False
    assert call("lead_source_trial", key="bark", step="start", days=400)["ok"] is False
    assert call("lead_source_trial", role="staff", key="bark", step="start")["ok"] is False


def test_over_budget_trial_is_flagged(db):
    call("lead_source_trial", key="thumbtack", step="start", days=30, budget="50")
    li.add_spend(db, "thumbtack", TODAY.strftime("%Y-%m"), 80)
    assert "over the $50 trial budget" in " ".join(call("lead_sources")["data"]["plan"]["gaps"])


def test_status_spend_and_numbers(db):
    out = call("lead_source_save", key="google_profile", status="using", notes="Verified Nov",
               account_url="https://business.google.com/x", connection="direct")
    assert out["ok"] and out["data"]["source"]["status"] == "using" and out["data"]["source"]["notes"] == "Verified Nov"
    assert call("lead_source_save", key="google_profile", status="happy")["ok"] is False
    assert call("lead_source_save", key="google_profile", account_url="ftp://x")["ok"] is False
    assert call("lead_source_save", key="google_profile")["ok"] is False                    # nothing to change
    assert call("lead_source_save", role="staff", key="google_profile", status="paused")["ok"] is False
    sp = call("lead_source_spend", key="thumbtack", amount="120")["data"]
    assert "$120.00" in sp["message"] and sp["source"]["month"]["spend"] == 120
    assert sp["source"]["spend_months"][0]["amount"] == 120
    gaps = " ".join(call("lead_sources")["data"]["plan"]["gaps"])
    assert "Google Business Profile" not in gaps


def test_add_a_lead_from_a_source_and_its_numbers(db):
    out = call("lead_source_lead_add", role="staff", key="bark", name="Pat Diaz", phone="386-555-1234",
               service="Window cleaning", cost="22.50")
    assert out["ok"] and out["data"]["result"] == "new_lead"
    s = out["data"]["source"]
    assert s["leads"][0]["name"] == "Pat Diaz" and s["leads"][0]["lead_cost"] == 22.5
    assert s["q"]["leads"] == 1 and s["q"]["spend"] == 22.5 and s["status"] == "using"     # leads -> "Using"
    again = call("lead_source_lead_add", key="bark", name="Pat Diaz", phone="386-555-1234")["data"]
    assert again["result"] == "duplicate"                                    # the same person again: not counted twice
    assert again["source"]["q"]["leads"] == 1
    assert call("lead_source_lead_add", key="bark", name="No contact")["ok"] is False
    assert call("lead_source_lead_add", key="bark", name="X", phone="3865551111", cost="lots")["ok"] is False


def test_custom_source(db):
    out = call("lead_source_add", name="Oak Hill Facebook group", url="https://facebook.com/groups/oakhill",
               notes="Post every Monday")
    assert out["ok"]
    s = out["data"]["source"]
    assert s["key"] == "oak_hill_facebook_group" and s["in_catalog"] is False and s["status"] == "not_tried"
    assert s["account_url"].startswith("https://facebook.com") and s["steps"] == []
    again = call("lead_source_add", name="Oak Hill Facebook group")["data"]["source"]
    assert again["key"] == "oak_hill_facebook_group_2"
    own = [g for g in call("lead_sources")["data"]["groups"] if g["key"] == "own"][0]
    assert {"oak_hill_facebook_group", "oak_hill_facebook_group_2"} <= {c["key"] for c in own["cards"]}
    assert call("lead_source_add", name="")["ok"] is False


def test_account_and_key_encrypted_no_password(db):
    """2026-12-12 (David): no site passwords are kept - AI-Prowler never signs in to a lead site. Keys stay."""
    assert call("lead_source_login_save", key="angi", password="Angi-Pass-1")["ok"] is False
    out = call("lead_source_login_save", key="angi", login_user="david@example.com", api_key="ACCT-998877665544")
    assert out["ok"] and "encrypted" in out["data"]["message"]
    assert not out["data"]["source"]["has_password"] and out["data"]["source"]["has_api_key"]
    listing = json.dumps(call("lead_sources")["data"]) + json.dumps(call("lead_source", key="angi")["data"])
    listing += json.dumps(li.list_sources(db, include_inactive=True))
    assert "ACCT-998877" not in listing and "dpapi:" not in listing
    raw = sqlite3.connect(db).execute("SELECT login_secret FROM crm_lead_sources WHERE source_key='angi'").fetchone()[0]
    assert raw is None
    shown = call("lead_source_login", key="angi")["data"]["login"]
    assert "password" not in shown and shown["api_key"] == "ACCT-998877665544"
    assert call("lead_source_login", role="staff", key="angi")["ok"] is False


# -- webhooks and lead emails ---------------------------------------------------------------------------

def test_angi_webhook_brings_a_lead_in(db):
    path = crm_webhooks.path_for(db, "angi")
    assert crm_webhooks.check(db, path)[2] == "angi" and crm_webhooks.check(db, path + "x")[0] == 404
    body = {"leadOid": "A-777", "FirstName": "Rosa", "LastName": "Diaz", "PrimaryPhone": "386-555-2468",
            "Email": "rosa@example.com", "TaskName": "Clean Windows", "Comments": "2 story house",
            "PostalAddress": {"AddressFirstLine": "12 Palm St", "City": "DeLand", "PostalCode": "32720"}}
    out = crm_webhooks.process(db, "angi", body)
    assert out["status"] == "new_lead"
    lead = sqlite3.connect(db).execute("SELECT name, phone, source_key, interest, external_id FROM crm_leads WHERE"
                                       " lead_id = ?", (out["lead_id"],)).fetchone()
    assert lead == ("Rosa Diaz", "386-555-2468", "angi", "Clean Windows", "A-777")
    assert crm_webhooks.process(db, "angi", body)["status"] == "duplicate"


def test_zapier_webhook_any_source_with_cost(db):
    body = {"name": "Sam Lee", "phone": "(386) 555-1357", "service": "Pressure washing", "source": "bark",
            "cost": "$18.50", "id": "z-1"}
    out = crm_webhooks.process(db, "zapier", body)
    assert out["status"] == "new_lead"
    row = sqlite3.connect(db).execute("SELECT source_key, lead_cost FROM crm_leads WHERE lead_id = ?",
                                      (out["lead_id"],)).fetchone()
    assert row == ("bark", 18.5)
    odd = crm_webhooks.process(db, "zapier", {"First Name": "Ann", "Last Name": "Ray", "Email": "ann@example.com",
                                              "source": "made_up"})
    row = sqlite3.connect(db).execute("SELECT name, source_key FROM crm_leads WHERE lead_id = ?",
                                      (odd["lead_id"],)).fetchone()
    assert row == ("Ann Ray", "other")
    assert crm_webhooks.path_for(db, "zapier") != crm_webhooks.path_for(db, "angi")


def test_new_lead_email_senders():
    for sender, key in (("leads@bark.com", "bark"), ("pro@mail.porch.com", "porch"), ("x@networx.com", "networx"),
                        ("a@homeguide.com", "homeguide"), ("b@houzz.com", "houzz"),
                        ("wo@servicechannel.com", "servicechannel"), ("c@fixxbook.com", "servicechannel")):
        assert crm_lead_mail.source_for(sender) == key, sender


# -- Request-a-bid page ---------------------------------------------------------------------------------

def _form(**k):
    f = {"t": (__import__("time").time() - 10) * 1000, "name": "Lee Harper", "phone": "386-555-9000",
         "email": "lee@example.com", "zip": "32168", "address": "5 Ocean Ave", "services": ["Window cleaning"],
         "message": "Two story, 24 windows", "when": "week", "place": "home", "heard": "nextdoor",
         "consent_text": True}
    f.update(k)
    return f


def test_request_page_settings(db):
    info = crm_request.page_info(db)
    assert info["on"] is False and info["title"] == "Request a bid" and set(info) == {
        "on", "business", "title", "intro", "services", "reply_promise", "logo", "when", "heard"}
    assert crm_request.submit(db, _form())["message"] == "This page isn't taking requests right now."
    out = call("request_page_save", on=True, title="Get a free window cleaning bid", reply_promise="today",
               reply_minutes="30", auto_reply=True)
    assert out["ok"] and out["data"]["settings"]["on"] is True and out["data"]["settings"]["title"].startswith("Get")
    assert li.get_source(db, "bid_request")["reply_minutes"] == 30
    assert call("request_page_save", reply_minutes="1")["ok"] is False
    assert call("request_page_save", title="x" * 81)["ok"] is False
    assert call("request_page_save")["ok"] is False
    assert call("request_page_save", role="staff", on=False)["ok"] is False
    crm_bids.save_settings(db, trades="Window cleaning, Pressure washing")
    assert crm_request.services(db) == ["Window cleaning", "Pressure washing"]      # from Trades & services
    call("request_page_save", services=["Window cleaning", "Screen repair"])
    assert crm_request.services(db) == ["Window cleaning", "Screen repair"]          # the page's own list wins
    assert "Request a bid" in crm_request.button_code("https://x.example/crm/request")


def test_request_becomes_a_lead_with_its_source(db, monkeypatch):
    crm_request.set_on(db, True)
    crm_bids.save_settings(db, trades="Window cleaning, Pressure washing", home_zip="32168", radius_miles="50")
    out = crm_request.submit(db, _form(), visitor="1.2.3.4")
    assert out["ok"] and out["saved"] and out["status"] == "new_lead" and "within one business day" in out["message"]
    lead = sqlite3.connect(db).execute("SELECT name, source_key, interest, notes, reply_due_at FROM crm_leads ORDER BY"
                                       " lead_id DESC").fetchone()
    assert lead[0] == "Lee Harper" and lead[1] == "nextdoor" and lead[2] == "Window cleaning" and lead[4]
    assert "When: This week" in lead[3] and "Texts OK: yes" in lead[3] and "Request-a-bid page" in lead[3]
    assert crm_request.stats(db)["requests"] == 1
    # ?from= on a link counts for that source
    crm_request.submit(db, _form(email="g@example.com", phone="386-555-9111", heard="", **{"from": "google_ads"}))
    assert sqlite3.connect(db).execute("SELECT source_key FROM crm_leads ORDER BY lead_id DESC").fetchone()[0] == \
        "google_ads"
    # a service that isn't offered is dropped; nothing picked and nothing said -> asked to
    bad = crm_request.submit(db, _form(email="z@example.com", phone="386-555-9222", services=["Roofing"], message=""))
    assert bad["ok"] is False and "pick a service" in bad["message"]
    assert crm_request.submit(db, _form(zip="", address=""))["ok"] is False
    assert crm_request.submit(db, _form(zip="3216"))["ok"] is False
    assert crm_request.submit(db, _form(email="nope", phone=""))["ok"] is False


def test_request_outside_the_work_area_is_kept_but_marked(db):
    crm_request.set_on(db, True)
    crm_bids.save_settings(db, home_zip="32168", radius_miles="10", trades="Window cleaning")
    crm_request.submit(db, _form(zip="32720", address="1 Main St", email="far@example.com", phone="386-555-0001"))
    notes = sqlite3.connect(db).execute("SELECT notes FROM crm_leads ORDER BY lead_id DESC").fetchone()[0]
    assert notes.startswith("OUTSIDE YOUR WORK AREA")


def test_robots_and_limits(db):
    crm_request.set_on(db, True)
    crm_bids.save_settings(db, trades="Window cleaning")
    out = crm_request.submit(db, _form(website="http://spam"))
    assert out["ok"] and out["saved"] is False                                  # spam trap: thanks, nothing saved
    out = crm_request.submit(db, _form(t=__import__("time").time() * 1000))      # too fast
    assert out["saved"] is False
    assert sqlite3.connect(db).execute("SELECT COUNT(*) FROM crm_leads").fetchone()[0] == 0
    crm_signup.reset_limits()
    for i in range(5):
        crm_request.submit(db, _form(email=f"p{i}@example.com", phone=f"386-555-10{i:02d}"), visitor="9.9.9.9")
    assert "Too many" in crm_request.submit(db, _form(), visitor="9.9.9.9")["message"]
    assert crm_request.handle_json(b"not json")[0] == 400


def test_auto_reply_texts_only_with_consent(db, monkeypatch):
    import crm_bulk
    sent = []
    monkeypatch.setattr(crm_bulk, "SENDERS", {"sms": (lambda to, text: sent.append(("sms", to, text)) or "✅", lambda: True),
                                              "email": (lambda to, s, b: sent.append(("email", to, b)) or "✅",
                                                        lambda: True)})
    monkeypatch.setattr(crm_request, "SEND_IN_BACKGROUND", False)
    crm_request.set_on(db, True)
    crm_bids.save_settings(db, trades="Window cleaning")
    crm_request.submit(db, _form())                                              # auto-reply off: nothing sent
    assert sent == []
    crm_request.save_settings(db, auto_reply=True, reply_promise="today")
    crm_request.submit(db, _form(email="a1@example.com", phone="386-555-7001"))
    assert sent[-1][0] == "sms" and "Lee" in sent[-1][2] and "Window cleaning" in sent[-1][2] and "today" in sent[-1][2]
    crm_request.submit(db, _form(email="a2@example.com", phone="386-555-7002", consent_text=False))
    assert sent[-1][0] == "email" and sent[-1][1] == "a2@example.com"            # no consent: email, not a text


def test_screens_are_in_the_crm_source_and_the_crm_page():
    for page in (os.path.join(CRM_DIR, "crm_screens.html"), os.path.join(CRM_DIR, "index.html")):
        with open(page, encoding="utf-8") as f:
            text = f.read()
        for needle in ("['sources', 'Lead sources']", "function _crlsTab(", "function crlsOpen(", "crmApi('lead_sources'",
                       "_crgDo('lead_source_trial'", "\\'lead_source_spend\\'", "crmApi('lead_source_connect'",
                       "_crgDo('lead_source_lead_add'", "_crgDo('lead_source_login_save'", "_crgDo('request_page_save'",
                       "function _crlsRequestCard(", "data-testid=\"crls-plan\"", "/crm/request",
                       "if (it.type === 'source_trial')", "function crlsEstimate("):
            assert needle in text, (page, needle)
    with open(os.path.join(CRM_DIR, "request.html"), encoding="utf-8") as f:
        page = f.read()
    assert "/crm/request-send" in page and "/crm/request-info" in page and "crm_app" not in page
    assert 'id="website"' in page and "consent_text" in page
