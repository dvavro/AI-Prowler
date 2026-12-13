"""One Today list, and the other fixes from the 2026-12-08 browser review.

The review found Home saying "1 customer waiting for a reply" while Today said
"Nothing needs attention today", a group message planned for today showing up
nowhere, the business name "set" on Get started but "Not set" in Settings,
texting "Connected" when it wasn't, "Job: Job" on the calendar and a hard to
read timeline. These tests pin each one down."""
import datetime
import json
import os

import pytest

import crm_bulk
import crm_db
import crm_inbox
import crm_pwa_api as api
import crm_timeline
import crm_today

HERE = os.path.dirname(os.path.abspath(__file__))
CRM_DIR = os.path.dirname(HERE)
APP = os.path.dirname(CRM_DIR)


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


def today_items():
    return call("today")["data"]["items"]


def texted_in(db_path, cid="CUST-0001", text="Can you come Friday?", when=None):
    return crm_db.add_interaction(db_path, cid, "sms", text, direction="in",
                                  occurred_at=when or datetime.datetime.now(datetime.timezone.utc).isoformat())


# -- one list ----------------------------------------------------------------------------------

def test_waiting_reply_is_on_today_and_counts_agree(db_path):
    texted_in(db_path)
    items = today_items()
    replies = [i for i in items if i["type"] == "reply"]
    assert len(replies) == 1 and replies[0]["customer_id"] == "CUST-0001" and replies[0]["label"] == "Needs a reply"
    home = call("dashboard")["data"]
    assert home["counts"]["today"] == len(items)                       # Home's number = Today's list
    assert any(i["type"] == "reply" for i in home["today"])
    am = call("morning")["data"]
    assert any("waiting for a reply" in l["text"] for l in am["lines"])


def test_no_reply_needed_until_they_write_again(db_path):
    texted_in(db_path, when="2026-12-01T10:00:00+00:00")
    out = call("reply_done", customer_id="CUST-0001")
    assert out["ok"] and "no reply needed" in out["data"]["message"].lower()
    assert not [i for i in today_items() if i["type"] == "reply"]
    assert crm_inbox.inbox(db_path, only="reply")["counts"]["needs_reply"] == 0
    texted_in(db_path, text="One more thing", when="2026-12-02T10:00:00+00:00")
    assert [i for i in today_items() if i["type"] == "reply"]                  # new message: waiting again


def test_reply_done_unknown_customer(db_path):
    assert not call("reply_done", customer_id="CUST-9999")["ok"]


def test_group_message_due_today_is_on_today(db_path):
    today = datetime.date.today().isoformat()
    r = call("campaign_create", name="Holiday thanks", preset="everyone", template="thank_you", send_on=today)
    assert r["ok"], r
    camp = [i for i in today_items() if i["type"] == "campaign"]
    assert camp and camp[0]["title"] == "Holiday thanks" and camp[0]["note"] == "Messages not made yet"
    assert any("group message" in l["text"] for l in call("morning")["data"]["lines"])


def test_plan_waiting_for_approval_is_on_today(db_path):
    p = call("plan_create", template="ask_for_reviews", budget="50")
    assert p["ok"], p
    plans = [i for i in today_items() if i["type"] == "plan"]
    assert plans and plans[0]["label"] == "Waiting for approval"
    assert call("plan_update", plan_id=p["data"]["plan_id"], status="approved")["ok"]
    assert not [i for i in today_items() if i["type"] == "plan"]


def test_calendar_shows_group_messages_and_no_job_job(db_path):
    today = datetime.date.today().isoformat()
    call("campaign_create", name="Spring reminder", preset="everyone", template="thank_you", send_on=today)
    import sqlite3
    conn = sqlite3.connect(db_path)
    conn.execute("INSERT INTO jobs VALUES ('JOB-0050','CUST-0002', ?, NULL, 'Scheduled', 100)", (today,))
    conn.commit()
    conn.close()
    cal = call("calendar", start=today, days=1)["data"]
    items = cal["days"][0]["items"]
    camp = [i for i in items if i["kind"] == "campaign"]
    assert camp and camp[0]["label"] == "Group message" and camp[0]["open"]["type"] == "campaign"
    job = [i for i in items if i["kind"] == "job"][0]
    assert job["label"] == "Job" and job["title"] == ""                # shown as "Job", not "Job: Job"


# -- business name -----------------------------------------------------------------------------

def test_business_name_not_set_is_not_set_everywhere(db_path):
    gs = call("getstarted")["data"]
    assert gs["business_name"] == "" and not gs["steps"][0]["done"]
    assert call("settings")["data"]["business_name"] == ""
    import crm_messages
    assert crm_messages.get_business_name(db_path) == "us"              # messages still read naturally
    call("getstarted_save", business_name="Sunny Windows", business_type="home_services")
    assert call("settings")["data"]["business_name"] == "Sunny Windows"
    assert call("getstarted")["data"]["steps"][0]["done"]


# -- texting tile ------------------------------------------------------------------------------

def test_texting_tile_uses_the_real_check(db_path, monkeypatch):
    texted_in(db_path)                                                  # a text came in earlier...
    monkeypatch.setattr(crm_bulk, "SENDERS", {"sms": (lambda t, m: "✅", lambda: False)})
    tile = [t for t in call("connections")["data"]["tiles"] if t["key"] == "sms"][0]
    assert tile["status"] == "not_set_up" and "Not working right now" in tile["detail"]
    monkeypatch.setattr(crm_bulk, "SENDERS", {"sms": (lambda t, m: "✅", lambda: True)})
    tile = [t for t in call("connections")["data"]["tiles"] if t["key"] == "sms"][0]
    assert tile["status"] == "connected"


# -- sending one reply -------------------------------------------------------------------------

@pytest.fixture
def senders(monkeypatch):
    sent = []
    monkeypatch.setattr(crm_bulk, "SENDERS", {
        "sms": (lambda to, text: sent.append(("sms", to, text)) or "✅ SMS sent", lambda: True),
        "email": (lambda to, subj, body: sent.append(("email", to, subj, body)) or "✅ Email sent", lambda: True),
    })
    return sent


def test_send_one_needs_yes(db_path, senders):
    assert not call("send_one", customer_id="CUST-0001", body="Hi")["ok"] and senders == []


def test_send_one_text_goes_to_the_customer_on_file(db_path, senders):
    texted_in(db_path)
    out = call("send_one", customer_id="CUST-0001", body="Friday works!", channel="sms", confirm="yes")
    assert out["ok"], out
    assert senders == [("sms", "(602) 555-0101", "Friday works!")]      # address from the record, not the phone
    assert not [i for i in today_items() if i["type"] == "reply"]      # answered


def test_send_one_email_is_logged(db_path, senders):
    out = call("send_one", customer_id="CUST-0002", body="Quote attached {soon}", channel="email",
               subject="Your quote", confirm="yes")
    assert out["ok"], out
    assert senders[0][1] == "mike@example.com" and senders[0][3] == "Quote attached {soon}"   # braces kept as typed
    tl = crm_timeline.get_timeline(db_path, "CUST-0002")["events"]
    assert any(e["title"].startswith("Email to customer: Your quote") for e in tl)


def test_send_one_respects_do_not_contact(db_path, senders):
    crm_db.update_profile(db_path, "CUST-0001", crm_status="Do not contact")
    out = call("send_one", customer_id="CUST-0001", body="Hi", channel="sms", confirm="yes")
    assert not out["ok"] and "Do not contact" in out["error"] and senders == []


def test_send_one_not_set_up(db_path, monkeypatch):
    monkeypatch.setattr(crm_bulk, "SENDERS", {})
    out = call("send_one", customer_id="CUST-0001", body="Hi", channel="sms", confirm="yes")
    assert not out["ok"] and "set it up" in out["error"]


def test_send_one_failure_is_reported(db_path, monkeypatch):
    monkeypatch.setattr(crm_bulk, "SENDERS", {"sms": (lambda to, text: "❌ Twilio said no\nmore", lambda: True)})
    out = call("send_one", customer_id="CUST-0001", body="Hi", channel="sms", confirm="yes")
    assert not out["ok"] and "Twilio said no" in out["error"]


# -- timeline ----------------------------------------------------------------------------------

def test_timeline_reads_plainly(db_path):
    crm_db.add_interaction(db_path, "CUST-0001", "portal", "[T-0002] testing 123", direction="out", body="testing 123")
    crm_db.add_interaction(db_path, "CUST-0001", "note", "Ticket T-0004 opened: " + "long words " * 30)
    ev = {e["title"].split(":")[0]: e for e in crm_timeline.get_timeline(db_path, "CUST-0001")["events"]
          if e["kind"] == "interaction"}
    portal = ev["Web portal to customer"]
    assert portal["detail"] == "" and portal["group"] == "msg"           # no "testing 123 - testing 123"
    note = ev["Note"]
    assert note["title"].endswith("…") and len(note["title"]) < 130 and "long words" in note["detail"]
    assert note["group"] == "note"
    groups = {e["kind"]: e["group"] for e in crm_timeline.get_timeline(db_path, "CUST-0001")["events"]}
    assert groups.get("job") == "money" and groups.get("invoice") == "money"


# -- the page ----------------------------------------------------------------------------------

def _page():
    with open(os.path.join(CRM_DIR, "index.html"), encoding="utf-8") as f:
        return f.read()


def test_wizard_only_opens_from_its_button():
    page = _page()
    # 2026-12-09: the 🧙 opens "How public bids work" on the Public bids tab (crmWizOpen('bids')), the CRM guide elsewhere
    assert 'data-testid="crm-wizard-btn"' in page and "onclick=\"crmWizOpen(" in page
    # crmWizOpen is called from a button only: never on load, boot or a timer.
    calls = [line for line in page.splitlines() if "crmWizOpen(" in line and "function crmWizOpen" not in line]
    assert calls and all("onclick" in line for line in calls)
    for step in ("How the CRM works", "Customers come in", "Their messages land on them", "Today tells you what to do"):
        assert step in page


def test_new_screens_are_in_the_built_page():
    page = _page()
    for needle in ('data-testid="crm-new-customer"', "crmNewCustomer", "crmEditContact", "crmReplyDone",
                   "crmSendOneAsk", "'customer_new'", "'customer_edit'", "'reply_done'", "'send_one'",
                   "it.open.type === 'campaign'", "No reply needed"):
        assert needle in page, needle
    assert "New customers are added in Jobs or the Database tab" not in page
    assert "Name, phone and email stay in Jobs" not in page


def test_built_page_is_up_to_date():
    import build_crm_app
    with open(build_crm_app.OUT, encoding="utf-8") as f:
        assert f.read() == build_crm_app.build(), "run crm\\build_crm_app.py"


def test_sign_in_box_says_token():
    with open(os.path.join(CRM_DIR, "crm_app_shell.html"), encoding="utf-8") as f:
        shell = f.read()
    assert 'placeholder="Your token"' in shell and 'placeholder="Password"' not in shell
