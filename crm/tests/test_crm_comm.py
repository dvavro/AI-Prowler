import datetime
import json
import os
import sqlite3
from pathlib import Path

import pytest

import crm_comm_sync as sync
import crm_db
import crm_messages as msgs
import crm_mcp_tools as tools
import crm_service as svc
import crm_timeline

TICKETS_SQL = """
CREATE TABLE tickets (row_id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id TEXT UNIQUE, title TEXT NOT NULL,
    description TEXT NOT NULL DEFAULT '', contact_id TEXT, customer_id TEXT, filed_by TEXT NOT NULL,
    created_at TEXT NOT NULL);
CREATE TABLE ticket_messages (message_id INTEGER PRIMARY KEY AUTOINCREMENT, ticket_id TEXT NOT NULL,
    at TEXT NOT NULL, author TEXT NOT NULL, author_kind TEXT NOT NULL, visibility TEXT NOT NULL,
    channel TEXT NOT NULL DEFAULT 'pwa', body TEXT NOT NULL);
CREATE TABLE customer_contacts (contact_id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '', phone TEXT,
    email TEXT, linked_customer_id TEXT);
CREATE TABLE voice_calls (call_sid TEXT PRIMARY KEY, kind TEXT NOT NULL DEFAULT 'call',
    from_number TEXT NOT NULL DEFAULT '', started_at TEXT NOT NULL, duration_s INTEGER,
    outcome TEXT NOT NULL DEFAULT '', summary TEXT NOT NULL DEFAULT '', topic TEXT NOT NULL DEFAULT '',
    urgent INTEGER NOT NULL DEFAULT 0);
CREATE TABLE voice_turns (turn_id INTEGER PRIMARY KEY AUTOINCREMENT, call_sid TEXT NOT NULL,
    at TEXT NOT NULL, who TEXT NOT NULL, text TEXT NOT NULL);
"""


def _state():
    return Path(os.environ["AIPROWLER_TEST_STATE_DIR"])


def write_inbox(messages):
    (_state() / "sms_inbox.json").write_text(json.dumps({"messages": messages}), encoding="utf-8")


def write_threads(threads):
    (_state() / "sms_threads.json").write_text(json.dumps(threads), encoding="utf-8")


def tickets_db():
    folder = _state() / "tickets_database"
    folder.mkdir(exist_ok=True)
    path = folder / "ai_prowler_tickets.db"
    conn = sqlite3.connect(path)
    conn.executescript(TICKETS_SQL)
    return conn


def sms(id_, frm, body, ts="2026-12-05T16:00:00+00:00", provider="twilio"):
    return {"id": id_, "provider": provider, "from": frm, "to": "+16025550000", "body": body,
            "timestamp": ts, "direction": "inbound", "contact_name": ""}


def kinds_on(db_path, cid):
    return [e for e in crm_timeline.get_timeline(db_path, cid, kinds=["interaction"])["events"]]


def test_no_sources_is_fine(db_path):
    assert sync.sync_messages(db_path) == {"logged": 0, "unmatched": 0, "relinked": 0, "errors": 0}


def test_sms_inbound_outbound_and_whatsapp(db_path):
    write_inbox([sms("SM1", "+16025550101", "Are you still coming today?"),
                 sms("WA1", "+16025550202", "Gate code is 4455", provider="whatsapp")])
    write_threads({"6025550101": {"thread_id": "6025550101", "messages": [
        {"id": "OUT1", "direction": "outbound", "body": "Yes, 2pm", "timestamp": "2026-12-05T16:05:00+00:00",
         "sent_by": "jamie", "provider": "twilio"}]}})
    r = sync.sync_messages(db_path)
    assert r["logged"] == 3 and r["unmatched"] == 0
    maria = kinds_on(db_path, "CUST-0001")
    # 2026-12-08: plain words on the timeline (was "SMS to customer", "WHATSAPP ...").
    assert [e["title"].split(":")[0] for e in maria] == ["Text to customer", "Text from customer"]
    assert "WhatsApp from customer" in kinds_on(db_path, "CUST-0002")[0]["title"]
    assert crm_db.get_profile(db_path, "CUST-0001")["crm"]["last_contact_at"].startswith("2026-12-05T16:05")
    assert sync.sync_messages(db_path)["logged"] == 0          # running again adds nothing


def test_unknown_sender_goes_to_unmatched_then_links(db_path):
    write_inbox([sms("SM9", "+14805559999", "Do you do pressure washing?"),
                 sms("SM10", "+14805559999", "Hello?", ts="2026-12-05T17:00:00+00:00")])
    r = sync.sync_messages(db_path)
    assert r["unmatched"] == 2
    rows = sync.list_unmatched(db_path)
    assert len(rows) == 2 and rows[0]["address"] == "+14805559999"
    assert sync.link_unmatched(db_path, rows[0]["unmatched_id"], "CUST-0002") == 2
    assert sync.list_unmatched(db_path) == []
    assert len(kinds_on(db_path, "CUST-0002")) == 2
    with pytest.raises(crm_db.CRMError):
        sync.link_unmatched(db_path, rows[0]["unmatched_id"], "CUST-0002")


def test_unmatched_relinks_when_contact_added(db_path):
    write_inbox([sms("SM20", "+14805551234", "Tenant here, sink leaking")])
    sync.sync_messages(db_path)
    assert sync.count_open_unmatched(db_path) == 1
    crm_db.add_contact(db_path, "CUST-0002", "Tenant", phone="480-555-1234")
    assert sync.sync_messages(db_path)["relinked"] == 1
    assert sync.count_open_unmatched(db_path) == 0


def test_shared_phone_is_ambiguous(db_path):
    crm_db.add_contact(db_path, "CUST-0002", "Maria at Lee", phone="602-555-0101")
    write_inbox([sms("SM30", "+16025550101", "Which account is this?")])
    sync.sync_messages(db_path)
    row = sync.list_unmatched(db_path)[0]
    assert "several customers" in row["reason"]


def test_ignore_unmatched(db_path):
    write_inbox([sms("SM40", "+18005550000", "WIN A PRIZE")])
    sync.sync_messages(db_path)
    rid = sync.list_unmatched(db_path)[0]["unmatched_id"]
    sync.ignore_unmatched(db_path, rid)
    assert sync.list_unmatched(db_path) == []
    assert sync.list_unmatched(db_path, include_closed=True)[0]["status"] == "ignored"


def test_tickets_emails_and_calls(db_path):
    conn = tickets_db()
    conn.execute("INSERT INTO customer_contacts VALUES ('C1','Mike','6025550202','mike@example.com',NULL)")
    conn.execute("INSERT INTO customer_contacts VALUES ('C2','Maria','','','CUST-0001')")
    conn.execute("INSERT INTO tickets (ticket_id,title,contact_id,customer_id,filed_by,created_at) "
                 "VALUES ('T-1','Window streaks','C1',NULL,'portal','2026-12-04T10:00:00+00:00')")
    conn.execute("INSERT INTO tickets (ticket_id,title,contact_id,customer_id,filed_by,created_at) "
                 "VALUES ('T-2','Billing question','C2',NULL,'email','2026-12-04T11:00:00+00:00')")
    conn.execute("INSERT INTO ticket_messages (ticket_id,at,author,author_kind,visibility,channel,body) "
                 "VALUES ('T-1','2026-12-04T10:05:00+00:00','Mike','customer','public','email','Photos attached')")
    conn.execute("INSERT INTO ticket_messages (ticket_id,at,author,author_kind,visibility,channel,body) "
                 "VALUES ('T-1','2026-12-04T10:30:00+00:00','jamie','staff','internal','pwa','Secret note')")
    conn.execute("INSERT INTO ticket_messages (ticket_id,at,author,author_kind,visibility,channel,body) "
                 "VALUES ('T-2','2026-12-04T11:10:00+00:00','jamie','staff','public','pwa','We fixed the invoice')")
    conn.execute("INSERT INTO voice_calls (call_sid,kind,from_number,started_at,duration_s,summary,urgent) "
                 "VALUES ('CA1','voicemail','+16025550101','2026-12-03T09:00:00+00:00',45,'Wants a quote for gutters',1)")
    conn.execute("INSERT INTO voice_turns (call_sid,at,who,text) VALUES ('CA1','x','caller','Hi, it is Maria')")
    conn.commit()
    conn.close()
    r = sync.sync_messages(db_path)
    assert r["logged"] == 5 and r["unmatched"] == 0      # 2 tickets + 2 public messages + 1 voicemail
    mike = [e["title"] for e in kinds_on(db_path, "CUST-0002")]
    assert any("Ticket T-1 opened" in t for t in mike) and any("Email from customer" in t for t in mike)
    assert not any("Secret note" in t for t in mike)
    maria = crm_timeline.get_timeline(db_path, "CUST-0001", kinds=["interaction"])["events"]
    vm = [e for e in maria if e["title"].startswith("Voicemail")][0]
    assert "gutters" in vm["title"] and "URGENT" in vm["title"] and "Hi, it is Maria" in vm["detail"]
    assert any("Web portal to customer" in e["title"] for e in maria)


def test_templates_and_drafts(db_path):
    names = [t["name"] for t in msgs.list_templates(db_path)]
    assert "satisfaction_check" in names and "running_late" in names
    msgs.set_business_name(db_path, "Sparkle Windows")
    d = msgs.draft_message(db_path, "CUST-0001", template="running_late")
    assert d["channel"] == "sms" and d["to"] == "(602) 555-0101" and "Hi Maria" in d["body"]
    assert "Sparkle Windows" in d["body"] and d["can_send"]
    d = msgs.draft_message(db_path, "CUST-0001", text="Hi {first_name}, see you {day}", channel="email",
                           extra={"day": "Friday"})
    assert d["to"] == "maria@example.com" and d["body"] == "Hi Maria, see you Friday"
    d = msgs.draft_message(db_path, "CUST-0001", text="Hi {first_name} {oops}")
    assert not d["can_send"] and "{oops}" in d["blocked_reason"]
    msgs.save_template(db_path, "Gate Code", "Hi {first_name}, what is your gate code?", channel="sms")
    assert "gate_code" in [t["name"] for t in msgs.list_templates(db_path)]
    with pytest.raises(crm_db.CRMError):
        msgs.draft_message(db_path, "CUST-0001", template="nope")


def test_do_not_contact_and_no_email(db_path):
    d = msgs.draft_message(db_path, "CUST-0003", text="hi", channel="email")
    assert not d["can_send"] and "no email" in d["blocked_reason"]
    crm_db.update_profile(db_path, "CUST-0001", crm_status="Do not contact")
    assert "Do not contact" in msgs.draft_message(db_path, "CUST-0001", text="hi")["blocked_reason"]


def test_satisfaction_check_and_reply(db_path):
    r = svc.create_request(db_path, "CUST-0001", "Streaky windows")
    with pytest.raises(crm_db.CRMError):
        msgs.satisfaction_check(db_path, r["request_id"])
    svc.update_request(db_path, r["request_id"], status="Resolved")
    d = msgs.satisfaction_check(db_path, r["request_id"])
    assert "Streaky windows" in d["body"] and "1 (poor) to 5 (great)" in d["body"]
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    write_inbox([sms("SM50", "+16025550101", " 2 ", ts=now)])
    tools._sync(db_path)
    got = svc.get_request(db_path, r["request_id"])
    assert got["satisfaction_score"] == 2
    t = svc.today(db_path)
    assert any(f["kind"] == "low_rating" for f in t["followups_due_today"] + t["overdue_followups"])


def test_rating_ignored_when_not_a_rating(db_path):
    r = svc.create_request(db_path, "CUST-0001", "x")
    svc.update_request(db_path, r["request_id"], status="Resolved")
    item = {"direction": "in", "channel": "sms", "body": "5 more windows need cleaning"}
    assert msgs.handle_possible_rating(db_path, "CUST-0001", item) is None
    item = {"direction": "in", "channel": "sms", "body": "5 stars!"}
    assert msgs.handle_possible_rating(db_path, "CUST-0001", item) == r["request_id"]


def test_phase3_tools(db_path):
    write_inbox([sms("SM60", "+14805550000", "Who is this?"), sms("SM61", "+16025550101", "Thanks!")])
    assert "Logged 1 new message" in tools.crm_sync_messages()
    assert "1 message(s) from unknown senders" in tools.crm_today()
    inbox = tools.crm_unmatched_inbox()
    assert "Who is this?" in inbox
    uid = sync.list_unmatched(db_path)[0]["unmatched_id"]
    assert tools.crm_resolve_unmatched(uid) .startswith("Give a customer_id")
    assert "Linked 1 message" in tools.crm_resolve_unmatched(uid, customer_id="CUST-0002")
    assert "Thanks!" in tools.crm_get_customer_timeline("CUST-0001")
    out = tools.crm_draft_message("CUST-0001", template="thank_you")
    assert "Draft SMS to (602) 555-0101" in out and "send_sms" in out
    assert "Saved template" in tools.crm_message_templates(save_name="promo", body="Hi {first_name}!",
                                                            business_name="Sparkle")
    assert "promo" in tools.crm_message_templates() and "Sparkle" in tools.crm_message_templates()
    assert tools.crm_satisfaction_check(999).startswith("Could not do that")
