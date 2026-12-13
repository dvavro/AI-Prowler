import datetime
import json

import pytest

import crm_comm_sync
import crm_db
import crm_inbox
import crm_pwa_api
import crm_sales
import crm_signup


def _ago(minutes):
    return (datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(minutes=minutes)).isoformat()


def _msg(db, cid, channel, direction, text, minutes):
    return crm_db.add_interaction(db, cid, channel, text, direction=direction, occurred_at=_ago(minutes))


def _unknown(db, ref, address, text="Hi, how much for windows?", channel="sms", name="", minutes=5):
    item = {"source_ref": ref, "channel": channel, "direction": "in", "name": name, "summary": text,
            "body": text, "occurred_at": _ago(minutes)}
    item["email" if "@" in address else "phone"] = address
    crm_comm_sync._add_unmatched(db, item, "no match")


def test_one_row_per_customer_newest_first(db_path):
    _msg(db_path, "CUST-0001", "sms", "out", "See you Tuesday", 60)
    _msg(db_path, "CUST-0001", "sms", "in", "Can you come earlier?", 10)
    _msg(db_path, "CUST-0002", "email", "out", "Your quote is attached", 30)
    _msg(db_path, "CUST-0002", "note", "internal", "Internal note is not a message", 1)
    out = crm_inbox.inbox(db_path)
    convs = out["conversations"]
    assert [c["customer_id"] for c in convs] == ["CUST-0001", "CUST-0002"]
    maria, mike = convs
    assert maria["needs_reply"] and maria["summary"] == "Can you come earlier?" and maria["channel_label"] == "Text"
    assert maria["recent"] == 2 and maria["name"].startswith("Maria")
    assert not mike["needs_reply"] and mike["channel_label"] == "Email"
    assert out["counts"]["needs_reply"] == 1


def test_needs_reply_filter(db_path):
    _msg(db_path, "CUST-0001", "voicemail", "in", "Please call me back", 5)
    _msg(db_path, "CUST-0002", "sms", "out", "Thanks!", 5)
    convs = crm_inbox.inbox(db_path, only="reply")["conversations"]
    assert [c["customer_id"] for c in convs] == ["CUST-0001"]
    assert convs[0]["channel_label"] == "Voicemail"


def test_unknown_sender_becomes_lead_once(db_path):
    _unknown(db_path, "sms:1", "+16025559999", name="Pat")
    _unknown(db_path, "sms:2", "+16025559999", text="Also gutters?", minutes=3)
    out = crm_inbox.inbox(db_path)
    assert len(out["unknown"]) == 2 and out["counts"]["unknown"] == 2
    first = out["unknown"][-1]["unmatched_id"]
    res = crm_inbox.unknown_to_lead(db_path, first, actor="jamie")
    assert res["new"] is True
    leads = crm_sales.list_leads(db_path, status="")
    assert len(leads) == 1 and leads[0]["phone"] == "+16025559999" and leads[0]["source"] == "text"
    # Both messages from that number are handled; the messages are kept, not deleted.
    assert crm_inbox.inbox(db_path)["unknown"] == []
    rows = crm_comm_sync.list_unmatched(db_path, include_closed=True)
    assert len(rows) == 2 and {r["status"] for r in rows} == {"lead"}
    with pytest.raises(crm_db.CRMError):
        crm_inbox.unknown_to_lead(db_path, first)


def test_unknown_sender_already_a_lead_gets_a_note(db_path):
    crm_sales.add_lead(db_path, name="Sam", email="sam@desertbloom.com", source="website form")
    _unknown(db_path, "email:1", "sam@desertbloom.com", channel="email", text="Following up")
    uid = crm_inbox.inbox(db_path)["unknown"][0]["unmatched_id"]
    res = crm_inbox.unknown_to_lead(db_path, uid)
    assert res["new"] is False and "already a lead" in res["message"]
    assert len(crm_sales.list_leads(db_path, status="")) == 1


def test_connections_tiles(db_path):
    out = crm_inbox.connections(db_path)
    keys = [t["key"] for t in out["tiles"]]
    assert keys == ["email", "sms", "whatsapp", "phone", "portal", "signup", "reviews"]
    assert all(t["status"] == "not_set_up" for t in out["tiles"])
    assert {t["status"] for t in out["later"]} == {"later"}
    _msg(db_path, "CUST-0001", "sms", "in", "hello", 5)
    crm_signup.set_on(db_path, True)
    tiles = {t["key"]: t for t in crm_inbox.connections(db_path)["tiles"]}
    assert tiles["sms"]["status"] == "connected" and "1 message" in tiles["sms"]["detail"]
    assert tiles["signup"]["status"] == "connected"
    assert tiles["email"]["status"] == "not_set_up" and "Business tab" in tiles["email"]["detail"]


def _senders(monkeypatch, sms=True, email=True):
    import crm_bulk
    monkeypatch.setattr(crm_bulk, "SENDERS", {"sms": (lambda *a: "✅", lambda: sms),
                                              "email": (lambda *a: "✅", lambda: email)})


def test_connections_check_the_real_setup(db_path, monkeypatch):
    """2026-12-09 (David, screenshot: Email 'Not set up' although email works): email and WhatsApp are checked like
    texting is - from AI-Prowler's own setup, not from whether a message happened to come in."""
    settings = {"email_intake": False}
    monkeypatch.setattr(crm_inbox, "_desk_setting", lambda k, d=None: settings.get(k, d))
    cfg = {"whatsapp_enabled": False}
    monkeypatch.setattr(crm_inbox, "_sms_config", lambda: cfg)

    _senders(monkeypatch, sms=True, email=True)
    t = {x["key"]: x for x in crm_inbox.connections(db_path)["tiles"]}
    assert t["email"]["status"] == "partial" and "Read our email account for ticket replies" in t["email"]["detail"]
    assert t["sms"]["status"] == "connected"
    assert t["whatsapp"]["status"] == "not_set_up" and "Turn on WhatsApp" in t["whatsapp"]["detail"]

    settings["email_intake"] = True
    cfg["whatsapp_enabled"] = True
    out = crm_inbox.connections(db_path)
    t = {x["key"]: x for x in out["tiles"]}
    assert t["email"]["status"] == "connected" and "reads customer replies" in t["email"]["detail"]
    assert t["whatsapp"]["status"] == "connected"
    assert out["connected"] == 3                                   # email, texting, WhatsApp

    _senders(monkeypatch, sms=False, email=False)                  # this install has neither (e.g. PC vs server)
    t = {x["key"]: x for x in crm_inbox.connections(db_path)["tiles"]}
    assert t["email"]["status"] == "not_set_up" and "Email Configuration" in t["email"]["detail"]
    assert t["sms"]["status"] == "not_set_up" and "server's address" in t["sms"]["detail"]
    assert t["whatsapp"]["status"] == "not_set_up" and "texting (Twilio) first" in t["whatsapp"]["detail"]


def test_partial_tile_shows_half_set_up():
    import os
    page = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "index.html")
    with open(page, encoding="utf-8") as f:
        text = f.read()
    assert "half ? 'Half set up ›' : 'Set up ›'" in text and "t.status === 'partial'" in text


def test_desk_setting_reads_the_tickets_database(db_path, monkeypatch, tmp_path):
    import sqlite3
    p = tmp_path / "tickets.db"
    conn = sqlite3.connect(p)
    conn.execute("CREATE TABLE desk_settings (key TEXT PRIMARY KEY, value TEXT, last_edited_at TEXT, last_edited_by TEXT)")
    conn.execute("INSERT INTO desk_settings VALUES ('email_intake', 'true', 'x', 'x')")
    conn.commit()
    conn.close()
    monkeypatch.setattr(crm_comm_sync, "tickets_db_path", lambda: p)
    assert crm_inbox._desk_setting("email_intake") is True
    assert crm_inbox._desk_setting("missing", "dflt") == "dflt"
    monkeypatch.setattr(crm_comm_sync, "tickets_db_path", lambda: tmp_path / "nope.db")
    assert crm_inbox._desk_setting("email_intake", False) is False


def test_phone_app_actions_work_for_staff(db_path):
    _unknown(db_path, "sms:9", "+16025558888")
    out = json.loads(crm_pwa_api.crm_app("inbox", {}, user="amy", role="staff"))
    assert out["ok"] and len(out["data"]["unknown"]) == 1
    uid = out["data"]["unknown"][0]["unmatched_id"]
    made = json.loads(crm_pwa_api.crm_app("unknown_lead", {"unmatched_id": uid}, user="amy", role="staff"))
    assert made["ok"] and made["data"]["new"]
    conn = json.loads(crm_pwa_api.crm_app("connections", {}, role="staff"))
    assert conn["ok"] and conn["data"]["total"] == 7
