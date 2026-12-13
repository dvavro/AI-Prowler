"""Sending a group message from the CRM (2026-12-08, David): the Send button
(crm_app campaign_send) and crm_campaign(send_now=True) send ready drafts
through AI Prowler's own send_sms / send_email. Tests use fake senders, so
nothing really goes out."""
import json

import pytest

import crm_bulk
import crm_db
import crm_marketing_tools
import crm_pwa_api as api


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


class FakeSenders:
    def __init__(self, sms_ok=True, email_ok=True, sms_ready=True, email_ready=True, fail_to=()):
        self.sent = []
        self.fail_to = set(fail_to)
        self.sms_ok, self.email_ok = sms_ok, email_ok
        self.table = {
            "sms": (self.sms, lambda: sms_ready),
            "email": (self.email, lambda: email_ready),
        }

    def sms(self, to, text):
        if not self.sms_ok or to in self.fail_to:
            return "❌ Twilio said no\nmore detail"
        self.sent.append(("sms", to, text))
        return "✅ SMS sent via Twilio"

    def email(self, to, subject, body):
        if not self.email_ok or to in self.fail_to:
            return "❌ SMTP login failed"
        self.sent.append(("email", to, subject, body))
        return "✅ Email sent to " + to


@pytest.fixture
def fake(monkeypatch):
    f = FakeSenders()
    monkeypatch.setattr(crm_bulk, "SENDERS", dict(f.table))
    return f


def _campaign(**kw):
    r = call("campaign_create", name="Holiday thanks", preset="everyone", template="thank_you", make_drafts=True, **kw)
    assert r["ok"], r
    return r["data"]["campaign_id"]


def test_send_needs_confirm(db_path, fake):
    cid = _campaign()
    out = call("campaign_send", campaign_id=cid)
    assert not out["ok"] and fake.sent == []


def test_send_all_marks_sent_and_logs(db_path, fake):
    cid = _campaign()
    out = call("campaign_send", campaign_id=cid, confirm="yes")
    assert out["ok"], out
    assert out["data"]["sent"] == 2 and out["data"]["left"] == 0 and len(fake.sent) == 2
    assert all("STOP" in s[-1] for s in fake.sent)                      # opt-out line went out
    c = call("campaign", campaign_id=cid)["data"]
    assert c["campaign"]["sent"] == 2 and c["can_send"] == {"sms": True, "email": True}
    # nothing left: sending again says so and sends nothing more
    again = call("campaign_send", campaign_id=cid, confirm="yes")
    assert not again["ok"] and "no messages ready" in again["error"] and len(fake.sent) == 2


def test_opt_out_after_drafting_is_skipped(db_path, fake):
    cid = _campaign()
    crm_db.update_profile(db_path, "CUST-0002", crm_status="Do not contact")   # changed mind after drafts were made
    out = call("campaign_send", campaign_id=cid, confirm="yes")["data"]
    assert out["sent"] == 1 and all("602" not in s[1] or "0202" not in s[1] for s in fake.sent)
    who = [s[1] for s in fake.sent]
    assert not any("0202" in w or "mike@" in w for w in who)


def test_failures_stay_ready_and_are_reported(db_path, monkeypatch):
    f = FakeSenders(sms_ok=False, email_ok=False)
    monkeypatch.setattr(crm_bulk, "SENDERS", dict(f.table))
    cid = _campaign()
    out = call("campaign_send", campaign_id=cid, confirm="yes")["data"]
    assert out["sent"] == 0 and out["failed"] == 2 and out["left"] == 2
    assert out["errors"] and "Twilio said no" in out["errors"][0] or "SMTP" in out["errors"][0]
    assert "\n" not in out["errors"][0]


def test_stops_a_channel_after_failures_in_a_row(db_path, monkeypatch):
    f = FakeSenders(sms_ok=False, email_ok=False)
    monkeypatch.setattr(crm_bulk, "SENDERS", dict(f.table))
    monkeypatch.setattr(crm_bulk, "STOP_AFTER_FAILS", 1)
    cid = _campaign()
    out = crm_bulk.send_ready(db_path, cid)
    assert out["failed"] <= 2 and "Stopped" in out["message"]


def test_not_set_up_says_so(db_path, monkeypatch):
    f = FakeSenders(sms_ready=False, email_ready=False)
    monkeypatch.setattr(crm_bulk, "SENDERS", dict(f.table))
    cid = _campaign()
    out = call("campaign_send", campaign_id=cid, confirm="yes")
    assert not out["ok"] and "not set up" in out["error"] and f.sent == []
    assert call("campaign", campaign_id=cid)["data"]["can_send"] == {"sms": False, "email": False}


def test_no_senders_at_all(db_path, monkeypatch):
    """The CRM on its own (tests, or AI Prowler without texting/email): nothing can send."""
    monkeypatch.setattr(crm_bulk, "SENDERS", {})
    cid = _campaign()
    assert crm_bulk.can_send() == {"sms": False, "email": False}
    assert not call("campaign_send", campaign_id=cid, confirm="yes")["ok"]


def test_batches(db_path, fake, monkeypatch):
    monkeypatch.setattr(crm_bulk, "BATCH", 1)
    cid = _campaign()
    first = crm_bulk.send_ready(db_path, cid, limit=crm_bulk.BATCH)
    assert first["sent"] == 1 and first["left"] == 1 and "Send again" in first["message"]
    second = crm_bulk.send_ready(db_path, cid, limit=crm_bulk.BATCH)
    assert second["sent"] == 1 and second["left"] == 0


def test_staff_cannot_send(db_path, fake):
    cid = _campaign()
    out = call("campaign_send", role="staff", campaign_id=cid, confirm="yes")
    assert not out["ok"] and fake.sent == []


def test_claude_tool_send_now(db_path, fake):
    cid = _campaign()
    out = crm_marketing_tools.crm_campaign(campaign_id=cid, send_now=True)
    assert "Sent 2 messages" in out and len(fake.sent) == 2


def test_register_hands_in_senders(monkeypatch):
    import crm_mcp_tools
    monkeypatch.setattr(crm_bulk, "SENDERS", {})

    class M:
        def tool(self):
            return lambda f: f
    f = FakeSenders()
    crm_mcp_tools.register(M(), senders=f.table)
    assert crm_bulk.can_send() == {"sms": True, "email": True}
