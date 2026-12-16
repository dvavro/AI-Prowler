"""The Bid Scout's bid-alert email reader (crm_bid_mail, 2026-12-12) and the Public bids list filter."""

import datetime
import json
from email.message import EmailMessage

import pytest

import crm_bid_mail
import crm_bid_scout
import crm_bids
import crm_pwa_bids
from compliance import ai, geo

from test_crm_leads_and_bids import _setup_area, day, fake_fetch


def _mail(sender, subject, body, mid, html=False):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = sender, "me@example.com", subject, mid
    m["Date"] = "Fri, 11 Dec 2026 09:00:00 -0500"
    if html:
        m.set_content("see html")
        m.add_alternative(body, subtype="html")
    else:
        m.set_content(body)
    return m.as_bytes()


class FakeIMAP:
    """An inbox that fails the test if anything would change it, except marking read / flagging when opened writable."""
    inbox, log, flags = [], [], {}
    writable = False

    def __init__(self, host, port, timeout=None):
        FakeIMAP.log.append(("connect", host, port))

    def login(self, user, pw):
        FakeIMAP.log.append(("login", user, pw))
        if pw == "wrong":
            raise Exception("AUTHENTICATIONFAILED")

    def select(self, box, readonly=False):
        FakeIMAP.writable = not readonly
        FakeIMAP.log.append(("select", box, readonly))
        return "OK", [str(len(self.inbox)).encode()]

    def search(self, charset, *crit):
        FakeIMAP.log.append(("search",) + crit)
        return "OK", [b" ".join(str(i + 1).encode() for i in range(len(self.inbox)))]

    def fetch(self, num, what):
        assert "PEEK" in what, "every fetch must use BODY.PEEK so nothing is marked read"
        FakeIMAP.log.append(("fetch", num, what))
        raw = self.inbox[int(num) - 1]
        if "HEADER.FIELDS" in what:
            raw = raw.split(b"\n\n", 1)[0].split(b"\r\n\r\n", 1)[0] + b"\r\n\r\n"
        return "OK", [(b"1 (BODY[] {%d}" % len(raw), raw), b")"]

    def store(self, num, op, flag):
        assert FakeIMAP.writable, "store() on a read-only inbox"
        assert op == "+FLAGS" and flag in ("\\Seen", "\\Flagged"), (op, flag)
        FakeIMAP.flags.setdefault(int(num), set()).add(flag)
        return "OK", [b""]

    def copy(self, *a):
        raise AssertionError("copy() would move mail")

    def expunge(self, *a):
        raise AssertionError("expunge() would delete mail")

    def logout(self):
        FakeIMAP.log.append(("logout",))


@pytest.fixture
def db(db_path, monkeypatch, tmp_path):
    monkeypatch.setattr(geo, "FETCH", fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    monkeypatch.setattr(crm_bid_mail, "IMAP_FACTORY", FakeIMAP)
    cfg = tmp_path / "email_config.json"
    import base64
    cfg.write_text(json.dumps({"backend": "outlook+smtp", "username": "office@ai-prowler.example",
                               "smtp_host": "smtp.gmail.com",
                               "_password_b64": base64.b64encode(b"app-pass").decode()}), encoding="utf-8")
    monkeypatch.setattr(crm_bid_mail, "EMAIL_CONFIG", str(cfg))
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "agent.db"))
    FakeIMAP.inbox, FakeIMAP.log, FakeIMAP.flags, FakeIMAP.writable = [], [], {}, False
    return db_path


ROOF = {"bids": [{"title": "Veterans building roof replacement", "external_ref": "RFP 26-P-77",
                  "url": "https://procurement.opengov.com/portal/volusia/projects/77", "due_at": day(20),
                  "site_zip": "32720", "scope": "Tear off and replace the roof"}]}


def test_no_bid_email_means_nothing_is_read_and_today_says_so(db, monkeypatch):
    _setup_area(db)
    assert crm_bid_mail.mailbox_info(db)["from"] == "none"                     # AI-Prowler's own email is never used
    with pytest.raises(crm_bids.CRMError, match="AI-Prowler's own email"):
        crm_bid_mail.set_mailbox(db, user="Office@AI-Prowler.example", password="x")
    src = crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                              read_method="email_alert", status="approved")
    item = next(i for i in crm_bids.today_items(db) if i["type"] == "bid_mailbox")
    assert "Set up your bid email - 1 bid site sends bids by email" == item["title"]
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: pytest.fail("no AI call without a bid email"))
    out = crm_bid_scout.search(db)
    assert FakeIMAP.log == [] and not out["errors"] and "waiting for your bid email" in out["note"]
    assert "Waiting for your bid email" in crm_bids.get_source(db, src["source_id"])["last_error"]
    site = crm_pwa_bids.bid_sites(db)["sites"]["approved"][0]
    assert site["sign_up_with"] == "" and "with your bid email" in site["read_words"]
    crm_bid_mail.set_mailbox(db, user="bids@roofco.example", password="s3cret")
    assert not any(i["type"] == "bid_mailbox" for i in crm_bids.today_items(db))
    assert crm_pwa_bids.bid_sites(db)["sites"]["approved"][0]["sign_up_with"] == "bids@roofco.example"


def test_own_mailbox_password_encrypted_and_clear(db):
    with pytest.raises(crm_bids.CRMError):
        crm_bid_mail.set_mailbox(db, user="bids@roofco.example")              # no password
    mb = crm_bid_mail.set_mailbox(db, user="bids@roofco.example", password="s3cret")
    assert mb["from"] == "own" and mb["host"] == "imap.roofco.example" and mb["has_password"]
    import sqlite3
    con = sqlite3.connect(db)
    stored = con.execute("SELECT value FROM crm_meta WHERE key = 'bid_scout:mail_secret'").fetchone()[0]
    con.close()
    assert "s3cret" not in stored                                               # encrypted, never plain
    assert crm_bid_mail._mailbox(db)["password"] == "s3cret"
    crm_bid_mail.set_mailbox(db, user="bids@roofco.example")                    # blank keeps the saved password
    assert crm_bid_mail._mailbox(db)["password"] == "s3cret"
    assert crm_bid_mail.set_mailbox(db, clear=True)["from"] == "none"


def test_senders_from_site_and_platform(db):
    src = crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                              read_method="email_alert", status="approved")
    s = crm_bid_mail.alert_senders(db, src)
    assert "opengov.com" in s and "procurenow.com" in s
    crm_bid_mail.set_alert_senders(db, src["source_id"], "volusia.org, purchasing@city.example")
    s = crm_bid_mail.alert_senders(db, src)
    assert crm_bid_mail._matches("noreply@notifications.opengov.com", s)
    assert crm_bid_mail._matches("bids@volusia.org", s)
    assert crm_bid_mail._matches("purchasing@city.example", s)
    assert not crm_bid_mail._matches("other@city.example", s)
    assert not crm_bid_mail._matches("deals@shop.example", s)


def test_scout_reads_alerts_read_only_and_once(db, monkeypatch):
    _setup_area(db)
    crm_bids.save_settings(db, trades="roofing")
    src = crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                              read_method="email_alert", status="approved")
    crm_bid_mail.set_mailbox(db, user="bids@roofco.example", password="s3cret", after="leave")
    FakeIMAP.inbox = [
        _mail("Sale <deals@shop.example>", "50% off", "Not a bid", "<m1@x>"),
        _mail("OpenGov <noreply@opengov.com>", "New project: Veterans building roof replacement",
              '<html><body><p>Volusia County posted <a href="https://procurement.opengov.com/portal/volusia/projects/77">'
              'RFP 26-P-77 Veterans building roof replacement</a></p></body></html>', "<m2@x>", html=True),
    ]
    prompts = []

    def fake_ask(system, user, where):
        prompts.append(user)
        return json.dumps(ROOF), {"input": 10, "output": 5}, "m"
    monkeypatch.setattr(ai, "ASK", fake_ask)
    out = crm_bid_scout.search(db)
    assert out["bids_new"] == 1 and not out["errors"], out
    assert len(prompts) == 1 and "projects/77" in prompts[0]                   # only the OpenGov alert, link kept
    full = [x for x in FakeIMAP.log if x[0] == "fetch" and "HEADER" not in x[2]]
    assert len(full) == 1                                                       # the sale email was never opened
    b = crm_bids.list_bids(db)[0]
    assert b["title"] == "Veterans building roof replacement" and b["area_status"] == "inside"
    s = crm_bids.get_source(db, src["source_id"])
    assert s["last_checked_at"] and not s["last_error"]
    out2 = crm_bid_scout.search(db)                                             # the same alert is not read twice
    assert out2["bids_found"] == 0 and len(prompts) == 1
    assert FakeIMAP.flags == {} and all(x[2] is True for x in FakeIMAP.log if x[0] == "select")   # "leave": untouched
    assert ("login", "bids@roofco.example", "s3cret") in FakeIMAP.log


def _two_alerts():
    FakeIMAP.inbox = [
        _mail("OpenGov <noreply@opengov.com>", "New project: Veterans building roof replacement",
              "RFP 26-P-77 Veterans building roof replacement, DeLand", "<r1@x>"),
        _mail("OpenGov <noreply@opengov.com>", "New project: Canal dredging", "ITB 26-B-12 maintenance dredging of canals",
              "<d1@x>"),
    ]


@pytest.mark.parametrize("mode, flags", [("read", {1: {"\\Seen"}, 2: {"\\Seen"}}),
                                         ("others", {1: {"\\Flagged"}, 2: {"\\Seen"}}),
                                         ("leave", {})])
def test_bid_mailbox_after_reading_and_trade_check(db, monkeypatch, mode, flags):
    _setup_area(db)
    crm_bids.save_settings(db, trades="roofing")
    crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                        read_method="email_alert", status="approved")
    crm_bid_mail.set_mailbox(db, user="bids@roofco.example", password="s3cret", after=mode)
    _two_alerts()
    prompts = []
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: prompts.append(u) or (json.dumps(ROOF), {"input": 10, "output": 5}, "m"))
    out = crm_bid_scout.search(db)
    assert len(prompts) == 1 and "roof" in prompts[0].lower()                  # dredging skipped the AI
    assert out["bids_new"] == 1 and "1 with nothing for your trades" in out["note"]
    assert FakeIMAP.flags == flags
    assert all(x[2] is (mode == "leave") for x in FakeIMAP.log if x[0] == "select")
    assert all("PEEK" in x[2] for x in FakeIMAP.log if x[0] == "fetch")


def test_alert_the_ai_could_not_read_stays_unread(db, monkeypatch):
    _setup_area(db)
    crm_bids.save_settings(db, trades="roofing")
    crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                        read_method="email_alert", status="approved")
    crm_bid_mail.set_mailbox(db, user="bids@roofco.example", password="s3cret", after="read")
    _two_alerts()

    def boom(s, u, w):
        raise RuntimeError("model overloaded")
    monkeypatch.setattr(ai, "ASK", boom)
    out = crm_bid_scout.search(db)
    assert FakeIMAP.flags == {2: {"\\Seen"}}                                  # roof alert left for next run
    assert any("model overloaded" in e or "overloaded" in e for e in out["errors"]) or out["errors"]
    with pytest.raises(crm_bids.CRMError):
        crm_bid_mail.set_mailbox(db, user="bids@roofco.example", after="delete")


def test_mailbox_sign_in_failure_is_reported(db, monkeypatch):
    _setup_area(db)
    src = crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                              read_method="email_alert", status="approved")
    crm_bid_mail.set_mailbox(db, user="bids@roofco.example", password="wrong")
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: (json.dumps({"bids": []}), {"input": 1, "output": 1}, "m"))
    out = crm_bid_scout.search(db)
    assert any("refused the sign-in" in e for e in out["errors"])
    assert "refused the sign-in" in crm_bids.get_source(db, src["source_id"])["last_error"]
    assert "wrong" not in json.dumps(out)                                       # the password is never shown


def test_public_bids_list_follows_settings(db):
    _setup_area(db)
    crm_bids.save_settings(db, no_site="skip")
    src = crm_bids.add_source(db, "VendorLink", "https://www.myvendorlink.com/", status="approved")
    crm_bids.save_bid(db, src["source_id"], {"title": "E-Rate cabling", "external_ref": "E-1", "due_at": day(10)})
    crm_bids.save_bid(db, src["source_id"], {"title": "Ocean Center window cleaning", "external_ref": "W-1",
                                             "due_at": day(10), "site_zip": "32720", "scope": "window cleaning"})
    crm_bids.save_bid(db, src["source_id"], {"title": "Orlando window cleaning", "external_ref": "W-2",
                                             "due_at": day(10), "site_zip": "32801", "scope": "window cleaning"})
    open_ = crm_pwa_bids.bids(db)
    assert [b["title"] for b in open_["bids"]] == ["Ocean Center window cleaning"] and open_["hidden"] == 2
    assert len(crm_pwa_bids.bids(db, status="all")["bids"]) == 3                # All still shows everything
    sc = crm_pwa_bids.bid_scout(db)["scout"]
    assert sc["mailbox"]["from"] == "none" and sc["email_sites"] == 0


def test_bids_label_on_a_plus_address(db, monkeypatch):
    """David 2026-12-12: sign up with aiprowlerllc+bids@gmail.com, a Gmail filter puts the alerts in label "Bids"
    (Skip the Inbox) - the Bid Scout reads that label, and in a bids-only label even an unknown sender counts."""
    _setup_area(db)
    crm_bids.save_settings(db, trades="roofing")
    crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                        read_method="email_alert", status="approved")
    with pytest.raises(crm_bids.CRMError):
        crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", password="abcd efgh ijkl mnop", folder='Bi"ds')
    mb = crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", password="abcd efgh ijkl mnop", folder="Bids")
    assert mb["folder"] == "Bids" and mb["signup"] == "aiprowlerllc+bids@gmail.com"   # the +bids sign-up address
    assert crm_pwa_bids.bid_sites(db)["sites"]["approved"][0]["sign_up_with"] == "aiprowlerllc+bids@gmail.com"
    assert crm_bid_mail.signup_address("bids@roofco.example", "Bids") == "bids@roofco.example"  # not Gmail: as is
    with pytest.raises(crm_bids.CRMError):
        crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", signup="me@other.example")
    FakeIMAP.inbox = [_mail("County Bids <news@public.govdelivery.com>", "New bid: City Hall roof replacement",
                            "ITB 27-01 City Hall roof replacement, DeLand", "<g1@x>")]
    prompts = []
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: prompts.append(u) or (json.dumps(ROOF), {"input": 10, "output": 5}, "m"))
    out = crm_bid_scout.search(db)
    assert ("select", '"Bids"', False) in FakeIMAP.log                          # the label, not the inbox
    assert len(prompts) == 1 and out["bids_new"] == 1 and FakeIMAP.flags == {1: {"\\Seen"}}
    assert crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", folder="inbox")["folder"] == "INBOX"


def test_signup_tracking_renewals_and_today(db):
    """David 2026-12-12: mark that you signed up for a site's bid alerts; some lists end after 90 days."""
    import sqlite3
    _setup_area(db)
    src = crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                              read_method="email_alert", status="approved")
    sid = src["source_id"]
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", password="abcd efgh ijkl mnop", folder="Bids")
    assert crm_bid_mail.signup_info(db, src)["status"] == "not_signed"
    item = next(i for i in crm_bids.today_items(db) if i["type"] == "bid_signup")
    assert item["title"] == "Sign up for bid alerts on 1 bid site" and item["id"] == 0
    out = crm_pwa_bids.bid_site_signup(db, source_id=sid, days="90")
    assert "renew by" in out["message"] and out["site"]["signup"]["status"] == "active"
    assert not any(i["type"] == "bid_signup" for i in crm_bids.today_items(db))

    def age(days_ago):
        con = sqlite3.connect(db)
        at = (datetime.date.today() - datetime.timedelta(days=days_ago)).isoformat()
        con.execute("UPDATE crm_meta SET value = ? WHERE key = ?", (json.dumps({"at": at, "days": 90}),
                                                                     f"bid_alert_signup:{sid}"))
        con.commit()
        con.close()
    age(80)                                                                     # 10 days left
    si = crm_bid_mail.signup_info(db, src)
    assert si["status"] == "renew_soon" and si["quiet"]                         # and no alert in 80 days
    t = next(i for i in crm_bids.today_items(db) if i["type"] == "bid_signup")
    assert t["id"] == sid and "Renew your bid alert sign-up on Volusia" in t["title"] and not t["overdue"]
    age(95)
    assert crm_bid_mail.signup_info(db, src)["status"] == "ended"
    assert next(i for i in crm_bids.today_items(db) if i["type"] == "bid_signup")["overdue"]
    crm_pwa_bids.bid_site_signup(db, source_id=sid)                             # Renewed: today, same 90 days
    si = crm_bid_mail.signup_info(db, src)
    assert si["status"] == "active" and si["days"] == 90 and si["signed_at"] == datetime.date.today().isoformat()
    crm_pwa_bids.bid_site_signup(db, source_id=sid, signed="false")
    assert crm_bid_mail.signup_info(db, src)["status"] == "not_signed"
