"""The bid email read through Outlook on this PC (2026-12-13, David: "I am using Outlook that has that email added,
can you use Outlook which does not need a Google password ... support both the app password and Outlook ... a test of
that and automatic detection"). A fake classic Outlook stands in for OUTLOOK.EXE; nothing reaches a real mailbox."""

import datetime
import json

import pytest

import crm_bid_mail
import crm_bid_scout
import crm_bids
import crm_pwa_api as api
from compliance import ai, geo

from test_crm_bid_mail import ROOF, FakeIMAP
from test_crm_leads_and_bids import _setup_area, fake_fetch

NOW = datetime.datetime.now()
HTML = ('<html><body><p>Volusia County posted <a href="https://procurement.opengov.com/portal/volusia/projects/77">'
        'RFP 26-P-77 Veterans building roof replacement</a></p></body></html>')


class Item:
    Class = 43

    def __init__(self, sender, subject, html, days_ago=0, mid=None):
        self.SenderEmailAddress, self.SenderEmailType, self.Subject = sender, "SMTP", subject
        self.HTMLBody, self.Body = html, ""
        self.ReceivedTime = NOW - datetime.timedelta(days=days_ago)
        self.EntryID, self.UnRead, self.flagged, self.saved = f"E-{subject}", True, False, 0
        self.PropertyAccessor = type("PA", (), {"GetProperty": lambda _s, p, m=mid: m or f"<{subject}@x>"})()

    def MarkAsTask(self, n):
        assert n == 4
        self.flagged = True

    def Save(self):
        self.saved += 1

    def Move(self, *a):
        raise AssertionError("Move() would move mail")

    def Delete(self):
        raise AssertionError("Delete() would delete mail")


class Items(list):
    def Sort(self, key, desc):
        assert key == "[ReceivedTime]"
        self.sort(key=lambda i: i.ReceivedTime, reverse=desc)


class Folder:
    def __init__(self, name, items=(), subs=()):
        self.Name, self._items, self.Folders = name, Items(items), list(subs)

    @property
    def Items(self):
        return self._items


class Store:
    def __init__(self, inbox, root):
        self.inbox, self.root = inbox, root

    def GetDefaultFolder(self, n):
        assert n == 6
        return self.inbox

    def GetRootFolder(self):
        return self.root


class Account:
    def __init__(self, addr, store):
        self.SmtpAddress, self.DeliveryStore = addr, store


class App:
    launched = []

    def __init__(self, accounts):
        self.ns = type("NS", (), {"Accounts": accounts})()

    def GetNamespace(self, n):
        assert n == "MAPI"
        return self.ns


def outlook(monkeypatch, items=(), label_items=None, addr="aiprowlerllc@gmail.com", running=True):
    inbox = Folder("Inbox", items)
    bids = Folder("bids", label_items or [])
    root = Folder("aiprowlerllc@gmail.com", subs=[inbox, Folder("[Gmail]", subs=[Folder("All Mail")]), bids])
    app = App([Account(addr, Store(inbox, root)), Account("david@other.example", Store(Folder("Inbox"), Folder("r")))])
    calls = []

    def factory(launch):
        calls.append(launch)
        return app if (running or launch) else None
    monkeypatch.setattr(crm_bid_mail, "OUTLOOK_APP", factory)
    monkeypatch.setattr(crm_bid_mail, "_classic_outlook_installed", lambda: True)
    return {"inbox": inbox, "bids": bids, "calls": calls}


@pytest.fixture
def db(db_path, monkeypatch, tmp_path):
    monkeypatch.setattr(geo, "FETCH", fake_fetch)
    monkeypatch.setattr(geo, "hud_key", lambda: "")
    monkeypatch.setattr(crm_bid_mail, "IMAP_FACTORY", lambda *a, **k: pytest.fail("no IMAP when Outlook reads it"))
    cfg = tmp_path / "email_config.json"
    cfg.write_text(json.dumps({"backend": "outlook", "username": "office@ai-prowler.example"}), encoding="utf-8")
    monkeypatch.setattr(crm_bid_mail, "EMAIL_CONFIG", str(cfg))
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "agent.db"))
    _setup_area(db_path)
    crm_bids.save_settings(db_path, trades="roofing")
    crm_bids.add_source(db_path, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                        read_method="email_alert", status="approved")
    return db_path


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


def test_outlook_needs_no_password_and_reads_the_label(db, monkeypatch):
    roof = Item("noreply@opengov.com", "New project: Veterans building roof replacement", HTML)
    old = Item("deals@shop.example", "Old sale", "<p>roof sale</p>", days_ago=30)            # older than 14 days
    dredge = Item("noreply@opengov.com", "New project: Canal dredging", "<p>ITB 26-B-12 maintenance dredging</p>")
    outlook(monkeypatch, label_items=[roof, old, dredge])
    mb = crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", via="outlook", folder="bids", after="others")
    assert mb["via"] == "outlook" and not mb["has_password"]
    prompts = []
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: prompts.append(u) or (json.dumps(ROOF), {"input": 10, "output": 5}, "m"))
    out = crm_bid_scout.search(db)
    assert out["bids_new"] == 1 and not out["errors"], out
    assert len(prompts) == 1 and "projects/77" in prompts[0]                    # links kept; dredging skipped the AI
    assert roof.flagged and roof.UnRead                                          # "others": the bid for you is flagged
    assert not dredge.UnRead and not dredge.flagged                              # the rest marked read
    assert old.UnRead and not old.saved                                          # too old: never touched
    assert crm_bid_scout.search(db)["bids_found"] == 0 and len(prompts) == 1    # never read twice


def test_outlook_leave_mode_changes_nothing_and_inbox(db, monkeypatch):
    ol = outlook(monkeypatch, items=[Item("noreply@opengov.com", "New project: Veterans building roof replacement", HTML)])
    crm_bid_mail.set_mailbox(db, user="AIProwlerLLC@gmail.com", via="outlook", after="leave")
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: (json.dumps(ROOF), {"input": 10, "output": 5}, "m"))
    assert crm_bid_scout.search(db)["bids_new"] == 1
    it = ol["inbox"].Items[0]
    assert it.UnRead and not it.flagged and it.saved == 0


def test_outlook_problems_are_plain(db, monkeypatch):
    outlook(monkeypatch, addr="someone@else.example")
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", via="outlook")
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: pytest.fail("no AI call"))
    out = crm_bid_scout.search(db)
    assert any("Outlook on this PC has no account for aiprowlerllc@gmail.com" in e for e in out["errors"])
    outlook(monkeypatch)
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", via="outlook", folder="Bidz")
    assert any("no folder or label named 'Bidz'" in e for e in crm_bid_scout.search(db)["errors"])
    monkeypatch.setattr(crm_bid_mail, "OUTLOOK_APP", lambda launch: None)
    assert any("classic Outlook isn't running" in e for e in crm_bid_scout.search(db)["errors"])


def test_detect_and_test_button(db, monkeypatch):
    ol = outlook(monkeypatch, items=[Item("noreply@opengov.com", "New project: roof", HTML),
                                     Item("deals@shop.example", "Sale", "<p>x</p>")], running=False)
    d = crm_bid_mail.detect(db, "aiprowlerllc@gmail.com")
    assert ol["calls"] == [False]                                               # never starts Outlook just to look
    assert d["ai_prowler_outlook"] and not d["has_account"] and "press Test" in d["say"]
    d = crm_bid_mail.detect(db, "aiprowlerllc@gmail.com", launch=True)
    assert d["has_account"] and d["suggest"] == "outlook" and "no password" in d["say"]
    r = crm_bid_mail.check_mailbox(db, user="aiprowlerllc@gmail.com", via="outlook")
    assert r["ok"] and "2 message(s) in the inbox" in r["message"] and "1 from your bid sites" in r["message"]
    assert "sub-folder just for bid alerts" in r["message"]                     # the recommendation
    assert all(i.UnRead and not i.saved for i in ol["inbox"].Items)             # the test changes nothing
    # the app no longer sets the bid email up (it's on the PC); it shows it and tests the saved one
    assert call("bid_mailbox_save", mail_user="aiprowlerllc@gmail.com", via="outlook")["ok"] is False
    assert call("bid_mailbox_detect", mail_user="aiprowlerllc@gmail.com")["ok"] is False
    assert "Small Business tab > CRM settings > Scout bid email setup" in call("bid_mailbox_test")["data"]["message"]
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", via="outlook", folder="bids")
    ol["bids"].Folders = []
    r = call("bid_mailbox_test")["data"]
    assert r["ok"] and "in 'bids'" in r["message"] and "Tip" not in r["message"]
    assert call("bid_mailbox_test", role="staff")["ok"] is False                 # owners / managers
    mb = call("bid_scout")["data"]["scout"]["mailbox"]
    assert mb["via"] == "outlook" and mb["folder"] == "bids" and not mb["has_password"]


def test_only_classic_outlook_reads_without_a_password(db, monkeypatch):
    """David 2026-12-13: say that the original Outlook works and the new Outlook can't do the no-password reading."""
    import crm_gui_links as L
    monkeypatch.setattr(crm_bid_mail, "OUTLOOK_APP", lambda launch: None)
    monkeypatch.setattr(crm_bid_mail, "_classic_outlook_installed", lambda: False)
    monkeypatch.setattr(crm_bid_mail, "NEW_OUTLOOK", lambda: True)
    d = crm_bid_mail.detect(db, "aiprowlerllc@gmail.com")
    assert "Only the new Outlook is on this PC" in d["say"] and "app password" in d["say"] and d["suggest"] == "imap"
    monkeypatch.setattr(crm_bid_mail, "NEW_OUTLOOK", lambda: False)
    assert "Classic Outlook isn't on this PC" in crm_bid_mail.detect(db, "aiprowlerllc@gmail.com")["say"]
    outlook(monkeypatch, addr="someone@else.example")
    assert "new Outlook app can't" in crm_bid_mail.detect(db, "aiprowlerllc@gmail.com")["say"]
    for text in (L.BID_EMAIL_TIPS["via"], L.APP_PASSWORD_HELP):
        assert "classic" in text and "new Outlook" in text.replace("NEW Outlook", "new Outlook")


def test_gmail_wants_an_app_password(db, monkeypatch):
    with pytest.raises(crm_bids.CRMError, match="isn't a Google app password"):
        crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", password="MyGooglePw")
    with pytest.raises(crm_bids.CRMError, match="Outlook on this PC"):
        crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com")              # imap with no password
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", password="abcd efgh ijkl mnop")
    assert crm_bid_mail._mailbox(db)["password"] == "abcdefghijklmnop"          # Google's spaces dropped
    r = crm_bid_mail.check_mailbox(db, user="aiprowlerllc@gmail.com", password="short", via="imap")
    assert not r["ok"] and "16-letter app password" in r["message"]

    class Refuses(FakeIMAP):
        def login(self, user, pw):
            raise Exception(b"[ALERT] Application-specific password required: https://support.google.com/accounts/"
                            b"answer/185833 (Failure)")
    monkeypatch.setattr(crm_bid_mail, "IMAP_FACTORY", Refuses)
    FakeIMAP.log = []
    out = crm_bid_scout.search(db)
    msg = next(e for e in out["errors"] if "aiprowlerllc" in e)
    assert "Gmail wants an app password, not your Google password" in msg and "b'" not in msg


def test_the_app_shows_the_bid_email_and_points_to_the_pc():
    import os
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for page in (os.path.join(here, "index.html"), os.path.join(os.path.dirname(here), "jobs", "index.html")):
        t = open(page, encoding="utf-8").read()
        for needle in ("Scout bid email setup", "Small Business tab > CRM settings > Scout bid email setup",
                       "bid_mailbox_test", "🔌 Test the bid email", "a sub-folder just for bid alerts is recommended"):
            assert needle in t, (page, needle)
        for gone in ("bid_mailbox_save", "bid_mailbox_detect", 'id="crgMailPass"', 'id="crgMailUser"', "Bid Scout > Change"):
            assert gone not in t, (page, gone)


def test_desktop_scout_bid_email_setup(db, monkeypatch, tmp_path):
    """Small Business tab > CRM settings > Scout bid email setup: detection picks Outlook, Save, Test, the sub-folder."""
    tk = pytest.importorskip("tkinter")
    from tkinter import ttk
    import crm_gui_links as L
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))
    ol = outlook(monkeypatch, items=[Item("noreply@opengov.com", "New project: roof", HTML)])
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"no display: {exc}")
    root.withdraw()
    try:
        app = type("App", (), {})()
        app.root, app.status_var = root, tk.StringVar(value="Ready")
        parent = ttk.Frame(root)
        parent.pack()
        sec = L.build_section(app, parent, db=db)
        sec["toggle"]()
        m = sec["mail"]
        assert m["user"].get() == "" and "No bid email yet" in sec["mail_message"].get()
        m["user"].set("aiprowlerllc@gmail.com")
        sec["mail_detect_now"](launch=False, pick=True)
        assert m["via"].get() == "outlook" and "Picked" in sec["mail_detect"].get()      # found in Outlook, picked
        m["folder"].set("Bids")
        assert sec["mail_save"]() is True
        mb = crm_bid_mail.mailbox_info(db)
        assert (mb["user"], mb["via"], mb["folder"], mb["signup"]) == ("aiprowlerllc@gmail.com", "outlook", "Bids",
                                                                       "aiprowlerllc+bids@gmail.com")
        assert "sub-folder Bids" in sec["mail_message"].get()
        ol["inbox"].Folders = [ol["bids"]]
        r = sec["mail_test"](wait=True)
        assert r["ok"] and "Outlook on this PC" in r["message"]
        m["via"].set("imap")
        m["password"].set("MyGooglePw")
        assert sec["mail_save"]() is False and "app password" in sec["mail_message"].get()
        assert crm_bid_mail.mailbox_info(db)["via"] == "outlook"                         # nothing changed
        assert "Recommended" in L.BID_EMAIL_FOLDER_TIP
        assert "NOT touched" in L.BID_EMAIL_TIPS["remove"] and "asks first" in L.BID_EMAIL_TIPS["remove"]
        for words in ("+bids", "GMAIL", "CLASSIC OUTLOOK", "Manage Rules & Alerts", "New Folder", "YAHOO", "opengov.com"):
            assert words in L.BID_EMAIL_FOLDER_HOWTO, words
        for words in ("NOT the password you type", "myaccount.google.com/apppasswords", "16 letters", "Outlook on this PC",
                      "YAHOO", "iCLOUD", "MICROSOFT 365"):
            assert words in L.APP_PASSWORD_HELP, words
        assert "NOT your normal email password" in L.BID_EMAIL_TIPS["app_password"]
        w2 = sec["apphelp"]()                                                        # ❓ What's an app password?
        assert "app password" in w2.title()
        w2.destroy()
        win = sec["howto"]()                                                         # ❓ How to make one opens the steps
        assert "How to make a sub-folder" in win.title()
        win.destroy()
    finally:
        root.destroy()
