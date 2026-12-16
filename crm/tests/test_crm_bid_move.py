"""Bid alerts moved into the bids sub-folder (2026-12-13, David: VendorLink refused aiprowlerllc+bids@gmail.com - "could
the CRM also move all bids to the bids sub folder received from these alert signup sites?"). With "Move bid alerts into
this sub-folder" on, each search first moves the Inbox messages from the email bid sites' senders (or sent to the +bids
address) into the sub-folder, then reads it. Nothing else is touched; nothing is deleted. Fake Gmail (IMAP) and a fake
classic Outlook; no network."""

import json
from email.message import EmailMessage

import pytest

import crm_bid_mail
import crm_bid_scout
import crm_bids
import crm_pwa_bids
from compliance import ai

from test_crm_bid_mail import ROOF
from test_crm_bid_outlook import HTML, Item, db, outlook  # noqa: F401 - the shared fixture and fakes


def _raw(sender, to, subject, body, mid):
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = sender, to, subject, mid
    m["Date"] = "Sun, 13 Dec 2026 09:00:00 -0500"
    m.set_content(body)
    return m.as_bytes()


class TwoBoxIMAP:
    """A Gmail-like mailbox with an Inbox and a bids label; MOVE is the only change allowed besides read / flag."""
    boxes, log, capabilities = {}, [], ("IMAP4REV1", "MOVE")

    def __init__(self, host, port, timeout=None):
        self.sel, self.ro = None, True

    def login(self, user, pw):
        TwoBoxIMAP.log.append(("login", user))

    def select(self, box, readonly=False):
        name = box.strip('"')
        if name not in self.boxes:
            return "NO", [b""]
        self.sel, self.ro = name, readonly
        TwoBoxIMAP.log.append(("select", name, readonly))
        return "OK", [str(len(self.boxes[name])).encode()]

    def uid(self, cmd, *args):
        msgs = self.boxes[self.sel]
        if cmd == "SEARCH":
            return "OK", [b" ".join(str(u).encode() for u, _ in msgs)]
        if cmd == "FETCH":
            assert "PEEK" in args[1]
            raw = dict(msgs)[int(args[0])]
            return "OK", [(b"1 (BODY[HEADER]", raw.split(b"\n\n", 1)[0] + b"\n\n"), b")"]
        if cmd == "MOVE":
            assert not self.ro, "MOVE on a read-only inbox"
            want = {int(x) for x in args[0].split(b",")}
            dest = args[1].strip('"')
            self.boxes[dest] += [m for m in msgs if m[0] in want]
            self.boxes[self.sel] = [m for m in msgs if m[0] not in want]
            TwoBoxIMAP.log.append(("move", sorted(want), dest))
            return "OK", [b""]
        raise AssertionError(f"unexpected UID {cmd}")

    def search(self, charset, *crit):
        return "OK", [b" ".join(str(i + 1).encode() for i in range(len(self.boxes[self.sel])))]

    def fetch(self, num, what):
        assert "PEEK" in what
        raw = self.boxes[self.sel][int(num) - 1][1]
        if "HEADER.FIELDS" in what:
            raw = raw.split(b"\n\n", 1)[0] + b"\n\n"
        return "OK", [(b"1 (BODY[] {%d}" % len(raw), raw), b")"]

    def store(self, num, op, flag):
        return "OK", [b""]

    def copy(self, *a):
        raise AssertionError("copy() - only MOVE")

    def expunge(self, *a):
        raise AssertionError("expunge() would delete mail")

    def logout(self):
        pass


@pytest.fixture
def vendorlink(db):
    crm_bids.add_source(db, "Volusia County Schools Procurement (VendorLink)", "https://www.myvendorlink.com/",
                        read_method="email_alert", status="approved")
    return db


def test_imap_moves_only_bid_site_alerts_then_reads_them(vendorlink, monkeypatch):
    db = vendorlink
    TwoBoxIMAP.log = []
    TwoBoxIMAP.boxes = {"INBOX": [
        (11, _raw("VendorLink <vendorlink@myvendorlink.com>", "aiprowlerllc@gmail.com", "New bid: school roof replacement",
                  "ITB 27-14 Roof replacement, Deltona Middle School", "<v1@x>")),
        (12, _raw("Mom <mom@family.example>", "aiprowlerllc@gmail.com", "Sunday dinner", "roof of the car?", "<p1@x>")),
        (13, _raw("County Bids <news@govdelivery.example>", "aiprowlerllc+bids@gmail.com", "New bid: city hall roof",
                  "ITB 27-01 City Hall roof replacement", "<g1@x>")),
    ], "bids": []}
    monkeypatch.setattr(crm_bid_mail, "IMAP_FACTORY", TwoBoxIMAP)
    with pytest.raises(crm_bids.CRMError, match="Pick the sub-folder first"):
        crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", password="abcd efgh ijkl mnop", move=True)
    mb = crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", password="abcd efgh ijkl mnop", folder="bids",
                                  move=True)
    assert mb["move"] and mb["signup"] == "aiprowlerllc+bids@gmail.com"
    prompts = []
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: prompts.append(u) or (json.dumps(ROOF), {"input": 10, "output": 5}, "m"))
    out = crm_bid_scout.search(db)
    assert ("move", [11, 13], "bids") in TwoBoxIMAP.log                         # the VendorLink alert and the +bids one
    assert [u for u, _ in TwoBoxIMAP.boxes["INBOX"]] == [12]                    # Mom's email stays in the Inbox
    assert len(prompts) == 2 and "2 bid alert(s) moved from the Inbox" in out["note"], out
    # off: nothing is moved
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", move=False)
    TwoBoxIMAP.boxes["INBOX"].append((14, _raw("VendorLink <vendorlink@myvendorlink.com>", "aiprowlerllc@gmail.com",
                                                "New bid: gym roof", "ITB 27-15 gym roof", "<v2@x>")))
    TwoBoxIMAP.log = []
    crm_bid_scout.search(db)
    assert not any(x[0] == "move" for x in TwoBoxIMAP.log) and len(TwoBoxIMAP.boxes["INBOX"]) == 2


def test_imap_server_without_move_says_so(vendorlink, monkeypatch):
    class NoMove(TwoBoxIMAP):
        capabilities = ("IMAP4REV1",)
    NoMove.boxes = {"INBOX": [], "bids": []}
    monkeypatch.setattr(crm_bid_mail, "IMAP_FACTORY", NoMove)
    crm_bid_mail.set_mailbox(vendorlink, user="bids@roofco.example", password="s3cret", folder="bids", move=True)
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: pytest.fail("nothing to read"))
    out = crm_bid_scout.search(vendorlink)
    assert any("can't move messages" in e for e in out["errors"])


def test_outlook_moves_bid_site_alerts_into_the_folder(vendorlink, monkeypatch):
    db = vendorlink
    alert = Item("vendorlink@myvendorlink.com", "New bid: school roof replacement", HTML)
    mine = Item("mom@family.example", "Sunday dinner", "<p>roof of the car?</p>")
    ol = outlook(monkeypatch, items=[alert, mine])
    moved = []

    def move(it, folder):
        moved.append(it.Subject)
        ol["inbox"].Items.remove(it)
        folder.Items.append(it)
        return it
    monkeypatch.setattr(Item, "Move", move)
    for it in (alert, mine):
        it.To = "aiprowlerllc@gmail.com"
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", via="outlook", folder="bids", move=True)
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: (json.dumps(ROOF), {"input": 10, "output": 5}, "m"))
    out = crm_bid_scout.search(db)
    assert moved == ["New bid: school roof replacement"] and mine in ol["inbox"].Items
    assert out["bids_new"] == 1 and "1 bid alert(s) moved" in out["note"]


def test_bid_sites_say_what_to_do_when_a_site_refuses_plus(vendorlink):
    db = vendorlink
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", password="abcd efgh ijkl mnop", folder="bids")
    def vl():
        return next(s for s in crm_pwa_bids.bid_sites(db)["sites"]["approved"] if "VendorLink" in s["name"])
    site = vl()
    assert site["sign_up_with"] == "aiprowlerllc+bids@gmail.com" and site["plain_signup"] == "aiprowlerllc@gmail.com"
    # 2026-12-15 (David): moving is on by default once a sub-folder is set; it can be turned off
    assert "myvendorlink.com" in site["alert_from"] and site["moves_alerts"] and site["bid_folder"] == "bids"
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", move=False)
    assert not vl()["moves_alerts"] and crm_bid_mail.mailbox_info(db)["move"] is False
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", move=True)
    assert vl()["moves_alerts"]
    crm_bid_mail.set_mailbox(db, user="aiprowlerllc@gmail.com", folder="")          # no sub-folder: nothing to move into
    assert not crm_bid_mail.mailbox_info(db)["move"]
    import os
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for page in (os.path.join(here, "index.html"), os.path.join(os.path.dirname(here), "jobs", "index.html")):
        t = open(page, encoding="utf-8").read()
        for needle in ("_crgNoPlusSay", "won\\'t take the + address", "moves its alerts", "alerts from your bid sites are moved there"):
            assert needle in t, (page, needle)


def test_desktop_move_checkbox(vendorlink, monkeypatch, tmp_path):
    tk = pytest.importorskip("tkinter")
    from tkinter import ttk
    import crm_gui_links as L
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))
    outlook(monkeypatch)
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
        sec = L.build_section(app, parent, db=vendorlink)
        sec["toggle"]()
        m = sec["mail"]
        m["user"].set("aiprowlerllc@gmail.com")
        m["via"].set("outlook")
        m["folder"].set("bids")
        m["move"].set(True)
        assert sec["mail_save"]() is True
        assert crm_bid_mail.mailbox_info(vendorlink)["move"] and "moved there from the Inbox" in sec["mail_message"].get()
        assert "nothing is ever deleted" in L.BID_EMAIL_TIPS["move"] and "VendorLink" in L.BID_EMAIL_FOLDER_HOWTO
    finally:
        root.destroy()
