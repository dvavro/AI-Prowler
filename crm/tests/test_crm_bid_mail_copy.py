"""2026-12-15 (David): where a bid came from (bid site or alert email), a copy of the alert email with its links kept
with the bid, and closed bids marked / left out of Open. No network, no AI."""

import datetime
import json

import pytest

import crm_bid_mail
import crm_bid_scout
import crm_bids
import crm_pwa_bids
from compliance import ai

from test_crm_bid_mail import FakeIMAP, ROOF, _mail, db  # noqa: F401 - db is the fixture
from test_crm_leads_and_bids import _setup_area, day


def test_links_in_puts_the_bid_link_first():
    text = ("Unsubscribe (https://x.example/unsub)\nBID NUMBER: IFB-SP-27-021 "
            "(https://www.myvendorlink.com/internal/vendor/biddetails?i=205105)\nSee https://www.myvendorlink.com.")
    links = crm_bid_mail.links_in(text)
    assert links[0]["url"].endswith("i=205105") and "IFB-SP-27-021" in links[0]["label"]
    assert links[-1]["url"] == "https://x.example/unsub"
    assert any(x["url"] == "https://www.myvendorlink.com" for x in links)


def test_alert_email_is_kept_with_its_bid_and_shown(db, monkeypatch):
    _setup_area(db)
    crm_bids.save_settings(db, trades="roofing")
    crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                        read_method="email_alert", status="approved")
    page = crm_bids.add_source(db, "City of DeLand", "https://deland.example/bids", status="approved")
    crm_bid_mail.set_mailbox(db, user="bids@roofco.example", password="s3cret", after="leave")
    FakeIMAP.inbox = [_mail("OpenGov <noreply@opengov.com>", "New project: Veterans building roof replacement",
                            '<html><body><p>Volusia County posted <a href="https://procurement.opengov.com/portal/volusia/'
                            'projects/77">RFP 26-P-77 Veterans building roof replacement</a>. Also ITB-2026-55 at DeLand.'
                            '</p></body></html>', "<m2@x>", html=True)]
    # a bid already found on DeLand's page whose number is in the same email
    other = crm_bids.save_bid(db, page["source_id"], {"title": "City Hall roof", "external_ref": "ITB-2026-55",
                                                      "due_at": day(20), "site_zip": "32720"})["bid_id"]
    monkeypatch.setattr(ai, "ASK", lambda s, u, w: (json.dumps(ROOF), {"input": 10, "output": 5}, "m"))
    monkeypatch.setattr(crm_bid_scout, "locate_agencies", lambda db, s: {"located": 0, "cost": 0.0})
    out = crm_bid_scout.search(db, source_ids=None)
    assert out["bids_new"] == 1, out
    roof = next(b for b in crm_bids.list_bids(db) if b["title"].startswith("Veterans"))
    sheet = crm_pwa_bids.bid(db, bid_id=roof["bid_id"])["bid"]
    assert sheet["found_in_email"] and not sheet["found_on_site"] and len(sheet["emails"]) == 1
    m = sheet["emails"][0]
    assert m["subject"].startswith("New project") and m["sender"] == "noreply@opengov.com"
    assert m["links"][0]["url"].endswith("/projects/77") and "projects/77" in m["body"]
    deland = crm_pwa_bids.bid(db, bid_id=other)["bid"]
    assert deland["found_on_site"] and deland["found_in_email"] and deland["source_name"] == "City of DeLand"
    cards = {c["bid_id"]: c for c in crm_pwa_bids.bids(db, status="all")["bids"]}
    assert cards[other]["found_on_site"] and cards[other]["found_in_email"]


def test_old_alerts_are_matched_once(db, monkeypatch):
    _setup_area(db)
    crm_bid_mail.set_mailbox(db, user="bids@roofco.example", password="s3cret", after="leave")
    src = crm_bids.add_source(db, "Volusia County (OpenGov)", "https://procurement.opengov.com/portal/volusia",
                              read_method="email_alert", status="approved")
    bid_id = crm_bids.save_bid(db, src["source_id"], {"title": "Boardwalk", "external_ref": "IFB-SP-27-021",
                                                      "due_at": day(5)})["bid_id"]
    FakeIMAP.inbox = [_mail("OpenGov <noreply@opengov.com>", "Solicitation", "BID NUMBER: IFB-SP-27-021", "<old@x>")]
    crm_bid_mail._remember(db, "<old@x>", src["source_id"], "Solicitation", 1)    # read before copies were kept
    crm_bid_mail.read_alerts(db, [src], ask=lambda s, t: ([], 0.0))
    assert len(crm_bid_mail.copies(db, bid_id)) == 1
    fetches = len([x for x in FakeIMAP.log if x[0] == "fetch" and "HEADER" not in x[2]])
    crm_bid_mail.read_alerts(db, [src], ask=lambda s, t: ([], 0.0))              # only once
    assert len([x for x in FakeIMAP.log if x[0] == "fetch" and "HEADER" not in x[2]]) == fetches


def test_closed_goes_by_the_due_time(db):
    now = datetime.datetime(2026, 12, 15, 14, 20)
    assert crm_pwa_bids.closed({"due_at": "2026-12-15 13:30"}, now)
    assert not crm_pwa_bids.closed({"due_at": "2026-12-15 15:00"}, now)
    assert not crm_pwa_bids.closed({"due_at": "2026-12-15"}, now)                # no time: open all that day
    assert crm_pwa_bids.closed({"due_at": "2026-12-14"}, now)
    assert not crm_pwa_bids.closed({"due_at": ""}, now)
    _setup_area(db)
    src = crm_bids.add_source(db, "City of DeLand", "https://deland.example/bids", status="approved")
    past = (datetime.datetime.now() - datetime.timedelta(minutes=30)).strftime("%Y-%m-%d %H:%M")
    gone = crm_bids.save_bid(db, src["source_id"], {"title": "Closed one", "external_ref": "ITB-1", "due_at": past,
                                                    "site_zip": "32720"})["bid_id"]
    assert gone not in {c["bid_id"] for c in crm_pwa_bids.bids(db)["bids"]}      # not in Open
    card = next(c for c in crm_pwa_bids.bids(db, status="all")["bids"] if c["bid_id"] == gone)
    assert card["closed"]                                                       # All marks it closed


def test_timeline_colours():
    now = datetime.datetime(2026, 12, 15, 14, 20)
    b = {"posted_at": "2026-12-01", "due_at": "2026-12-31 14:00"}
    t = crm_pwa_bids.timeline(b, now)
    assert t["color"] == "green" and t["opened"] == "2026-12-01" and t["posted"] and 40 < t["pct"] < 50
    assert crm_pwa_bids.timeline({**b, "due_at": "2026-12-20 10:00"}, now)["color"] == "yellow"
    red = crm_pwa_bids.timeline({**b, "due_at": "2026-12-16 10:00"}, now)
    assert red["color"] == "red" and red["left"] == "19 hour(s) left"
    gone = crm_pwa_bids.timeline({**b, "due_at": "2026-12-15 13:30"}, now)
    assert gone["color"] == "grey" and gone["pct"] == 100
    found = crm_pwa_bids.timeline({"found_at": "2026-12-10T08:00:00", "due_at": "2026-12-31"}, now)
    assert found["opened"] == "2026-12-10" and not found["posted"]
    assert crm_pwa_bids.timeline({"due_at": ""}, now) == {}


def test_removed_bid_stays_off_the_list(db):
    _setup_area(db)
    src = crm_bids.add_source(db, "City of DeLand", "https://deland.example/bids", status="approved")
    raw = {"title": "Pier repair", "external_ref": "ITB-77", "due_at": day(20), "site_zip": "32720"}
    bid_id = crm_bids.save_bid(db, src["source_id"], raw)["bid_id"]
    assert "Removed" in crm_pwa_bids.bid_status(db, bid_id=bid_id, status="removed")["message"]
    crm_bids.save_bid(db, src["source_id"], raw)                                   # the Bid Scout finds it again
    other = crm_bids.add_source(db, "VendorLink", "https://www.myvendorlink.com", status="approved",
                                read_method="email_alert")
    crm_bids.save_bid(db, other["source_id"], {**raw, "agency": "City of DeLand"})  # and in an email
    for st in ("open", "found", "all"):
        assert bid_id not in {c["bid_id"] for c in crm_pwa_bids.bids(db, status=st)["bids"]}, st
    assert [c["bid_id"] for c in crm_pwa_bids.bids(db, status="removed")["bids"]] == [bid_id]
    crm_pwa_bids.bid_status(db, bid_id=bid_id, status="found")                    # put back
    assert bid_id in {c["bid_id"] for c in crm_pwa_bids.bids(db, status="all")["bids"]}
    with pytest.raises(crm_bids.CRMError):
        crm_pwa_bids.bid_status(db, bid_id=bid_id, status="found")                # only a removed one
    crm_bids.set_status(db, bid_id, "estimating")                                 # worked on: removable by hand
    crm_pwa_bids.bid_status(db, bid_id=bid_id, status="removed")
    assert crm_bids.get_bid(db, bid_id)["status"] == "removed"
    assert "estimating" in crm_pwa_bids.bid_status(db, bid_id=bid_id, status="found")["message"]
    assert crm_bids.get_bid(db, bid_id)["status"] == "estimating"               # put back as it was


def test_pages_show_where_it_came_from_and_closed():
    import os
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for page in (os.path.join(here, "index.html"), os.path.join(os.path.dirname(here), "jobs", "index.html")):
        t = open(page, encoding="utf-8").read()
        for needle in ("function _crgBidFrom(b)", "crg-bid-mail-copy", "📧 Email alert", "🌐 Bid site", "⛔ Closed",
                       "(b.closed ? 'Closed ' : 'Due ')", "h += _crgBidFrom(b);", "function _crgBidLine(b)",
                       "'</small>' + _crgBidLine(b) + '</span>'", "h += _crgBidLine(b);", "crg-bid-remove",
                       "crg-bid-putback", "['removed', '🗑 Removed']", "removed: '🗑 Removed'",
                       "function crgBidRemove(id, status)", "window.confirm('This bid is '", "crg-bid-delete",
                       "async function crgBidDelete(id)"):
            assert needle in t, (page, needle)
