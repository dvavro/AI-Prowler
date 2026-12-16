"""2026-12-15 (David: "keep removed listing until its expired then it's safe to delete the listing" and "We need a
cleanup process, so the amount of memory is minimized"). No network, no AI."""

import datetime

import pytest

import crm_bid_cleanup
import crm_bid_docs
import crm_bid_mail
import crm_bids
import crm_pwa_bids
from crm_db import reading, transaction

from test_crm_bid_mail import db  # noqa: F401 - the fixture
from test_crm_leads_and_bids import _setup_area

NOW = datetime.datetime.now()


def _at(days=0, hours=0):
    return (NOW + datetime.timedelta(days=days, hours=hours)).strftime("%Y-%m-%d %H:%M")


def _bid(db, src, ref, due, status="found", **extra):
    bid_id = crm_bids.save_bid(db, src, {"title": f"Bid {ref}", "external_ref": ref, "due_at": due,
                                         "site_zip": "32720"})["bid_id"]
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET status = ? WHERE bid_id = ?", (status, bid_id))
        for k, v in extra.items():
            conn.execute(f"UPDATE crm_bids SET {k} = ? WHERE bid_id = ?", (v, bid_id))
    return bid_id


def _ids(db):
    with reading(db) as conn:
        return {r[0] for r in conn.execute("SELECT bid_id FROM crm_bids")}


def test_removed_kept_until_closed_then_deleted(db):
    _setup_area(db)
    src = crm_bids.add_source(db, "City of DeLand", "https://deland.example/bids", status="approved")["source_id"]
    later = _bid(db, src, "R-OPEN", _at(days=3))
    crm_pwa_bids.bid_status(db, bid_id=later, status="removed")
    closed = _bid(db, src, "R-CLOSED", _at(hours=-1), status="removed")
    out = crm_bid_cleanup.cleanup(db, force=True)
    assert out["removed"] == 1 and closed not in _ids(db) and later in _ids(db)
    # found again while still open: the removed record catches it, it stays hidden
    crm_bids.save_bid(db, src, {"title": "Bid R-OPEN", "external_ref": "R-OPEN", "due_at": _at(days=3)})
    assert crm_bids.get_bid(db, later)["status"] == "removed"
    assert later not in {c["bid_id"] for c in crm_pwa_bids.bids(db, status="all")["bids"]}
    # once it closes, it goes
    with transaction(db) as conn:
        conn.execute("UPDATE crm_bids SET due_at = ? WHERE bid_id = ?", (_at(hours=-1), later))
    assert crm_bid_cleanup.cleanup(db, force=True)["removed"] == 1 and later not in _ids(db)


def test_old_unworked_bids_go_worked_ones_stay(db, tmp_path):
    _setup_area(db)
    src = crm_bids.add_source(db, "City of DeLand", "https://deland.example/bids", status="approved")["source_id"]
    old = _bid(db, src, "OLD-1", _at(days=-31))
    recent = _bid(db, src, "RECENT-1", _at(days=-5))                           # closed, but only 5 days ago
    won = _bid(db, src, "WON-1", _at(days=-200), status="won")
    tied = _bid(db, src, "TIED-1", _at(days=-200), lead_id=None, estimate_id=7)
    nodue = _bid(db, src, "NODUE-1", "", found_at=(NOW - datetime.timedelta(days=130)).isoformat())
    interested = _bid(db, src, "STAR-1", _at(days=-60), status="reviewing")    # ⭐ Interested: kept
    with_docs = _bid(db, src, "DOCS-1", _at(days=-60), doc_status="read")      # documents read: kept
    # the old bid has a document folder (no record) and an email copy
    folder = crm_bid_docs.docs_dir(db, old)
    folder.mkdir(parents=True)
    (folder / "spec.txt").write_text("x")
    crm_bid_mail.save_copy(db, old, {"message_id": "<a@x>", "subject": "s", "sender": "f", "received": "",
                                     "body": "OLD-1"})
    out = crm_bid_cleanup.cleanup(db, force=True)
    left = _ids(db)
    assert old not in left and nodue not in left and out["old"] == 2
    assert {recent, won, tied, interested, with_docs} <= left
    assert not folder.exists() and crm_bid_mail.copies(db, old) == []


def test_worked_bids_go_only_when_trashed_by_hand(db):
    _setup_area(db)
    src = crm_bids.add_source(db, "City of DeLand", "https://deland.example/bids", status="approved")["source_id"]
    sub = _bid(db, src, "SUB-1", _at(days=-300), status="submitted", estimator_bid_id=5)
    trashed = _bid(db, src, "SUB-2", _at(days=-1), status="submitted", estimator_bid_id=6)
    lost = _bid(db, src, "LOST-1", _at(days=-90), status="lost")               # worked on, no Estimator tie
    crm_pwa_bids.bid_status(db, bid_id=trashed, status="removed")
    crm_pwa_bids.bid_status(db, bid_id=lost, status="removed")
    crm_bid_cleanup.cleanup(db, force=True)
    assert {sub, trashed, lost} <= _ids(db)                                      # never deleted automatically
    with pytest.raises(crm_bids.CRMError, match="Remove the bid first"):
        crm_pwa_bids.bid_delete(db, bid_id=sub)                                  # only a removed one
    folder = crm_bid_docs.docs_dir(db, lost)
    folder.mkdir(parents=True)
    assert crm_pwa_bids.bid_delete(db, bid_id=lost)["message"] == "Deleted for good."     # by hand
    assert lost not in _ids(db) and not folder.exists()
    with reading(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM crm_meta WHERE key = ?", (f"bid_removed_from:{lost}",)
                            ).fetchone()[0] == 0


def test_leftovers_and_once_a_day(db):
    _setup_area(db)
    src = crm_bids.add_source(db, "Gone site", "https://gone.example/bids", status="approved")
    with transaction(db) as conn:
        crm_bid_mail._ensure(conn)
        conn.execute("INSERT INTO crm_bid_mail_seen (message_id, source_id, subject, bids, read_at) VALUES (?, ?, ?, ?, ?)",
                     ("<old@x>", 1, "s", 0, (NOW - datetime.timedelta(days=120)).isoformat()))
        conn.execute("INSERT INTO crm_bid_mail_seen (message_id, source_id, subject, bids, read_at) VALUES (?, ?, ?, ?, ?)",
                     ("<new@x>", 1, "s", 0, NOW.isoformat()))
        conn.execute("INSERT INTO crm_meta (key, value) VALUES (?, '{}')", (f"bid_scout:page:{src['source_id']}",))
        conn.execute("INSERT INTO crm_meta (key, value) VALUES ('bid_scout:page:999', '{}')")
    crm_bid_mail.save_copy(db, 4242, {"message_id": "<o@x>", "subject": "s", "sender": "f", "received": "", "body": "b"})
    stray = crm_bid_docs.docs_dir(db, 4343)
    stray.mkdir(parents=True)
    out = crm_bid_cleanup.cleanup(db, force=True)
    assert out["seen"] == 1 and out["pages"] == 1 and out["copies"] == 1 and out["folders"] == 1
    assert not stray.exists()
    with reading(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM crm_bid_mail_seen").fetchone()[0] == 1
        assert conn.execute("SELECT COUNT(*) FROM crm_meta WHERE key = ?",
                            (f"bid_scout:page:{src['source_id']}",)).fetchone()[0] == 1
    assert crm_bid_cleanup.cleanup(db)["ran"] is False                          # already ran today
    assert "leftover record(s) cleared" in crm_bid_cleanup.words(out)


def test_vacuum_compacts(db):
    _setup_area(db)
    assert crm_bid_cleanup._vacuum(db, NOW) is True                             # first time: compacts
    assert crm_bid_cleanup._vacuum(db, NOW) is False                            # then not for a month
