"""
crm_bid_cleanup.py - Keep the Bid Scout's data small (2026-12-15, David).

David: "let's keep removed listing until its expired then it's safe to delete the listing" and "We need a cleanup
process, so the amount of memory is minimized."

David then: "don't delete bids that were submitted and actively worked on unless the user hits trash/delete button
manually" and "User must clean up manually on actively worked bids" - so a bid that was ever worked on (going after it,
estimating, submitted, won, lost) or is tied to a lead, deal or Estimator job is NEVER deleted here, even after 🗑; only
"Delete for good" under 🗑 Removed (`delete_bid`, by hand, with a confirmation) deletes it.

Runs at most once a day - at the start of a Bid Scout search and when the bids list opens:
  * A bid nobody worked on that you removed (🗑) is kept until it closes - so the Bid Scout finding it again keeps it
    hidden - then deleted.
  * A bid nobody worked on (New, ⭐ Interested, Not interested, Expired) is deleted KEEP_CLOSED_DAYS after it closed.
  * A bid with no due date nobody worked on is deleted NO_DUE_KEEP_DAYS after it was found.
  * Never deleted: a bid being worked on or done (going after it, estimating, submitted, won, lost) or tied to a lead,
    deal or Estimator job.
  With a deleted bid go its documents (files and records) and its email copies. Then: email copies and document
  folders whose bid is gone, the list of alert emails already read older than SEEN_KEEP_DAYS (the reader only looks
  back 14 days), page fingerprints of retired / deleted sites. Once a month the database file is compacted (VACUUM)
  when it isn't busy. Nothing in the mailbox or on a bid site changes.
"""

from __future__ import annotations

import datetime
import json
import os
import shutil
import sqlite3

import crm_bid_docs
import crm_bid_mail
import crm_bids
from crm_db import reading, transaction

KEEP_CLOSED_DAYS = 30         # an unworked bid stays this long after it closes (to look back at), then goes
NO_DUE_KEEP_DAYS = 120        # an unworked bid with no due date stays this long after it was found
SEEN_KEEP_DAYS = 90           # "alert email already read" records
VACUUM_DAYS = 30              # compact the database file at most this often
KEEP_STATUSES = ("reviewing", "pursuing", "estimating", "submitted", "won", "lost")   # ⭐ Interested and on
_TIES = ("lead_id", "deal_id", "estimate_id", "estimator_bid_id")


def _meta(conn, key: str) -> str:
    r = conn.execute("SELECT value FROM crm_meta WHERE key = ?", (key,)).fetchone()
    return r["value"] if r and r["value"] else ""


def _set_meta(conn, key: str, value: str) -> None:
    conn.execute("INSERT INTO crm_meta (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                 (key, value))


def _when(v):
    v = str(v or "").replace("T", " ").strip()
    try:
        return datetime.datetime.fromisoformat(v[:16]) if len(v) >= 16 else \
            datetime.datetime.combine(datetime.date.fromisoformat(v[:10]), datetime.time(23, 59))
    except ValueError:
        return None


def worked_on(b: dict, removed_from: str = "", has_docs: bool = False) -> bool:
    """⭐ Interested, being worked on or done, tied to a lead / deal / Estimator job, or with documents you added or
    the Bid Scout read - also when it was 🗑 removed afterwards."""
    return (b["status"] in KEEP_STATUSES or removed_from in KEEP_STATUSES or any(b.get(k) for k in _TIES)
            or has_docs or bool(b.get("doc_status")))


def to_delete(b: dict, now: datetime.datetime, removed_from: str = "", has_docs: bool = False) -> str:
    """Why this bid can go now, or "" to keep it. A worked-on bid never goes here - only by hand (delete_bid)."""
    if worked_on(b, removed_from, has_docs):
        return ""
    due = _when(b.get("due_at"))
    if b["status"] == "removed":
        if due is not None:
            return "removed" if due <= now else ""
    elif due is not None:
        return "old" if due <= now - datetime.timedelta(days=KEEP_CLOSED_DAYS) else ""
    found = _when(b.get("found_at"))
    if found is not None and found <= now - datetime.timedelta(days=NO_DUE_KEEP_DAYS):
        return "removed" if b["status"] == "removed" else "old"
    return ""


def _rm_dir(path) -> None:
    try:
        shutil.rmtree(path)
    except FileNotFoundError:
        pass
    except OSError:                       # a file open elsewhere: the next clean-up tries again
        pass


def cleanup(db: str, now=None, force: bool = False) -> dict:
    """-> {"removed", "old", "copies", "folders", "seen", "pages", "vacuum", "ran"}. At most once a day unless force."""
    now = now or datetime.datetime.now()
    out = {"removed": 0, "old": 0, "copies": 0, "folders": 0, "seen": 0, "pages": 0, "vacuum": False, "ran": False}
    with reading(db) as conn:
        if not force and _meta(conn, "bid_cleanup:last")[:10] == now.date().isoformat():
            return out
        rows = [dict(r) for r in conn.execute("SELECT * FROM crm_bids")]
        was = {r["key"].rsplit(":", 1)[1]: r["value"] for r in conn.execute(
            "SELECT key, value FROM crm_meta WHERE key LIKE 'bid_removed_from:%'")}
        docs = {r[0] for r in conn.execute("SELECT DISTINCT bid_id FROM crm_bid_docs")}
    out["ran"] = True
    gone = {}
    for b in rows:
        why = to_delete(b, now, was.get(str(b["bid_id"]), ""), b["bid_id"] in docs)
        if why:
            gone[b["bid_id"]] = why
    with transaction(db) as conn:
        crm_bid_mail._ensure_copies(conn)
        crm_bid_mail._ensure(conn)
        if gone:
            ids = [(i,) for i in gone]
            conn.executemany("DELETE FROM crm_meta WHERE key = 'bid_removed_from:' || ?", ids)
            conn.executemany("DELETE FROM crm_bid_mail_copy WHERE bid_id = ?", ids)
            conn.executemany("DELETE FROM crm_bid_docs WHERE bid_id = ?", ids)
            conn.executemany("DELETE FROM crm_bids WHERE bid_id = ?", ids)
        out["removed"] = sum(1 for w in gone.values() if w == "removed")
        out["old"] = sum(1 for w in gone.values() if w == "old")
        out["copies"] = conn.execute("DELETE FROM crm_bid_mail_copy WHERE bid_id NOT IN (SELECT bid_id FROM crm_bids)"
                                     ).rowcount
        cut = (now - datetime.timedelta(days=SEEN_KEEP_DAYS)).isoformat()
        out["seen"] = conn.execute("DELETE FROM crm_bid_mail_seen WHERE read_at < ?", (cut,)).rowcount
        live = {r[0] for r in conn.execute("SELECT source_id FROM crm_bid_sources WHERE status <> 'retired'")}
        for r in conn.execute("SELECT key FROM crm_meta WHERE key LIKE 'bid_scout:page:%'").fetchall():
            try:
                sid = int(r["key"].rsplit(":", 1)[1])
            except ValueError:
                sid = None
            if sid not in live:
                conn.execute("DELETE FROM crm_meta WHERE key = ?", (r["key"],))
                out["pages"] += 1
        loc = _meta(conn, "bid_scout:located")
        if loc:
            try:
                have = {r[0] for r in conn.execute("SELECT bid_id FROM crm_bids")}
                _set_meta(conn, "bid_scout:located", json.dumps([i for i in json.loads(loc) if i in have]))
            except ValueError:
                pass
        _set_meta(conn, "bid_cleanup:last", now.isoformat(timespec="seconds"))
        have = {r[0] for r in conn.execute("SELECT bid_id FROM crm_bids")}
    root = crm_bid_docs.docs_dir(db, 0).parent                 # <db folder>/crm_bid_documents
    if root.is_dir():
        for d in root.iterdir():
            if d.is_dir() and d.name.isdigit() and int(d.name) not in have:
                _rm_dir(d)
                out["folders"] += 1
    out["vacuum"] = _vacuum(db, now, force=bool(gone) and force)
    return out


def delete_bid(db: str, bid_id: int) -> None:
    """"Delete for good" by hand - only a bid already 🗑 removed: the bid, its documents (files too) and email copies."""
    b = crm_bids.get_bid(db, bid_id)
    if b["status"] != "removed":
        raise crm_bids.CRMError("Remove the bid first (🗑), then delete it for good under 🗑 Removed.")
    with transaction(db) as conn:
        crm_bid_mail._ensure_copies(conn)
        conn.execute("DELETE FROM crm_bid_mail_copy WHERE bid_id = ?", (int(bid_id),))
        conn.execute("DELETE FROM crm_bid_docs WHERE bid_id = ?", (int(bid_id),))
        conn.execute("DELETE FROM crm_meta WHERE key = ?", (f"bid_removed_from:{int(bid_id)}",))
        conn.execute("DELETE FROM crm_bids WHERE bid_id = ?", (int(bid_id),))
    _rm_dir(crm_bid_docs.docs_dir(db, bid_id))


def _vacuum(db: str, now: datetime.datetime, force: bool = False) -> bool:
    """Compact the database file (freed space is otherwise reused, not given back) - at most once a month."""
    with reading(db) as conn:
        last = _meta(conn, "bid_cleanup:vacuum")[:10]
    if not force and last and last > (now.date() - datetime.timedelta(days=VACUUM_DAYS)).isoformat():
        return False
    try:
        con = sqlite3.connect(db, timeout=2)
        try:
            con.execute("VACUUM")
        finally:
            con.close()
    except sqlite3.Error:                                       # in use right now: next time
        return False
    with transaction(db) as conn:
        _set_meta(conn, "bid_cleanup:vacuum", now.date().isoformat())
    return True


def words(out: dict) -> str:
    """One line for the run note; "" when nothing was cleaned."""
    parts = []
    if out.get("removed"):
        parts.append(f"{out['removed']} removed bid(s) past their due date deleted")
    if out.get("old"):
        parts.append(f"{out['old']} old bid(s) deleted ({KEEP_CLOSED_DAYS}+ days closed)")
    n = out.get("copies", 0) + out.get("folders", 0) + out.get("seen", 0) + out.get("pages", 0)
    if n:
        parts.append(f"{n} leftover record(s) cleared")
    return ("Clean-up: " + "; ".join(parts)) if parts else ""
