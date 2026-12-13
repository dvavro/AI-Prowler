"""
crm_comm_sync.py - AI Prowler CRM, Phase 3: put every text, WhatsApp message,
email, call and voicemail AI Prowler already handles onto the right
customer's timeline.

Sources (all READ-ONLY; this module never writes to them):
  ~/.ai-prowler/sms_inbox.json      inbound SMS and WhatsApp (sms_inbox.py)
  ~/.ai-prowler/sms_threads.json    outbound SMS log (sms_inbox.py)
  ~/.ai-prowler/tickets_database/ai_prowler_tickets.db
        tickets, ticket_messages (email, portal, SMS replies on tickets),
        customer_contacts, voice_calls and voice_turns (desk_db.py)

Each source item has a stable source_ref (sms:<id>, smsout:<id>, ticket:<id>,
ticketmsg:<id>, call:<sid>), so running the sync again never duplicates
anything. Items that match exactly one customer become crm_interactions;
the rest go to the Unmatched inbox (crm_unmatched) until someone links them.
"""

import json
import os
import re
import sqlite3
from pathlib import Path
from typing import Optional

from crm_db import CRMError, add_interaction, reading, transaction
from crm_schema import utcnow_iso

MAX_BODY = 4000


# -- where AI Prowler keeps things ---------------------------------------------------

def state_dir() -> Path:
    """Same override AI Prowler's own modules honour in tests."""
    override = os.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip()
    return Path(override) if override else Path.home() / ".ai-prowler"


def tickets_db_path() -> Path:
    return state_dir() / "tickets_database" / "ai_prowler_tickets.db"


def _open_readonly(path: Path) -> Optional[sqlite3.Connection]:
    if not path.exists():
        return None
    conn = sqlite3.connect(path.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    return conn


def _load_json(path: Path, default):
    try:
        return json.loads(path.read_text(encoding="utf-8")) or default
    except (OSError, ValueError):
        return default


def _has_table(conn, name) -> bool:
    return conn.execute("SELECT 1 FROM sqlite_master WHERE type='table' AND name=?", (name,)).fetchone() is not None


# -- matching ---------------------------------------------------------------------------

def phone_key(value) -> str:
    digits = re.sub(r"\D", "", str(value or ""))
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    return digits[-10:] if len(digits) >= 7 else ""


class Matcher:
    """Phone and email lookup built once per sync from customers + CRM contacts."""

    def __init__(self, db_path: str):
        self.by_phone, self.by_email, self.known = {}, {}, set()
        with reading(db_path) as conn:
            for r in conn.execute("SELECT customer_id, phone, email FROM customers"):
                self._add(r["customer_id"], r["phone"], r["email"])
            for r in conn.execute("SELECT customer_id, phone, email FROM crm_contacts WHERE is_active = 1"):
                self._add(r["customer_id"], r["phone"], r["email"])

    def _add(self, cid, phone, email):
        self.known.add(cid)
        for p in re.split(r"[,;/]", phone or ""):
            k = phone_key(p)
            if k:
                self.by_phone.setdefault(k, set()).add(cid)
        for e in re.split(r"[,;\s]", email or ""):
            e = e.strip().lower()
            if "@" in e:
                self.by_email.setdefault(e, set()).add(cid)

    def match(self, phone=None, email=None):
        """Return (customer_id or None, reason)."""
        found = set()
        if phone and phone_key(phone):
            found |= self.by_phone.get(phone_key(phone), set())
        if email and email.strip():
            found |= self.by_email.get(email.strip().lower(), set())
        if len(found) == 1:
            return next(iter(found)), "matched"
        if len(found) > 1:
            return None, "matches several customers: " + ", ".join(sorted(found))
        return None, "no customer has this phone number or email"


# -- collecting items from each source --------------------------------------------

def _short(text, n=120):
    text = " ".join(str(text or "").split())
    return text if len(text) <= n else text[: n - 1] + "…"


def _sms_items():
    sd = state_dir()
    inbox = _load_json(sd / "sms_inbox.json", {})
    for m in (inbox.get("messages", []) if isinstance(inbox, dict) else []):
        if not m.get("id"):
            continue
        out = "out" in str(m.get("direction", "")).lower()
        channel = "whatsapp" if str(m.get("provider", "")).lower() == "whatsapp" else "sms"
        yield {
            "source_ref": f"sms:{m['id']}", "channel": channel, "direction": "out" if out else "in",
            "phone": m.get("to") if out else m.get("from"), "email": None,
            "name": m.get("contact_name") or "", "summary": _short(m.get("body")) or "(empty message)",
            "body": (m.get("body") or "")[:MAX_BODY], "occurred_at": m.get("timestamp") or utcnow_iso(),
            "ticket_customer": None,
        }
    threads = _load_json(sd / "sms_threads.json", {})
    for thread_id, t in (threads.items() if isinstance(threads, dict) else []):
        for m in (t.get("messages") or []):
            if not m.get("id"):
                continue
            channel = "whatsapp" if str(m.get("provider") or t.get("provider") or "").lower() == "whatsapp" else "sms"
            yield {
                "source_ref": f"smsout:{m['id']}", "channel": channel, "direction": "out",
                "phone": thread_id, "email": None, "name": t.get("contact_name") or "",
                "summary": _short(m.get("body")) or "(empty message)", "body": (m.get("body") or "")[:MAX_BODY],
                "occurred_at": m.get("timestamp") or utcnow_iso(), "ticket_customer": None,
                "by": m.get("sent_by"),
            }


_TICKET_CHANNELS = {"email": "email", "sms": "sms", "whatsapp": "whatsapp", "voice": "call",
                    "phone": "call", "call": "call"}


def _ticket_items():
    conn = _open_readonly(tickets_db_path())
    if conn is None:
        return
    try:
        if not _has_table(conn, "tickets"):
            return
        contacts = {}
        if _has_table(conn, "customer_contacts"):
            for c in conn.execute("SELECT * FROM customer_contacts"):
                contacts[c["contact_id"]] = dict(c)
        tickets = {}
        for t in conn.execute("SELECT * FROM tickets WHERE ticket_id IS NOT NULL"):
            t = dict(t)
            c = contacts.get(t.get("contact_id")) or {}
            t["_customer"] = t.get("customer_id") or c.get("linked_customer_id")
            t["_phone"], t["_email"], t["_name"] = c.get("phone"), c.get("email"), c.get("name") or ""
            tickets[t["ticket_id"]] = t
            yield {
                "source_ref": f"ticket:{t['ticket_id']}", "channel": "note", "direction": "internal",
                "phone": t["_phone"], "email": t["_email"], "name": t["_name"],
                "summary": _short(f"Ticket {t['ticket_id']} opened: {t['title']}"),
                "body": (t.get("description") or "")[:MAX_BODY], "occurred_at": t["created_at"],
                "ticket_customer": t["_customer"], "by": t.get("filed_by"),
            }
        if _has_table(conn, "ticket_messages"):
            for m in conn.execute("SELECT * FROM ticket_messages WHERE visibility = 'public'"):
                t = tickets.get(m["ticket_id"])
                if not t:
                    continue
                from_customer = m["author_kind"] == "customer"
                yield {
                    "source_ref": f"ticketmsg:{m['message_id']}",
                    "channel": _TICKET_CHANNELS.get(str(m["channel"]).lower(), "portal"),
                    "direction": "in" if from_customer else "out",
                    "phone": t["_phone"], "email": t["_email"], "name": t["_name"],
                    "summary": _short(f"[{m['ticket_id']}] {m['body']}"), "body": (m["body"] or "")[:MAX_BODY],
                    "occurred_at": m["at"], "ticket_customer": t["_customer"], "by": m["author"],
                }
    finally:
        conn.close()


def _call_items():
    conn = _open_readonly(tickets_db_path())
    if conn is None:
        return
    try:
        if not _has_table(conn, "voice_calls"):
            return
        turns = {}
        if _has_table(conn, "voice_turns"):
            for t in conn.execute("SELECT call_sid, who, text FROM voice_turns ORDER BY call_sid, turn_id"):
                turns.setdefault(t["call_sid"], []).append(f"{t['who']}: {t['text']}")
        for c in conn.execute("SELECT * FROM voice_calls"):
            kind = "voicemail" if str(c["kind"]).lower() == "voicemail" else "call"
            what = c["summary"] or c["topic"] or c["outcome"] or ("Voicemail" if kind == "voicemail" else "Phone call")
            mins = f" ({round((c['duration_s'] or 0) / 60, 1)} min)" if c["duration_s"] else ""
            yield {
                "source_ref": f"call:{c['call_sid']}", "channel": kind, "direction": "in",
                "phone": c["from_number"], "email": None, "name": "",
                "summary": _short(f"{what}{mins}" + (" URGENT" if c["urgent"] else "")),
                "body": "\n".join(turns.get(c["call_sid"], []))[:MAX_BODY] or (c["summary"] or ""),
                "occurred_at": c["started_at"], "ticket_customer": None,
            }
    finally:
        conn.close()


# -- the sync ---------------------------------------------------------------------------

def _already_seen(db_path: str) -> set:
    with reading(db_path) as conn:
        seen = {r[0] for r in conn.execute("SELECT source_ref FROM crm_interactions WHERE source_ref IS NOT NULL")}
        seen |= {r[0] for r in conn.execute("SELECT source_ref FROM crm_unmatched")}
    return seen


def _resolve_customer(item, matcher: Matcher):
    tc = item.get("ticket_customer")
    if tc and tc in matcher.known:
        return tc, "matched"
    return matcher.match(item.get("phone"), item.get("email"))


def sync_messages(db_path: str, on_interaction=None) -> dict:
    """Pull new items from every source. Returns counts.

    on_interaction(customer_id, item) is called for each newly logged item;
    Phase 3 uses it to pick up 1-5 satisfaction replies."""
    matcher = Matcher(db_path)
    seen = _already_seen(db_path)
    counts = {"logged": 0, "unmatched": 0, "relinked": 0, "errors": 0}

    for source in (_sms_items, _ticket_items, _call_items):
        try:
            items = list(source() or [])
        except (sqlite3.Error, OSError):
            counts["errors"] += 1
            continue
        for item in items:
            if item["source_ref"] in seen:
                continue
            seen.add(item["source_ref"])
            # 2026-12-09: lead emails (Thumbtack, Angi, Yelp, Nextdoor, Google LSA) become leads (crm_lead_mail)
            try:
                import crm_lead_mail
                lead = crm_lead_mail.handle(db_path, item)
            except Exception:  # noqa: BLE001 - a lead-mail problem must never stop the sync
                lead = None
            if lead is not None:
                counts["leads"] = counts.get("leads", 0) + (1 if lead.get("status") in ("new_lead", "known_lead",
                                                                                         "customer") else 0)
                continue
            cid, reason = _resolve_customer(item, matcher)
            if cid:
                add_interaction(db_path, cid, item["channel"], item["summary"], direction=item["direction"],
                                body=item["body"] or None, occurred_at=item["occurred_at"],
                                source_ref=item["source_ref"], actor=item.get("by") or "sync")
                counts["logged"] += 1
                if on_interaction:
                    on_interaction(cid, item)
            else:
                _add_unmatched(db_path, item, reason)
                counts["unmatched"] += 1

    counts["relinked"] = relink_unmatched(db_path, matcher)
    return counts


def _add_unmatched(db_path, item, reason):
    with transaction(db_path) as conn:
        conn.execute(
            "INSERT OR IGNORE INTO crm_unmatched (source_ref, channel, direction, address, sender_name, "
            "summary, body, occurred_at, reason, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (item["source_ref"], item["channel"], item["direction"], item.get("phone") or item.get("email"),
             item.get("name"), item["summary"], item["body"], item["occurred_at"], reason, utcnow_iso()),
        )


def relink_unmatched(db_path: str, matcher: Optional[Matcher] = None) -> int:
    """Open unmatched items whose address now matches exactly one customer
    (for example after the customer was added) are moved onto that customer."""
    matcher = matcher or Matcher(db_path)
    with reading(db_path) as conn:
        rows = [dict(r) for r in conn.execute("SELECT * FROM crm_unmatched WHERE status = 'open'")]
    moved = 0
    for r in rows:
        addr = r["address"] or ""
        cid, _ = matcher.match(phone=None if "@" in addr else addr, email=addr if "@" in addr else None)
        if cid:
            _link_row(db_path, r, cid, actor="sync")
            moved += 1
    return moved


# -- the Unmatched inbox ------------------------------------------------------------------

def list_unmatched(db_path: str, include_closed: bool = False, limit: int = 100) -> list:
    sql = "SELECT * FROM crm_unmatched"
    if not include_closed:
        sql += " WHERE status = 'open'"
    sql += " ORDER BY occurred_at DESC LIMIT ?"
    with reading(db_path) as conn:
        return [dict(r) for r in conn.execute(sql, (int(limit),))]


def _get_unmatched(db_path, unmatched_id):
    with reading(db_path) as conn:
        row = conn.execute("SELECT * FROM crm_unmatched WHERE unmatched_id = ?", (unmatched_id,)).fetchone()
    if row is None:
        raise CRMError(f"No unmatched message #{unmatched_id}.")
    return dict(row)


def _link_row(db_path, row, customer_id, actor):
    add_interaction(db_path, customer_id, row["channel"], row["summary"], direction=row["direction"],
                    body=row["body"], occurred_at=row["occurred_at"], source_ref=row["source_ref"], actor=actor)
    with transaction(db_path) as conn:
        conn.execute(
            "UPDATE crm_unmatched SET status = 'linked', customer_id = ?, last_edited_by = ?, "
            "last_edited_at = ? WHERE unmatched_id = ?",
            (customer_id, actor, utcnow_iso(), row["unmatched_id"]),
        )


def link_unmatched(db_path: str, unmatched_id: int, customer_id: str, same_sender: bool = True,
                   actor: str = "crm") -> int:
    """Put an unmatched message on a customer's timeline. With same_sender,
    every other open message from the same phone or email moves too.
    Returns how many messages were linked."""
    row = _get_unmatched(db_path, unmatched_id)
    if row["status"] != "open":
        raise CRMError(f"Unmatched message #{unmatched_id} is already {row['status']}.")
    rows = [row]
    if same_sender and row["address"]:
        with reading(db_path) as conn:
            rows += [dict(r) for r in conn.execute(
                "SELECT * FROM crm_unmatched WHERE status = 'open' AND address = ? AND unmatched_id != ?",
                (row["address"], unmatched_id))]
    for r in rows:
        _link_row(db_path, r, customer_id, actor)
    return len(rows)


def ignore_unmatched(db_path: str, unmatched_id: int, actor: str = "crm") -> None:
    _get_unmatched(db_path, unmatched_id)
    with transaction(db_path) as conn:
        conn.execute(
            "UPDATE crm_unmatched SET status = 'ignored', last_edited_by = ?, last_edited_at = ? "
            "WHERE unmatched_id = ?", (actor, utcnow_iso(), unmatched_id))


def count_open_unmatched(db_path: str) -> int:
    with reading(db_path) as conn:
        return conn.execute("SELECT COUNT(*) FROM crm_unmatched WHERE status = 'open'").fetchone()[0]
