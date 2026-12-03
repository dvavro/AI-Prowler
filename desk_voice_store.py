"""
desk_voice_store.py — the call records (voice_calls, voice_turns in the tickets DB), 2026-11-27.

A row per call or voicemail and a row per spoken turn, so the owner can read any call turn by
turn (📞 Calls list, the Call card on a ticket, and the voice_calls / get_call_transcript tools).
Transcripts are internal: nothing here is ever shown on a customer's status page.
"""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import desk_db

OUTCOMES = ("", "ticket_filed", "added_to_ticket", "quote_agreed", "transferred", "voicemail",
            "callback", "declined", "hung_up", "status_given", "rate_limited", "off", "unrouted")


def _now() -> str:
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def start(db: str, call_sid: str, *, kind: str = "call", from_number: str = "", to_number: str = "",
          contact_id: str | None = None, now: str | None = None) -> dict:
    conn = desk_db.get_connection(db)
    try:
        conn.execute("INSERT OR IGNORE INTO voice_calls (call_sid, kind, from_number, to_number, contact_id, "
                     "started_at) VALUES (?, ?, ?, ?, ?, ?)",
                     (call_sid, kind, from_number or "", to_number or "", contact_id, now or _now()))
        conn.commit()
    finally:
        conn.close()
    return get(db, call_sid)


def get(db: str, call_sid: str) -> dict | None:
    conn = desk_db.get_connection(db)
    try:
        r = conn.execute("SELECT * FROM voice_calls WHERE call_sid = ?", (call_sid,)).fetchone()
    finally:
        conn.close()
    if not r:
        return None
    d = dict(r)
    try:
        d["state"] = json.loads(d.pop("state_json") or "{}")
    except ValueError:
        d["state"] = {}
    return d


def update(db: str, call_sid: str, **fields) -> None:
    if "state" in fields:
        fields["state_json"] = json.dumps(fields.pop("state"))
    if not fields:
        return
    cols = ", ".join(f"{k} = ?" for k in fields)
    conn = desk_db.get_connection(db)
    try:
        conn.execute(f"UPDATE voice_calls SET {cols} WHERE call_sid = ?", (*fields.values(), call_sid))
        conn.commit()
    finally:
        conn.close()


def add_turn(db: str, call_sid: str, who: str, text: str, confidence: float | None = None,
             now: str | None = None) -> None:
    text = (text or "").strip()
    if not text:
        return
    conn = desk_db.get_connection(db)
    try:
        conn.execute("INSERT INTO voice_turns (call_sid, at, who, text, confidence) VALUES (?, ?, ?, ?, ?)",
                     (call_sid, now or _now(), who, text[:4000], confidence))
        conn.commit()
    finally:
        conn.close()


def turns(db: str, call_sid: str) -> list:
    conn = desk_db.get_connection(db)
    try:
        return [dict(r) for r in conn.execute(
            "SELECT at, who, text, confidence FROM voice_turns WHERE call_sid = ? ORDER BY turn_id", (call_sid,))]
    finally:
        conn.close()


def forget_turns(db: str, call_sid: str) -> None:
    """The caller declined recording: keep only the fact, never the words."""
    conn = desk_db.get_connection(db)
    try:
        conn.execute("DELETE FROM voice_turns WHERE call_sid = ?", (call_sid,))
        conn.commit()
    finally:
        conn.close()


def finish(db: str, call_sid: str, outcome: str = "", *, now: str | None = None, **fields) -> None:
    c = get(db, call_sid)
    if not c:
        return
    end = now or _now()
    dur = None
    try:
        dur = int((dt.datetime.fromisoformat(end) - dt.datetime.fromisoformat(c["started_at"])).total_seconds())
    except ValueError:
        pass
    vals = {"ended_at": end, "duration_s": dur, **fields}
    if outcome and (not c.get("outcome") or c["outcome"] in ("", "hung_up")):
        vals["outcome"] = outcome
    update(db, call_sid, **vals)


def calls_from(db: str, number: str, since_iso: str) -> int:
    conn = desk_db.get_connection(db)
    try:
        return conn.execute("SELECT COUNT(*) FROM voice_calls WHERE from_number = ? AND started_at >= ?",
                            (number, since_iso)).fetchone()[0]
    finally:
        conn.close()


def transcript_text(db: str, call_sid: str, names: dict | None = None) -> str:
    names = names or {"caller": "Caller", "assistant": "Assistant", "system": "Note"}
    return "\n".join(f"{names.get(t['who'], t['who'])}: {t['text']}" for t in turns(db, call_sid))


def list_calls(db: str, *, limit: int = 50, outcome: str = "", number: str = "", since: str = "",
               ticket_id: str = "") -> list:
    q, args = "SELECT * FROM voice_calls WHERE 1 = 1", []
    if outcome:
        q += " AND outcome = ?"
        args.append(outcome)
    if number:
        q += " AND from_number LIKE ?"
        args.append(f"%{''.join(ch for ch in number if ch.isdigit())[-10:]}%")
    if since:
        q += " AND started_at >= ?"
        args.append(since)
    if ticket_id:
        q += " AND ticket_id = ?"
        args.append(ticket_id)
    q += " ORDER BY started_at DESC LIMIT ?"
    args.append(max(1, min(int(limit or 50), 500)))
    conn = desk_db.get_connection(db)
    try:
        rows = [dict(r) for r in conn.execute(q, args)]
    finally:
        conn.close()
    for r in rows:
        r.pop("state_json", None)
    return rows


def close_unfinished(db: str, minutes: int, *, now: dt.datetime | None = None) -> int:
    """Calls still with no outcome `minutes` after they started can't be live any more (the call-length
    limit is shorter) — the caller hung up and Twilio's status callback didn't arrive or came first.
    Mark them hung_up so 📞 Calls doesn't show "In progress" for ever (2026-11-29). Returns how many."""
    cutoff = ((now or dt.datetime.now(dt.timezone.utc)) - dt.timedelta(minutes=int(minutes))).isoformat(timespec="seconds")
    conn = desk_db.get_connection(db)
    try:
        cur = conn.execute("UPDATE voice_calls SET outcome = 'hung_up' "
                           "WHERE (outcome IS NULL OR outcome = '') AND started_at < ?", (cutoff,))
        conn.commit()
        return cur.rowcount or 0
    finally:
        conn.close()


def purge_old(db: str, days: int, *, now: dt.datetime | None = None) -> int:
    """Delete transcripts (turns) of calls older than `days`; 0 = keep. Returns calls purged."""
    if not days:
        return 0
    cutoff = ((now or dt.datetime.now(dt.timezone.utc)) - dt.timedelta(days=int(days))).isoformat(timespec="seconds")
    conn = desk_db.get_connection(db)
    try:
        old = [(r[0], r[1]) for r in conn.execute(
            "SELECT call_sid, recording_path FROM voice_calls WHERE started_at < ?", (cutoff,))]
        sids = [s for s, _p in old]
        for s, p in old:
            conn.execute("DELETE FROM voice_turns WHERE call_sid = ?", (s,))
            if p:                                   # the local voicemail copy goes with the call
                try:
                    Path(p).unlink(missing_ok=True)
                except OSError:
                    pass
        conn.execute("DELETE FROM voice_calls WHERE started_at < ?", (cutoff,))
        conn.commit()
        return len(sids)
    finally:
        conn.close()


def purge_for_ticket(db: str, ticket_id: str) -> None:
    conn = desk_db.get_connection(db)
    try:
        sids = [r[0] for r in conn.execute("SELECT call_sid FROM voice_calls WHERE ticket_id = ?", (ticket_id,))]
        for s in sids:
            conn.execute("DELETE FROM voice_turns WHERE call_sid = ?", (s,))
        conn.execute("DELETE FROM voice_calls WHERE ticket_id = ?", (ticket_id,))
        conn.commit()
    finally:
        conn.close()
