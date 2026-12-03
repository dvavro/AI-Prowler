"""Phone assistant — who can see which calls, and the shapes the app / Phone tab / MCP tools show.

Spec → "Seeing the transcript": the owner and managers see every call; other staff see only calls
tied to a ticket they can already see; customers and subcontractors see none (their portal shows
the ticket, not the transcript). A call the caller asked not to record has no transcript to show.
"""
from __future__ import annotations

import desk_db
import desk_rules as rules
import desk_voice_settings as vs
import desk_voice_store as store

OUTCOME_WORDS = {
    "ticket_filed": "Ticket filed", "added_to_ticket": "Added to a ticket", "status_given": "Status given",
    "transferred": "Transferred", "voicemail": "Voicemail", "unrouted": "Voicemail (Default — no topic)",
    "callback": "Call back", "quote_agreed": "Quote agreed (waiting for your approval)",
    "declined": "Didn't want to be recorded", "hung_up": "Hung up", "off": "Phone off", "rate_limited": "Too many calls", "": "In progress",
}


def _sees_all(actor) -> bool:
    return rules.normalize_actor(actor)["role"] in (rules.OWNER, rules.MANAGER)


def _visible(db, call, actor, edition) -> bool:
    if rules.is_external(actor):
        return False
    if _sees_all(actor):
        return True
    tid = call.get("ticket_id")
    return bool(tid) and desk_db.get_ticket(db, tid, actor=actor, edition=edition) is not None


def _row(c) -> dict:
    return {"call_sid": c["call_sid"], "kind": c.get("kind") or "", "from": c.get("from_number") or "",
            "started_at": c.get("started_at") or "", "duration_s": c.get("duration_s"),
            "outcome": c.get("outcome") or "", "outcome_words": OUTCOME_WORDS.get(c.get("outcome") or "",
                                                                                    c.get("outcome") or ""),
            "summary": c.get("summary") or "", "topic": c.get("topic") or "", "urgent": bool(c.get("urgent")),
            "declined": bool(c.get("declined")), "ticket_id": c.get("ticket_id") or "",
            "routed_to": c.get("routed_to") or "", "has_audio": bool(c.get("recording_path")),
            "transcript_status": c.get("transcript_status") or ""}


def list_calls(db, actor, edition, *, limit=50, outcome="", number="", since="", ticket_id=""):
    if rules.is_external(actor):
        raise desk_db.NotFoundError("not found")
    try:                                   # nothing can still be live past the call-length limit (+5 min)
        limit_min = int(desk_db.get_settings(db).get("voice_max_call_minutes") or 10)
        store.close_unfinished(db, limit_min + 5)
    except Exception:  # noqa: BLE001
        pass
    rows = store.list_calls(db, limit=max(1, min(int(limit or 50), 500)), outcome=outcome or None,
                            number=number or None, since=since or None, ticket_id=ticket_id or None)
    return [_row(c) for c in rows if _visible(db, c, actor, edition)]


def get_call(db, call_sid, actor, edition) -> dict:
    c = store.get(db, call_sid)
    if c is None or not _visible(db, c, actor, edition):
        raise desk_db.NotFoundError(f"no call {call_sid} that you can see")
    out = _row(c)
    out["turns"] = [] if c.get("declined") else [
        {"at": t["at"], "who": t["who"], "text": t["text"], "confidence": t.get("confidence")}
        for t in store.turns(db, call_sid)]
    out["note"] = ("The caller asked not to be recorded, so no transcript was kept." if c.get("declined")
                   else "")
    return out


def transcript_text(db, call_sid, actor, edition) -> str:
    c = get_call(db, call_sid, actor, edition)
    if c["declined"]:
        return c["note"]
    head = f"Call {c['call_sid']} from {c['from'] or 'unknown'} at {c['started_at']} — {c['outcome_words']}"
    if c["ticket_id"]:
        head += f" — ticket {c['ticket_id']}"
    lines = [head] + [f"[{t['at'][11:19]}] {'Caller' if t['who'] == 'caller' else 'Assistant'}: {t['text']}"
                      for t in c["turns"]]
    # 2026-12-01: why turns weren't understood (nothing heard, or the AI's own error) - for diagnosing calls
    whys = ((store.get(db, call_sid) or {}).get("state") or {}).get("miss_why") or []
    if whys:
        lines.append("Why turns weren't understood: " + " | ".join(whys))
    return "\n".join(lines)


def phone_settings(db, edition, team=()) -> dict:
    """What the 📞 Phone tab needs: the voice_ settings, the team people who can take texts, and
    whether routing applies (business edition only — personal mode sends everything to the owner)."""
    s = desk_db.get_settings(db)
    business = edition == rules.BUSINESS
    shown = {k: s.get(k, v) for k, v in vs.DEFAULTS.items()}
    if not business:
        for k in ("voice_unrouted_to", "voice_urgent_to", "voice_topics"):
            shown.pop(k, None)
    people = [{"id": u.get("id", ""), "name": u.get("name", ""), "role": u.get("role", ""),
               "has_phone": bool((u.get("phone") or "").strip())} for u in (team or [])] if business else []
    return {"settings": shown, "business": business, "people": people,
            "whisper": _whisper_state(), "default_topics": [t["name"] for t in vs.DEFAULT_TOPICS] if business else []}


def _whisper_state() -> str:
    try:
        import desk_transcribe
        return "ready" if desk_transcribe.available()[0] else "not installed"
    except Exception:  # noqa: BLE001
        return "not installed"
