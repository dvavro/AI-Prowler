"""
desk_voicemail.py — "leave a message for a call back", 2026-11-27, David.

David: "I don't want to use Twilio's ... leave a message service. I want to use AI-Prowler where
I can leave a message, transcribe it and depending on what the topic is, that message can be
SMS text to an employee that handles that matter" ... "the ticket gets opened up and assigned
to that employee as well" ... "in the personal version everything gets routed to the owner".

Flow (spec: Leave a message for a call back):
  1. record_twiml(): <Record> with NO Twilio transcription, posting to /voice-recording.
  2. on_recording(): download the audio with the account credentials, keep it in the
     tickets folder, delete it from Twilio (the only copy is on this server).
  3. Transcribe locally (desk_transcribe, Whisper).
  4. The agent's AI returns {summary, topic, name, urgent}; the topic must be one of the
     Phone tab's topic names, anything else = no match.
  5. Route — server: the topic's employee, else its backup when the employee isn't
     available (HR clock-in / time off), else voice_unrouted_to (a person or a queue).
     Never the owner unless the owner was chosen. Personal: always the owner.
  6. Open the callback ticket ASSIGNED to whoever is texted, add the urgent-copy person as a
     watcher, attach the audio, add the transcript as an internal note, then text the
     assignee (and the urgent copy) from the business number.

The heavy part (download, Whisper, AI) runs in the background so Twilio gets its reply at once.
"""
from __future__ import annotations

import base64
import logging
import threading
import urllib.request
import xml.sax.saxutils as _sx
from pathlib import Path

import desk_db
import desk_rules as rules
import desk_voice_settings as vs
import desk_voice_store as store

log = logging.getLogger("desk_voicemail")

# ── hooks (ai_prowler_mcp installs the real ones; tests replace them) ──────────
fetch_fn = None        # fn(url) -> bytes
delete_fn = None       # fn(recording_sid) -> bool
background = True      # tests: False (process inline)


def _twilio_creds() -> tuple:
    try:
        from sms_backends import load_sms_config
        c = load_sms_config() or {}
        return c.get("twilio_account_sid", ""), c.get("twilio_auth_token", "")
    except Exception:  # noqa: BLE001
        return "", ""


def _auth_header() -> dict:
    sid, tok = _twilio_creds()
    if not (sid and tok):
        return {}
    return {"Authorization": "Basic " + base64.b64encode(f"{sid}:{tok}".encode()).decode()}


def _default_fetch(url: str) -> bytes:
    if not url.lower().startswith("https://api.twilio.com/"):
        raise ValueError("recording URL is not Twilio's")
    req = urllib.request.Request(url + ".wav", headers=_auth_header())
    with urllib.request.urlopen(req, timeout=60) as r:          # noqa: S310 — fixed Twilio host
        return r.read()


def _default_delete(recording_sid: str) -> bool:
    sid, _tok = _twilio_creds()
    if not (sid and recording_sid):
        return False
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Recordings/{recording_sid}.json"
    req = urllib.request.Request(url, method="DELETE", headers=_auth_header())
    try:
        with urllib.request.urlopen(req, timeout=30) as r:      # noqa: S310
            return 200 <= r.status < 300
    except Exception as e:  # noqa: BLE001
        log.warning("voicemail: couldn't delete recording %s from Twilio: %s", recording_sid, e)
        return False


def _fetch(url):
    return (fetch_fn or _default_fetch)(url)


def _delete(sid):
    return (delete_fn or _default_delete)(sid)


# ── TwiML ──────────────────────────────────────────────────────────────────────

def _say(text: str) -> str:
    return f"<Say>{_sx.escape(text)}</Say>"


# Every message prompt gives the three steps in order (2026-11-28, David): wait for the beep,
# leave the message, press # to end. "Pound key" is what # is called on a phone keypad.
BEEP_STEPS = "Please wait for the beep, then leave your message. When you're finished, press the pound key."


def record_twiml(settings: dict, base_url: str, *, prompt: str = "", done: str = "") -> str:
    """prompt: what to say before the beep (an employee's internal ticket names who it's for).
    (`done` is kept for callers; what's said afterwards comes from the call's state — done_for().)"""
    base = (base_url or "").rstrip("/")
    secs = int(settings.get("voice_voicemail_seconds", 120))
    return ("<?xml version='1.0' encoding='UTF-8'?><Response>"
            # 2026-12-01 (David): a caller who isn't an employee leaves their name, call-back number and the issue
            + _say(prompt or "Please leave your name, the best number to call you back, and what it's about. "
                   + BEEP_STEPS)
            + f"<Record maxLength=\"{secs}\" playBeep=\"true\" finishOnKey=\"#\" timeout=\"6\" "
              f"action=\"{base}/voice-recording-done\" recordingStatusCallback=\"{base}/voice-recording\" "
              "recordingStatusCallbackEvent=\"completed\"/>"
            + _say("We didn't get a message. Goodbye.") + "</Response>")


def done_twiml(internal: bool = False) -> str:
    text = ("Got it. I've filed the ticket and sent it to them. Goodbye." if internal
            else "Thank you. We got your message and someone will call you back. Goodbye.")
    return "<?xml version='1.0' encoding='UTF-8'?><Response>" + _say(text) + "<Hangup/></Response>"


def done_for(db: str, params: dict) -> str:
    """After the beep: an employee's internal ticket hears it's been sent; everyone else, the usual."""
    c = store.get(db, params.get("CallSid", "")) or {}
    return done_twiml(internal=bool((c.get("state") or {}).get("internal_to")))


# ── routing ────────────────────────────────────────────────────────────────────

def _available(uid: str) -> bool:
    import desk_routing
    return desk_routing._available(uid)


def route(settings: dict, topic: str, edition: str, need_phone: bool = True) -> dict:
    """{"assignee": user id or None, "queue_id": id or None, "why": text, "unrouted": bool}.
    Personal: always the owner. Server: topic employee → backup → unrouted handler.
    need_phone=False (website tickets, 2026-12-02): a website-only business may have no texting,
    so the topic person needn't have a mobile number — the ticket lands in their queue either way."""
    if edition == rules.SOLO:
        return {"assignee": "owner", "queue_id": None, "why": "personal mode: the owner", "unrouted": False,
                "via": "owner", "topic": topic or ""}
    row = next((r for r in vs.topics(settings)
                if r["name"].strip().lower() == (topic or "").strip().lower()), None)
    if row:
        for field in ("employee", "backup"):
            uid = str(row.get(field) or "").strip()
            if not uid:
                continue
            p = vs.person(uid)
            if p and (not need_phone or (p.get("phone") or "").strip()) and _available(uid):
                return {"assignee": uid, "queue_id": None, "unrouted": False,
                        "why": f"topic {row['name']}: {field}", "via": field, "topic": row["name"]}
    target = str(settings.get("voice_unrouted_to") or "").strip()
    why = (f"topic {row['name']}: nobody available" if row else
           f"no matching topic ({topic or 'none'})")
    base = {"unrouted": True, "via": "default", "topic": row["name"] if row else ""}
    if target.startswith("queue:"):
        return {**base, "assignee": None, "queue_id": target[6:], "why": why + " → the Default queue"}
    if target:
        return {**base, "assignee": target, "queue_id": None, "why": why + " → the Default person"}
    return {**base, "assignee": None, "queue_id": None, "why": why + " → no Default set"}


def route_label(r: dict, info: dict = None, *, callback: bool = False) -> str:
    """A short, plain check of the AI's routing — on the ticket and in the text (2026-11-28, David:
    "indicate a topic match or Default … for debugging and as a check of the AI routing health").
      TOPIC MATCH: Billing and payments
      TOPIC MATCH: Billing and payments (backup — the employee is away)
      DEFAULT: the AI picked "Pool repair", which isn't a topic
      DEFAULT: no topic fit the message
      DEFAULT: Billing and payments — nobody free
      DEFAULT: the AI couldn't read the message (…)
      DEFAULT: call-back request"""
    info = info or {}
    via = r.get("via", "")
    if via == "internal":
        return "INTERNAL: an employee's message for a co-worker"
    if via == "owner":
        return "PERSONAL: everything goes to the owner"
    if via == "employee":
        return f"TOPIC MATCH: {r.get('topic')}"
    if via == "backup":
        return f"TOPIC MATCH: {r.get('topic')} (backup — the employee is away)"
    if callback:
        why = "call-back request"
    elif info.get("heard_poorly"):
        why = "the assistant couldn't understand the caller (background noise?) - listen to the recording"
    elif r.get("topic"):
        why = f"{r['topic']} — nobody free"
    elif info.get("no_words"):
        why = "no words to read (no transcript)"
    elif info.get("ai") is False:
        why = "the AI couldn't read the message" + (f" ({info['why']})" if info.get("why") else "")
    elif info.get("ai_topic"):
        why = f"the AI picked \"{info['ai_topic']}\", which isn't a topic that's on"
    else:
        why = "no topic fit the message"
    who = "" if r.get("assignee") or r.get("queue_id") else " — no Default set, nobody has it"
    return f"DEFAULT: {why}{who}"


def text_people(settings: dict, edition: str, uids: list, text: str) -> list:
    """The one text for a phone ticket (voicemail, internal ticket or call-back). Off when the
    Phone tab's "Text the person…" box is clear (voice_text_people). Personal: the owner's
    'My mobile for text alerts'. Server: each person's mobile, never twice to one number.
    Returns the ids texted."""
    import desk_alerts
    if not settings.get("voice_text_people", True):
        return []
    if edition == rules.SOLO:
        phone = (settings.get("alert_phone") or "").strip()
        return ["owner"] if phone and desk_alerts.send_direct("sms", phone, "", text) else []
    out, seen = [], set()
    for uid in uids:
        p = vs.person(uid) or {}
        ph = desk_db._norm_phone(p.get("phone") or "")
        if ph and ph not in seen and desk_alerts.send_direct("sms", p["phone"], "", text):
            seen.add(ph)
            out.append(uid)
    return out


def internal_texts(settings: dict, pairs: list) -> list:
    """An employee's internal ticket from the phone: each (user id, text) gets its own text when the
    Service Desk's "New tickets also alert by text (SMS)" (sms_fallback_default) is on — never two to
    one mobile. Returns the ids texted."""
    import desk_alerts
    if not settings.get("sms_fallback_default"):
        return []
    out, seen = [], set()
    for uid, text in pairs:
        p = vs.person(uid) if uid else None
        ph = desk_db._norm_phone((p or {}).get("phone") or "")
        if ph and ph not in seen and desk_alerts.send_direct("sms", p["phone"], "", text[:600]):
            seen.add(ph)
            out.append(uid)
    return out


def add_watcher(db: str, tid: str, person: dict | None) -> bool:
    """Put a team member on the ticket's watchers (emailed on every change of state). Watchers are
    kept by email address, so someone with no email on file can't be added."""
    if not person or not (person.get("email") or "").strip():
        return False
    try:
        conn = desk_db.get_connection(db)
        try:
            conn.execute("INSERT OR IGNORE INTO ticket_watchers (ticket_id, email, name, added_at, added_by) "
                         "VALUES (?, ?, ?, datetime('now'), 'agent')", (tid, person["email"].strip(),
                                                                       person.get("name", "")))
            conn.commit()
        finally:
            conn.close()
        return True
    except Exception as e:  # noqa: BLE001
        log.warning("voicemail: watcher not added: %s", e)
        return False


# ── the AI's reading of the message ───────────────────────────────────────────

def classify(db: str, settings: dict, edition: str, transcript: str, business: str = "") -> dict:
    """{"summary","topic","name","urgent"} — topic "" unless it's one of the table's names."""
    import desk_voice_ai as vai
    names = [r["name"] for r in vs.topics(settings)] if edition == rules.BUSINESS else []
    topic_lines = "\n".join(f"- {r['name']}: {r.get('listen', '')}" for r in vs.topics(settings)) if names else ""
    system = ("You read a customer's voicemail for a small service business"
              + (f" ({business})" if business else "") + " and answer ONLY with JSON: "
              '{"summary": "one short line", "topic": "<exact topic name or empty>", '
              '"name": "<caller name if they said it, else empty>", "urgent": true|false}. '
              "Urgent means a safety issue, damage, or something that can't wait a day.")
    if names:
        system += ("\nChoose the topic ONLY from this list, using the exact name; if none fits, "
                   "use an empty string:\n" + topic_lines)
    reply, why = vai.ask_json(db, settings, edition, system, f"Voicemail transcript:\n{transcript[:6000]}",
                              what="voicemail")
    out = {"summary": "", "topic": "", "name": "", "urgent": False, "ai": bool(reply), "why": why}
    if reply:
        out["summary"] = str(reply.get("summary") or "").strip()[:200]
        out["name"] = str(reply.get("name") or "").strip()[:80]
        out["urgent"] = bool(reply.get("urgent") is True)
        t = str(reply.get("topic") or "").strip()
        out["ai_topic"] = t[:80]                       # what the AI said, even if it isn't a topic (routing check)
        out["topic"] = next((n for n in names if n.lower() == t.lower()), "")
    if not out["summary"]:
        words = transcript.strip()
        out["summary"] = (words[:117] + "…") if len(words) > 120 else words
    return out


# ── processing ─────────────────────────────────────────────────────────────────

def on_recording(db: str, params: dict, *, edition: str, base_url: str = "", business: str = "") -> None:
    """recordingStatusCallback: start processing (in the background unless tests say not)."""
    if (params.get("RecordingStatus") or "completed") != "completed":
        return
    args = (db, params.get("CallSid", ""), params.get("RecordingUrl", ""), params.get("RecordingSid", ""),
            params.get("RecordingDuration", ""))
    kw = {"edition": edition, "base_url": base_url, "business": business}
    if background:
        threading.Thread(target=_safe_process, args=args, kwargs=kw, daemon=True,
                         name="voicemail-" + (params.get("CallSid") or "")[-6:]).start()
    else:
        process(*args, **kw)


def _safe_process(*a, **kw):
    try:
        process(*a, **kw)
    except Exception as e:  # noqa: BLE001
        log.exception("voicemail processing failed: %s", e)


def _contact_for(db: str, number: str, name: str):
    phone = desk_db._norm_phone(number)
    if not phone:
        return None
    return desk_db.upsert_contact(db, name=name or "", phone=phone, contact_type="customer",
                                  actor={"id": "phone", "role": "customer"})


def _agent_actor(settings: dict) -> dict:
    import desk_agent
    return desk_agent.actor(settings)


def process(db: str, call_sid: str, recording_url: str, recording_sid: str, duration="", *,
            edition: str, base_url: str = "", business: str = "") -> dict:
    """Download → delete from Twilio → transcribe → classify → route → ticket → texts."""
    import desk_alerts
    import desk_transcribe
    s = desk_db.get_settings(db)
    call = store.get(db, call_sid) or store.start(db, call_sid, kind="voicemail")
    from_number = call.get("from_number", "")
    store.update(db, call_sid, kind="voicemail" if call.get("kind") != "call" else "call")

    # 2. audio: download, keep, delete from Twilio
    audio = b""
    try:
        audio = _fetch(recording_url) if recording_url else b""
    except Exception as e:  # noqa: BLE001
        log.warning("voicemail: download failed: %s", e)
    if audio and recording_sid:
        _delete(recording_sid)
    folder = desk_db.root_for(db) / "voicemail"
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / f"{call_sid or 'message'}.wav"
    if audio:
        path.write_bytes(audio)

    # 3. transcribe locally
    transcript, t_status, t_why = "", "not transcribed", ""
    if audio:
        try:
            try:                                             # team names, spelled right (2026-11-29)
                names = ", ".join(u["name"] for u in vs._team() if u.get("name"))
            except Exception:  # noqa: BLE001 — a hint is optional
                names = ""
            transcript = desk_transcribe.transcribe(str(path), s.get("voice_whisper_model", "base.en"),
                                                    hint=f"Names: {names}." if names else "")
            t_status = "transcribed" if transcript else "empty"
        except Exception as e:  # noqa: BLE001 (Unavailable / Failed)
            log.warning("voicemail: transcription unavailable: %s", e)
            t_status, t_why = "not transcribed", str(e)[:300]   # the reason goes on the ticket (internal)
    else:
        t_status = "no audio"
    if transcript:
        store.add_turn(db, call_sid, "caller", transcript)

    # 4. read it
    info = (classify(db, s, edition, transcript, business) if transcript
            else {"summary": "", "topic": "", "name": "", "urgent": False, "no_words": True})
    # 5. route
    r = route(s, info["topic"] if transcript else "", edition)
    # an employee calling (desk_voice._staff_step): their message is an internal ticket for the
    # employee they named — assigned to them and texted — and the caller is never a customer contact
    cst = call.get("state") or {}
    staff = vs.person(cst.get("staff", "")) if edition == rules.BUSINESS and cst.get("staff") else None
    internal_to = cst.get("internal_to") if staff else ""
    if internal_to:
        to = vs.person(internal_to) or {}
        r = {"assignee": internal_to, "queue_id": None, "unrouted": False, "via": "internal", "topic": "",
             "why": f"internal ticket from {staff.get('name', 'an employee')} for {to.get('name', internal_to)}"}
    elif cst.get("menu_topic"):
        # 2026-12-01: the caller pressed a key for a topic - their message goes to that topic's employee
        r = route(s, cst["menu_topic"], edition)
        r["why"] = f"keypad {cst.get('menu_key', '')}: {r['why']}"
    elif cst.get("heard_poorly"):
        # 2026-12-01 (David): the assistant couldn't understand the caller over the noise - the recording goes to
        # the Default person (whatever the transcript made of it)
        r = route(s, "", edition)
        r["why"] = "the assistant couldn't understand the caller on the call → " + r["why"].split("→")[-1].strip()
        info = {**info, "heard_poorly": True}
    label = route_label(r, info)

    # 6. ticket — assigned to whoever is texted
    contact = None
    if not staff:
        try:
            contact = _contact_for(db, from_number, info.get("name", ""))
        except Exception as e:  # noqa: BLE001
            log.warning("voicemail: contact not saved: %s", e)
    who = ((staff or {}).get("name") or info.get("name") or (contact or {}).get("name") or from_number
           or "unknown caller")
    if internal_to:
        title = f"Internal from {who}: {info['summary'] or 'phone message'}"[:120]
    else:
        title = f"Voicemail: {info['summary'] or 'call back ' + who}"[:120]
    desc_lines = [f"Voicemail from {who} ({from_number or 'no caller ID'}).",
                  f"Transcript ({t_status}): {transcript or '-'}"]
    actor = _agent_actor(s)
    kind = rules.EXTERNAL if contact else rules.INTERNAL
    ticket = desk_db.create_ticket(
        db, title=title, kind=kind, actor=actor, edition=edition, description="\n".join(desc_lines)[:5000],
        priority="P2" if info.get("urgent") else "P3", source="phone",
        contact_id=(contact or {}).get("contact_id"), assignee=r["assignee"],
        queue_id=r["queue_id"], sms_fallback=False)
    tid = ticket["ticket_id"]
    assignee = ticket.get("assignee") or r["assignee"]

    # The audio goes on the ticket when "Keep the voicemail audio" is on — and always when it
    # couldn't be transcribed, so the message is never lost. (The local copy stays either way
    # for the call card; it's removed with the call when transcripts expire.)
    # 2026-12-01 (David): and always for an employee's ticket for a co-worker and for a call the assistant couldn't
    # understand - the person it goes to can listen to what was said, whatever the transcript made of it
    if audio and (s.get("voice_save_audio") or t_status != "transcribed" or internal_to or cst.get("heard_poorly")):
        try:
            import desk_attachments
            desk_attachments.store_attachment(db, tid, audio, "voicemail.wav", actor=actor, edition=edition,
                                              visibility="internal")
        except Exception as e:  # noqa: BLE001
            log.warning("voicemail: audio not attached: %s", e)
    try:
        desk_db.add_message(db, tid, f"🧭 AI routing: {label}\n(detail: {r['why']})",
                            actor=actor, edition=edition, visibility="internal", channel="voice")
    except Exception as e:  # noqa: BLE001
        log.warning("voicemail: routing note not added: %s", e)
    try:
        desk_db.add_message(db, tid, "📞 Voicemail transcript:\n" + (transcript or f"({t_status})")
                            + (f"\nWhy: {t_why}\nThe recording is attached." if t_why else ""),
                            actor=actor, edition=edition, visibility="internal", channel="voice")
    except Exception as e:  # noqa: BLE001
        log.warning("voicemail: transcript note not added: %s", e)

    urgent_to = str(s.get("voice_urgent_to") or "").strip() if edition == rules.BUSINESS else ""
    if info.get("urgent") and urgent_to:
        add_watcher(db, tid, vs.person(urgent_to))
    if internal_to:                                    # the employee who called watches their own ticket
        add_watcher(db, tid, staff)

    # texts: the assignee (and the urgent copy)
    link = (base_url or "").rstrip("/")
    link = f" {link}/desk/#{tid}" if link else ""
    flag = "URGENT " if info.get("urgent") else ""
    if internal_to:
        # 2026-11-29 (David): an employee's ticket for a co-worker texts BOTH of them — the assigned
        # employee and the caller (who also watches it) — when Service Desk ⚙ General → "New tickets
        # also alert by text (SMS)" is on. Off: no texts; they see it in the app (and email).
        summary = info["summary"] or "please listen to the message"
        to_name = (vs.person(internal_to) or {}).get("name") or internal_to
        texted = internal_texts(s, [
            (internal_to, f"{flag}Internal ticket {tid} from {who}: {summary}.{link}"),
            (urgent_to if info.get("urgent") else "", f"{flag}Internal ticket {tid} from {who} for {to_name}: "
                                                      f"{summary}.{link}"),
            (staff.get("id", ""), f"Your ticket {tid} for {to_name} is filed and assigned to them: {summary}. "
                                  f"You're watching it.{link}"),
        ])
    else:
        text = (f"{flag}Voicemail from {who} ({from_number or 'no caller ID'}): "
                f"{info['summary'] or 'please listen and call back'}. Call back.{link}")
        if edition == rules.BUSINESS:                   # the routing check rides along (server: topics)
            text = f"{text} [{label}]"
        text = text[:600]
        targets = [assignee] if assignee else []
        if info.get("urgent") and urgent_to and urgent_to not in targets:
            targets.append(urgent_to)
        texted = text_people(s, edition, targets, text)

    outcome = "unrouted" if r["unrouted"] else "voicemail"
    store.finish(db, call_sid, outcome, ticket_id=tid, summary=info["summary"], topic=info["topic"],
                 urgent=int(bool(info.get("urgent"))), recording_path=str(path) if audio else None,
                 transcript_status=t_status, routed_to=",".join(texted) or (assignee or r.get("queue_id") or ""),
                 contact_id=(contact or {}).get("contact_id"))
    return {"ticket_id": tid, "assignee": assignee, "queue_id": r["queue_id"], "texted": texted,
            "topic": info["topic"], "urgent": bool(info.get("urgent")), "transcript": transcript,
            "status": t_status, "why": r["why"], "route": label}
