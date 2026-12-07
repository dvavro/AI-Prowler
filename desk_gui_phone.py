"""AI-Prowler → Service Desk → 📞 Phone — the phone assistant's settings tab (2026-11-27).

Spec: "AI-Prowler Voice Service Desk with Twilio — Design Spec" → "The 📞 Phone tab".
  • Answer calls: off / take messages only / AI assistant, greeting, transfer number and hours,
    voicemail, limits, natural voice (ConversationRelay).
  • How it helps callers: pricing style, how far it may come down, when unsure, repeat
    customers, house rules.
  • Messages and routing (server only): the unrouted handler, the urgent copy, and at least
    10 topics each with an employee and a backup from the server's team. Personal mode sends
    every message to the owner, so this part is hidden.
  • Transcripts: how long to keep them, keep audio, the Whisper model.
  • Try it (a pretend call that writes nothing) and Test my phone setup.
There is no practice mode: the phone is either on or off.

Everything except build_phone_tab() is plain Python so it can be unit tested without a screen.
"""
from __future__ import annotations

import json
import re
import threading
from pathlib import Path

import desk_db
import desk_rules as rules
import desk_voice_settings as vs

MODE_LABELS = (("off", "Off — Twilio's own handling"), ("messages", "Take messages only (voicemail)"),
               ("assistant", "AI assistant answers"))
NEGOTIATION_LABELS = (("firm", "Firm — list price only"),
                      ("plans_first", "Offer plan discounts, pass other offers to me"),
                      ("counteroffers", "Counteroffers, down to my floor price"))
UNSURE_LABELS = (("callback", "File a call-back ticket"), ("transfer", "Transfer to a person"))
WHISPER_LABELS = (("tiny.en", "Tiny — fastest"), ("base.en", "Base — good (default)"),
                  ("small.en", "Small — better, slower"), ("medium.en", "Medium — best, slowest"))
NOBODY = "— choose someone —"
INSTALL_ASK = ("Install Whisper, the voicemail transcriber, on this PC?\n\n"
               "It downloads up to about 100 MB of Python packages now (the speech model, about 150 MB more, "
               "comes with the first voicemail). It takes a few minutes; you can keep working.\n\n"
               "Nothing else in AI-Prowler changes. If it doesn't finish, voicemails are still filed "
               "with the recording attached.")


def whisper_label(installed: bool) -> str:
    return "  Whisper installed" if installed else "  Whisper not installed — voicemails won't be transcribed"

INT_FIELDS = ("voice_negotiation_steps", "voice_transcript_days", "voice_voicemail_seconds",
              "voice_max_call_minutes", "voice_calls_per_hour", "voice_speech_wait", "voice_retries")
BOOL_FIELDS = ("voice_voicemail", "voice_repeat_customers", "voice_save_audio", "voice_relay", "voice_text_people",
               "voice_menu", "voice_staff_as_customer", "voice_same_for_all")
TEXT_FIELDS = ("voice_greeting", "voice_transfer_number", "voice_house_rules")

# 2026-12-02 (David: hover help so the user can decide when and why to turn on Natural voice)
RELAY_HELP = (
    "Natural voice (Twilio ConversationRelay)\n\n"
    "OFF — standard voice: Twilio's older text-to-speech voice. The caller must wait for the assistant to "
    "finish talking, and there's a short pause after each thing they say.\n\n"
    "ON — natural voice: a newer, more human-sounding voice. Callers can interrupt mid-sentence and it "
    "stops to listen, replies come faster, and the call feels like talking to a person. The whole call "
    "runs over one live connection, so a slow step is less likely to end the call with "
    "\"application error\".\n\n"
    "Turn it on when: customers call this line, and you want them to stay on and book rather than hang up "
    "on a robot.\n"
    "Leave it off when: you want the lowest cost per minute, or you haven't done the Twilio step below.\n\n"
    "Before turning it on — accept Twilio's AI/ML terms (required):\n"
    "  1. Log in to the Twilio Console (console.twilio.com).\n"
    "  2. Go to Communications → Voice → Settings.\n"
    "  3. Open the Privacy & Security tab and scroll to the bottom.\n"
    "  4. Tick \"I understand use of these features is subject to the Predictive and Generative AI/ML "
    "Features Addendum\" and click Save.\n"
    "  If that box isn't ticked, Twilio refuses natural voice and every call quietly uses the standard "
    "voice (Twilio's error log shows error 95250). Ticking it agrees to Twilio's AI terms for the whole "
    "Twilio account, including subaccounts.\n\n"
    "Cost (Twilio US prices, Dec 2026 — check twilio.com/voice/pricing, they change):\n"
    "  • Both: incoming call minutes, about $0.0085 a minute on a local number.\n"
    "  • Standard voice: speech recognition, $0.02 for each time the caller speaks (per 15 seconds "
    "of listening) — about 2–3 times a minute, so roughly $0.04–$0.06 a minute.\n"
    "  • Natural voice: $0.07 a minute for the whole call (speech recognition and voice included).\n"
    "  • A typical 4-minute booking call: about $0.20–$0.28 standard, about $0.31 natural — roughly "
    "4–12 cents more a call.\n"
    "  • 100 such calls a month: about $20–$28 standard vs about $31 natural.\n"
    "  • The AI's own cost (your Agent API Key) is the same either way.\n"
    "  At 100 calls a month the difference is about $4–$12 a month — one extra booked job covers "
    "months of it.\n\n"
    "Employees and customers both get it. If it can't start for any reason, the call falls back to the "
    "standard voice instead of failing.")


# ── the server's team (same ids the server gives users at sign-in) ─────────────

def _slug(name: str) -> str:
    s = re.sub(r"[\s_]+", "-", name.strip().lower())
    s = re.sub(r"[^a-z0-9-]", "", s)
    return re.sub(r"-+", "-", s).strip("-") or "unknown-user"


def team_people(users_path: str | Path | None = None) -> list:
    """Active users from users.json: id, name, role, phone. (Never reads or returns tokens.)"""
    p = Path(users_path) if users_path else Path.home() / ".ai-prowler" / "users.json"
    try:
        data = json.loads(p.read_text(encoding="utf-8-sig"))
    except Exception:  # noqa: BLE001
        return []
    out = []
    for rec in ((data or {}).get("users") or {}).values():
        if not isinstance(rec, dict):
            continue
        if str(rec.get("status", "active") or "active").strip().lower() != "active":
            continue
        nm = str(rec.get("name") or "").strip()
        if nm:
            out.append({"id": _slug(nm), "name": nm, "role": str(rec.get("role") or "field_crew"),
                        "email": str(rec.get("email") or "").strip(),
                        "phone": str(rec.get("cell_phone") or rec.get("phone") or "").strip()})
    return out


NO_EMPLOYEE = "— nobody: use the Default —"     # a topic with no employee sends its messages to the Default
NO_BACKUP = "— no backup —"
NO_URGENT = "— nobody —"


def person_choices(team: list, queues: list = (), *, allow_queue: bool = False, empty: str = NOBODY) -> list:
    """[(value, label)] for a person picker: "" first (labelled `empty`), then people (flagging no
    mobile), then queues."""
    out = [("", empty)]
    for u in team:
        label = u["name"] + ("" if (u.get("phone") or "").strip() else "  (no mobile — can't be texted)")
        out.append((u["id"], label))
    if allow_queue:
        out += [(f"queue:{q['queue_id']}", f"Queue: {q.get('name') or q['queue_id']}") for q in queues]
    return out


# ── load / save ────────────────────────────────────────────────────────────────

def load(db: str, edition: str) -> dict:
    s = desk_db.get_settings(db)
    vals = {k: s.get(k, v) for k, v in vs.DEFAULTS.items()}
    if not vals.get("voice_topics"):
        vals["voice_topics"] = [dict(t, employee="", backup="") for t in vs.DEFAULT_TOPICS]
    return vals


def form_to_values(form: dict, edition: str) -> dict:
    """Screen strings → typed settings. Raises ValueError with a plain message."""
    out = {}
    for k in ("voice_mode", "voice_voice", "voice_negotiation", "voice_when_unsure", "voice_whisper_model",
              "voice_speech_model"):
        if k in form:
            out[k] = str(form[k])
    for k in TEXT_FIELDS:
        if k in form:
            out[k] = str(form[k] or "").strip()
    for k in BOOL_FIELDS:
        if k in form:
            out[k] = bool(form[k])
    for k in INT_FIELDS:
        if k in form:
            try:
                out[k] = int(str(form[k]).strip())
            except ValueError:
                raise ValueError(f"{_nice(k)} must be a whole number") from None
    if "voice_transfer_hours" in form:
        try:
            a, b = (int(str(x).strip()) for x in form["voice_transfer_hours"])
        except (ValueError, TypeError):
            raise ValueError("transfer hours must be whole hours, like 8 and 17") from None
        out["voice_transfer_hours"] = [a, b]
    if edition == rules.BUSINESS:
        for k in ("voice_unrouted_to", "voice_urgent_to"):
            if k in form:
                out[k] = str(form[k] or "")
        if "voice_topics" in form:
            out["voice_topics"] = [
                {"name": str(t.get("name") or "").strip(), "listen": str(t.get("listen") or "").strip(),
                 "employee": str(t.get("employee") or ""), "backup": str(t.get("backup") or ""),
                 "on": t.get("on", True) is not False, "key": str(t.get("key") or "").strip()}
                for t in form["voice_topics"] if str(t.get("name") or "").strip()]
    return out


def _nice(key: str) -> str:
    return key.replace("voice_", "").replace("_", " ")


def save(db: str, form: dict, edition: str, team: list | None = None,
         baseline: dict | None = None) -> tuple[bool, str]:
    """Save the whole tab at once (so combined rules — e.g. voicemail needs an unrouted handler —
    are checked together). team: the server's people, used to check pickers.
    baseline: what the tab showed when it opened - only what the user changed since then is written, so a tab
    opened earlier doesn't undo a change made in the other tab (Phone and Web forms share the routing)."""
    try:
        values = form_to_values(form, edition)
    except ValueError as e:
        return False, f"Not saved: {e}."
    # Write only what really changed (2026-11-28, full regression: saving the tab untouched rewrote the
    # built-in topics with blank employee/backup and "on", which counted as a change nobody made).
    current = desk_db.get_settings(db)
    values = {k: v for k, v in values.items() if _same_form(k, current.get(k)) != _same_form(k, v)}
    if baseline is not None:
        values = {k: v for k, v in values.items() if k not in baseline or _same_form(k, baseline.get(k)) != _same_form(k, v)}
    mode = dict(MODE_LABELS).get(values.get("voice_mode", current.get("voice_mode", "")), "")
    if not values:
        return True, "Phone settings saved (nothing changed)." + (f" Calls: {mode}." if mode else "")
    old = vs.team_fn
    if team is not None:
        vs.team_fn = lambda: team
    try:
        desk_db.set_settings(db, values, edition=edition)
    except desk_db.DeskError as e:
        return False, f"Not saved: {e}."
    finally:
        vs.team_fn = old
    return True, "Phone settings saved." + (f" Calls: {mode}." if mode else "")


def _same_form(key: str, value):
    """A value in the one shape the tab saves, so 'unchanged' compares equal: topic rows get blank
    employee/backup and on=True when missing; text is stripped; lists stay lists."""
    if key == "voice_topics":
        return [(str(t.get("name") or "").strip(), str(t.get("listen") or "").strip(),
                 str(t.get("employee") or ""), str(t.get("backup") or ""), t.get("on", True) is not False,
                 str(t.get("key") or "").strip())
                for t in (value or []) if str(t.get("name") or "").strip()]
    if isinstance(value, str):
        return value.strip()
    if isinstance(value, tuple):
        return list(value)
    return value


# ── Test my phone setup ────────────────────────────────────────────────────────

def setup_check(db: str, edition: str, *, base: str = "", sms_config: dict | None = None,
                team: list | None = None) -> list:
    """[(ok, line)] — what's ready and what's missing. Places no call and sends nothing."""
    s = desk_db.get_settings(db)
    lines = []
    if edition == rules.BUSINESS:
        # employees are recognised by the mobile number on their team record (2026-11-28: Jamie)
        team = team_people() if team is None else team
        known = [u["name"] for u in team if (u.get("phone") or "").strip()]
        missing = [u["name"] for u in team if not (u.get("phone") or "").strip()]
        lines.append((not missing, f"Employees greeted by name when they call: {', '.join(known) or 'nobody yet'}"
                      + (f" — no mobile number on file for {', '.join(missing)} (add it in the Admin tab)"
                         if missing else "")))
    if sms_config is None:
        try:
            import sms_backends
            sms_config = sms_backends.load_sms_config() or {}
        except Exception:  # noqa: BLE001
            sms_config = {}
    has_twilio = bool(sms_config.get("twilio_account_sid")) and bool(sms_config.get("twilio_auth_token"))
    lines.append((has_twilio, "Twilio account and auth token saved (Settings → 📱 SMS / Text Messaging)" if has_twilio
                  else "Twilio account / auth token not saved — run 🧙 Twilio setup wizard in Settings → 📱 SMS / "
                       "Text Messaging"))
    lines.append((bool(base), f"Public address: {base}" if base
                  else "No public address yet — the remote access tunnel must be set up first"))
    if base:
        lines.append((True, f"In Twilio → your number → Voice → 'A call comes in': Webhook, HTTP POST, "
                            f"{base}/voice-webhook; 'Call status changes': {base}/voice-status (the Twilio setup "
                            "wizard sets both and checks them in its step 9)"))
    mode = s.get("voice_mode", "off")
    lines.append((mode != "off", "Calls: " + dict(MODE_LABELS).get(mode, mode)))
    if mode == "assistant":
        num = s.get("voice_transfer_number", "")
        lines.append((bool(num), f"Transfer number: {num}" if num else "No transfer number set"))
        try:
            import desk_voice_ai
            ok, why = desk_voice_ai.ready(s, edition)
        except Exception as e:  # noqa: BLE001
            ok, why = False, str(e)
        lines.append((ok, "The AI is ready (Agent API Key)" if ok else f"The AI can't answer yet: {why}"))
        if s.get("voice_relay"):
            lines.append((True, "Natural voice is on — needs Twilio's AI/ML Features Addendum accepted "
                                "(Twilio Console → Voice → Settings → Privacy & Security, tick the box, Save)"))
    if mode == "messages" or s.get("voice_voicemail"):
        try:
            import desk_transcribe
            w = desk_transcribe.available()[0]          # (ok, reason) — the pair itself is always truthy
        except Exception:  # noqa: BLE001
            w = False
        lines.append((w, "Voicemail transcriber (Whisper) installed" if w else
                      "Whisper isn't installed — voicemails are filed 'not transcribed'; click Install Whisper "
                      "(AI Phone → Transcripts and recordings)"))
        if edition == rules.BUSINESS:
            u = s.get("voice_unrouted_to", "")
            lines.append((bool(u), f"Default (no topic matched) goes to: {u}" if u else
                          "Choose the Default person — who gets a message no topic fits"))
            empty = [t["name"] for t in vs.topics(s) if not t.get("employee")]
            lines.append((not empty, "Every topic has an employee" if not empty else
                          "No employee yet for: " + ", ".join(empty) + " (those go to the Default)"))
        else:
            ph = s.get("alert_phone", "")
            lines.append((bool(ph), f"Messages are texted to you at {ph}" if ph else
                          "Set 'My mobile for text alerts' (⚙ General) so messages reach you"))
    return lines


# ── Hear a voice: Twilio rings you and reads a sample (2026-11-27, David) ──────
# The voices are made by Amazon inside Twilio during a call, so the only true preview is a call.
# One short outbound call from your business number — a few cents. Places a call only when the
# owner clicks the button; never on its own.

SAMPLE_TEXT = ("Hi, thanks for calling {biz}. This is how I'll sound when I answer your phone. "
               "How can I help you today?")
post_fn = None          # tests: fn(url, form: dict, auth: tuple) -> (status, json_dict)


def sample_twiml(voice: str, business: str = "") -> str:
    from xml.sax.saxutils import escape
    label = dict(vs.VOICES).get(voice, voice).split(" — ")[0]
    first = escape(SAMPLE_TEXT.format(biz=business or "us"))
    return (f'<Response><Say voice="{voice}">{first}</Say><Pause length="1"/>'
            f'<Say voice="{voice}">That was the {escape(label)} voice. Goodbye.</Say></Response>')


def call_me_sample(number: str, voice: str, *, business: str = "", sms_config: dict | None = None) -> tuple:
    """Ring `number` from the Twilio number and speak a sample in `voice`. (ok, message).
    Never shows the auth token."""
    if voice not in dict(vs.VOICES):
        return False, "Pick a voice first."
    to = desk_db._norm_phone(number or "")
    if not to or not vs._PHONE_RE.match(number or ""):
        return False, "Type the phone number to call (your cell), like 386-555-0100."
    if sms_config is None:
        try:
            import sms_backends
            sms_config = sms_backends.load_sms_config() or {}
        except Exception:  # noqa: BLE001
            sms_config = {}
    sid, tok = sms_config.get("twilio_account_sid", ""), sms_config.get("twilio_auth_token", "")
    frm = sms_config.get("twilio_from_number", "")
    if not (sid and tok and frm):
        return False, "Twilio isn't set up on this PC (Settings → SMS & WhatsApp: account, token and number)."
    url = f"https://api.twilio.com/2010-04-01/Accounts/{sid}/Calls.json"
    form = {"To": to, "From": frm, "Twiml": sample_twiml(voice, business)}
    try:
        if post_fn is not None:
            status, body = post_fn(url, form, (sid, tok))
        else:
            import base64
            import urllib.error
            import urllib.parse
            import urllib.request
            req = urllib.request.Request(url, data=urllib.parse.urlencode(form).encode(), method="POST", headers={
                "Authorization": "Basic " + base64.b64encode(f"{sid}:{tok}".encode()).decode(),
                "Content-Type": "application/x-www-form-urlencoded"})
            try:
                with urllib.request.urlopen(req, timeout=20) as r:
                    status, body = r.status, json.loads(r.read() or b"{}")
            except urllib.error.HTTPError as e:
                status = e.code
                try:
                    body = json.loads(e.read() or b"{}")
                except ValueError:
                    body = {}
    except Exception as e:  # noqa: BLE001
        return False, f"Couldn't reach Twilio: {e}"
    if 200 <= int(status) < 300:
        return True, f"Calling {number} now — answer to hear the voice."
    return False, f"Twilio refused the call: {(body or {}).get('message') or status}"


def try_turn(db: str, history: list, text: str, edition: str, *, business: str = "",
             pretend_caller: str = "", overrides: dict = None) -> dict:
    """One Try it turn (writes nothing — see desk_voice.rehearse). overrides = the tab as it is
    on screen, so Try it follows what you typed even before Save."""
    import desk_voice
    return desk_voice.rehearse(db, history, text, edition=edition, business=business,
                               pretend_caller=pretend_caller, overrides=overrides)


def screen_values(form: dict, edition: str) -> dict:
    """The Phone tab as typed (not saved) for Try it. A field that doesn't read (e.g. "lots" in a
    number box) is left out — Try it then uses the saved value for it."""
    try:
        return form_to_values(form, edition)
    except ValueError:
        out = {}
        for k, v in form.items():
            try:
                out.update(form_to_values({k: v}, edition))
            except ValueError:
                pass
        return out


def try_opening(db: str, business: str = "", overrides: dict = None) -> str:
    """What the assistant says first on a customer call — the greeting as on screen."""
    import desk_voice
    return desk_voice.greeting({**desk_db.get_settings(db), **(overrides or {})}, business)


def caller_choices(db: str, limit: int = 200) -> list:
    """[(contact_id, label)] for Try it's 'Pretend caller' — '' is a new caller."""
    out = [("", "A new caller")]
    conn = desk_db.get_connection(db)
    try:
        rows = conn.execute("SELECT contact_id, name, phone FROM customer_contacts ORDER BY name LIMIT ?",
                            (limit,)).fetchall()
    except Exception:  # noqa: BLE001
        rows = []
    finally:
        conn.close()
    for r in rows:
        out.append((r["contact_id"], f"{r['name'] or 'No name'} {r['phone'] or ''}".strip()))
    return out


# ── the tab ────────────────────────────────────────────────────────────────────

PHONE_ROUTING_NOTE = ("Phone calls only — website requests have their own routing on the Web forms tab, so "
                      "changing this doesn't change that.")
WEB_ROUTING_NOTE = ("Website only — phone calls have their own routing on the Phone tab, so changing this doesn't "
                    "change that.")


def web_load(db: str) -> dict:
    """The website's routing as the Web forms tab shows it (a copy of the phone's until it's been saved)."""
    s = desk_db.get_settings(db)
    w = {k: s.get(k) for k in vs.WEB_DEFAULTS}
    return w if s.get("web_topics") else vs.web_seed(s)


def web_save(db: str, form: dict, edition: str, team: list | None = None,
             baseline: dict | None = None) -> tuple[bool, str]:
    """Save the Web forms tab's routing. form: {"web_unrouted_to": id, "web_topics": [rows]}. Written when it
    differs from what the tab opened with (baseline); the first change writes both, so the website has its own copy."""
    values = {"web_unrouted_to": str(form.get("web_unrouted_to") or ""),
              "web_topics": [{"path": str(t.get("path") or ""), "name": str(t.get("name") or "").strip(),
                              "employee": str(t.get("employee") or ""), "backup": str(t.get("backup") or ""),
                              "on": t.get("on", True) is not False} for t in (form.get("web_topics") or [])]}
    stored = desk_db.get_settings(db)
    first = not stored.get("web_topics")
    if baseline is not None:
        changed = {k: v for k, v in values.items() if baseline.get(k) != v}
        # 2026-12-03: nothing changed - nothing written, even the first time (the tab shows the phone's copy until
        # then, and desk_db keeps that copy if the phone's routing changes). Something changed the first time -
        # write both, so the website has its whole own copy.
        values = (values if changed else {}) if first else changed
    if not values:
        return True, "Website routing saved (nothing changed)."
    old = vs.team_fn
    if team is not None:
        vs.team_fn = lambda: team
    try:
        desk_db.set_settings(db, values, edition=edition)
    except desk_db.DeskError as e:
        return False, f"Not saved: {e}."
    finally:
        vs.team_fn = old
    return True, "Website routing saved."


def gui_helpers():  # pragma: no cover - GUI
    """(combo, row) - the Phone tab's look, for other tabs that show the routing editor."""
    import tkinter as tk
    from tkinter import ttk

    def combo(parent, pairs, value, width=40):
        var = tk.StringVar(value=dict(pairs).get(value, pairs[0][1]))
        cb = ttk.Combobox(parent, textvariable=var, state="readonly", width=width, values=[l for _, l in pairs])
        try:
            import desk_gui_agent
            desk_gui_agent.calm(cb)
        except Exception:  # noqa: BLE001
            pass
        return var, cb, (lambda: {l: v for v, l in pairs}.get(var.get(), ""))

    def row(parent, label, width=30):
        r = ttk.Frame(parent); r.pack(fill="x", pady=(2, 0))
        ttk.Label(r, text=label, width=width, font=("Arial", 8)).pack(side="left")
        return r
    return combo, row


def routing_editor(m, vals: dict, team: list, queues: list, combo, row, get: dict, topic_rows: list,
                   *, keypad: bool = True) -> None:  # pragma: no cover - GUI
    """The Phone tab's 'Messages and routing' editor (server only): Default, urgent copy and the topic table.
    Fills `get` with voice_unrouted_to / voice_urgent_to / voice_topics (and voice_menu when keypad). The
    website has its own (build_web_routing) since 2026-12-02."""
    import tkinter as tk
    from tkinter import ttk
    small = ("Arial", 8)
    people = person_choices(team, queues, allow_queue=True)
    urgent_people = person_choices(team, empty=NO_URGENT)
    employee_people = person_choices(team, empty=NO_EMPLOYEE)
    backup_people = person_choices(team, empty=NO_BACKUP)
    _v, cb, get["voice_unrouted_to"] = combo(row(m, "Default — no topic matched, goes to"), people,
                                             vals["voice_unrouted_to"])
    cb.pack(side="left")
    ttk.Label(cb.master, text="  also gets call-backs, and messages when nobody for the topic is free",
              font=small, foreground="gray").pack(side="left")
    _v, cb, get["voice_urgent_to"] = combo(row(m, "Urgent copy also goes to"), urgent_people,
                                           vals["voice_urgent_to"])
    cb.pack(side="left")
    ttk.Label(m, text="Topics — the AI picks one from the message; it goes to the employee, or the backup if "
                      "they're off. A topic that's off, or has nobody, goes to the Default. Keep at least 10.",
              font=small, foreground="gray").pack(anchor="w", pady=(4, 0))
    ttk.Label(m, text=PHONE_ROUTING_NOTE, font=small, foreground="gray").pack(anchor="w")
    if keypad:
        mn = tk.BooleanVar(value=bool(vals.get("voice_menu")))
        ttk.Checkbutton(m, text="Keypad menu — the greeting says \"For <topic>, press <key>\" for each topic given a "
                                "key; the key rings that topic's employee (in transfer hours) or takes a message for "
                                "them", variable=mn).pack(anchor="w", pady=(4, 0))
        get["voice_menu"] = mn.get
    grid = ttk.Frame(m); grid.pack(fill="x")
    heads = ("On", "Topic", "Listen for", "Employee", "Backup") + (("Key",) if keypad else ())
    for c, t in enumerate(heads):
        ttk.Label(grid, text=t, font=("Arial", 8, "bold")).grid(row=0, column=c, sticky="w")
    key_choices = [("", "—")] + [(k, k) for k in vs.MENU_KEYS]

    def add_topic(t=None):
        t = t or {"name": "", "listen": "", "employee": "", "backup": "", "on": True, "key": ""}
        i = len(topic_rows) + 1
        on = tk.BooleanVar(value=t.get("on", True) is not False)
        ttk.Checkbutton(grid, variable=on).grid(row=i, column=0, sticky="w")
        nm, ls = tk.StringVar(value=t["name"]), tk.StringVar(value=t["listen"])
        ttk.Entry(grid, textvariable=nm, width=24).grid(row=i, column=1, sticky="w", pady=1)
        ttk.Entry(grid, textvariable=ls, width=40).grid(row=i, column=2, sticky="w", padx=4)
        _e, ecb, eget = combo(grid, employee_people, t.get("employee", ""), 26)
        ecb.grid(row=i, column=3, sticky="w")
        _b, bcb, bget = combo(grid, backup_people, t.get("backup", ""), 26)
        bcb.grid(row=i, column=4, sticky="w", padx=4)
        if keypad:
            _k, kcb, kget = combo(grid, key_choices, str(t.get("key") or ""), 3)
            kcb.grid(row=i, column=5, sticky="w")
        else:
            key = str(t.get("key") or "")       # kept as is - the keypad key is set on the Phone tab
            kget = lambda: key  # noqa: E731
        topic_rows.append(lambda: {"name": nm.get(), "listen": ls.get(), "employee": eget(), "backup": bget(),
                                   "on": bool(on.get()), "key": kget()})

    for t in vals["voice_topics"]:
        add_topic(dict({"employee": "", "backup": ""}, **t))
    ttk.Button(m, text="+ Add a topic", command=lambda: add_topic() if len(topic_rows) < 30 else None
               ).pack(anchor="w", pady=(4, 0))
    get["voice_topics"] = lambda: [g() for g in topic_rows]


def build_web_routing(f, db: str, edition: str) -> None:  # pragma: no cover - GUI
    """The Web forms tab's 'Messages and routing' section - server only (a personal install sends everything to
    the owner). The website's OWN routing (web_unrouted_to / web_topics), separate from the Phone tab's
    (2026-12-02, David): one row per choice on the customer page, the Phone tab's look."""
    if edition != rules.BUSINESS:
        return
    from tkinter import ttk
    import tkinter as tk
    small = ("Arial", 8)
    vals = web_load(db)
    team = team_people()
    try:
        import desk_routing
        queues = desk_routing.list_queues(db)
    except Exception:  # noqa: BLE001
        queues = []
    combo, row = gui_helpers()
    m = ttk.LabelFrame(f, text="Messages and routing — who gets each website request (the ticket is assigned to "
                               "them)", padding=(6, 4))
    m.pack(fill="x", pady=(6, 0))
    _v, cb, get_default = combo(row(m, "Default — nobody free, goes to"), person_choices(team, queues, allow_queue=True),
                                vals["web_unrouted_to"])
    cb.pack(side="left")
    ttk.Label(cb.master, text="  gets a request when the choice's employee and backup are both off, or it has nobody",
              font=small, foreground="gray").pack(side="left")
    ttk.Label(m, text="Each choice on the customer page goes to its employee, or the backup if they're off. A choice "
                      "that's off, or has nobody, goes to the Default. No mobile number is needed — the ticket is "
                      "assigned to them in the app.", font=small, foreground="gray", wraplength=900,
              justify="left").pack(anchor="w", pady=(4, 0))
    ttk.Label(m, text=WEB_ROUTING_NOTE, font=small, foreground="gray").pack(anchor="w")
    grid = ttk.Frame(m); grid.pack(fill="x", pady=(4, 0))
    for c, t in enumerate(("On", "Choice on the page", "Topic (on the ticket)", "Employee", "Backup")):
        ttk.Label(grid, text=t, font=("Arial", 8, "bold")).grid(row=0, column=c, sticky="w")
    employee_people = person_choices(team, empty=NO_EMPLOYEE)
    backup_people = person_choices(team, empty=NO_BACKUP)
    labels = {p: l for p, _n, l in vs.WEB_CHOICES}
    rows = []
    for i, t in enumerate(vals["web_topics"], 1):
        on = tk.BooleanVar(value=t.get("on", True) is not False)
        ttk.Checkbutton(grid, variable=on).grid(row=i, column=0, sticky="w")
        ttk.Label(grid, text=labels.get(t["path"], t["path"]), width=24).grid(row=i, column=1, sticky="w")
        nm = tk.StringVar(value=t.get("name") or "")
        ttk.Entry(grid, textvariable=nm, width=26).grid(row=i, column=2, sticky="w", padx=4, pady=1)
        _e, ecb, eget = combo(grid, employee_people, t.get("employee", ""), 26)
        ecb.grid(row=i, column=3, sticky="w")
        _b, bcb, bget = combo(grid, backup_people, t.get("backup", ""), 26)
        bcb.grid(row=i, column=4, sticky="w", padx=4)
        rows.append(lambda p=t["path"], on=on, nm=nm, eget=eget, bget=bget: {
            "path": p, "name": nm.get(), "employee": eget(), "backup": bget(), "on": bool(on.get())})
    msg = tk.StringVar()
    seen = dict(vals)

    def do_save():
        form = {"web_unrouted_to": get_default(), "web_topics": [g() for g in rows]}
        ok, text = web_save(db, form, edition, team=team, baseline=seen)
        if ok:
            seen.update(web_load(db))
        msg.set(text)
    bar = ttk.Frame(m); bar.pack(fill="x", pady=(4, 0))
    ttk.Button(bar, text="💾 Save routing", command=do_save).pack(side="left")
    ttk.Label(bar, textvariable=msg, font=("Arial", 8)).pack(side="left", padx=8)


def build_phone_tab(app, f, db: str, edition: str, *, business: str = "") -> dict:  # pragma: no cover - GUI
    import tkinter as tk
    from tkinter import ttk

    small = ("Arial", 8)
    biz = edition == rules.BUSINESS
    vals = load(db, edition)
    team = team_people() if biz else []
    try:
        import desk_routing
        queues = desk_routing.list_queues(db) if biz else []
    except Exception:  # noqa: BLE001
        queues = []
    people = person_choices(team, queues, allow_queue=True)
    urgent_people = person_choices(team, empty=NO_URGENT)
    employee_people = person_choices(team, empty=NO_EMPLOYEE)
    backup_people = person_choices(team, empty=NO_BACKUP)

    def combo(parent, pairs, value, width=40):
        var = tk.StringVar(value=dict(pairs).get(value, pairs[0][1]))
        cb = ttk.Combobox(parent, textvariable=var, state="readonly", width=width, values=[l for _, l in pairs])
        try:
            import desk_gui_agent
            desk_gui_agent.calm(cb)
        except Exception:  # noqa: BLE001
            pass
        return var, cb, (lambda: {l: v for v, l in pairs}.get(var.get(), ""))

    def row(parent, label, width=30):
        r = ttk.Frame(parent); r.pack(fill="x", pady=(2, 0))
        ttk.Label(r, text=label, width=width, font=small).pack(side="left")
        return r

    get = {}

    ttk.Label(f, text="Callers ring your Twilio number; the assistant answers, files tickets, takes messages "
                      "and can quote and book. Every call starts by saying it's recorded and transcribed.",
              font=small, foreground="gray", wraplength=820, justify="left").pack(anchor="w")

    # ── Answer calls
    a = ttk.LabelFrame(f, text="Answer calls", padding=(6, 4)); a.pack(fill="x", pady=(6, 0))
    _v, cb, get["voice_mode"] = combo(row(a, "When someone calls"), MODE_LABELS, vals["voice_mode"])
    cb.pack(side="left")
    _v, cb, get["voice_voice"] = combo(row(a, "Assistant's voice"), vs.VOICES, vals["voice_voice"], 46)
    cb.pack(side="left")
    hear = row(a, "")
    ttk.Label(hear, text="Hear it: Twilio calls", font=small).pack(side="left")
    me = tk.StringVar(value=desk_db.get_settings(db).get("alert_phone") or vals["voice_transfer_number"] or "")
    ttk.Entry(hear, textvariable=me, width=16).pack(side="left", padx=4)
    hear_msg = tk.StringVar()

    def hear_it():
        import threading
        voice = get["voice_voice"]()
        hear_msg.set("Calling…")

        def go():
            ok, text = call_me_sample(me.get(), voice, business=business)
            f.after(0, lambda: hear_msg.set(("✅ " if ok else "⚠ ") + text))
        threading.Thread(target=go, daemon=True).start()

    ttk.Button(hear, text="📞 Call me to hear it", command=hear_it).pack(side="left")
    ttk.Label(hear, textvariable=hear_msg, font=small, foreground="gray").pack(side="left", padx=6)
    ttk.Label(a, text="One short call from your business number with the voice picked above (a few cents). "
                      "Save to use it on real calls.", font=small, foreground="gray").pack(anchor="w", padx=(186, 0))
    r = row(a, "Greeting (blank = built for you)")
    greet = tk.StringVar(value=vals["voice_greeting"]); ttk.Entry(r, textvariable=greet, width=70).pack(side="left")
    get["voice_greeting"] = greet.get
    r = row(a, "'Talk to a person' transfers to")
    tnum = tk.StringVar(value=vals["voice_transfer_number"]); ttk.Entry(r, textvariable=tnum, width=20).pack(side="left")
    get["voice_transfer_number"] = tnum.get
    ttk.Label(r, text="  between", font=small).pack(side="left")
    h1, h2 = (tk.StringVar(value=str(x)) for x in vals["voice_transfer_hours"])
    ttk.Spinbox(r, textvariable=h1, from_=0, to=23, width=3).pack(side="left", padx=2)
    ttk.Label(r, text="and", font=small).pack(side="left")
    ttk.Spinbox(r, textvariable=h2, from_=1, to=24, width=3).pack(side="left", padx=2)
    ttk.Label(r, text="o'clock (outside: a call-back ticket)", font=small).pack(side="left")
    get["voice_transfer_hours"] = lambda: [h1.get(), h2.get()]
    r = row(a, "")
    vm = tk.BooleanVar(value=bool(vals["voice_voicemail"]))
    ttk.Checkbutton(r, text="Callers can leave a message (press 1)", variable=vm).pack(side="left")
    get["voice_voicemail"] = vm.get
    ttk.Label(r, text="   longest message (seconds)", font=small).pack(side="left")
    vsec = tk.StringVar(value=str(vals["voice_voicemail_seconds"]))
    ttk.Spinbox(r, textvariable=vsec, from_=30, to=600, increment=30, width=5).pack(side="left", padx=4)
    get["voice_voicemail_seconds"] = vsec.get
    r = row(a, "Limits")
    mx, cph = tk.StringVar(value=str(vals["voice_max_call_minutes"])), tk.StringVar(value=str(vals["voice_calls_per_hour"]))
    ttk.Spinbox(r, textvariable=mx, from_=2, to=60, width=4).pack(side="left")
    ttk.Label(r, text="minutes a call   ", font=small).pack(side="left")
    ttk.Spinbox(r, textvariable=cph, from_=0, to=60, width=4).pack(side="left")
    ttk.Label(r, text="calls an hour from one number (0 = no limit)", font=small).pack(side="left")
    get["voice_max_call_minutes"], get["voice_calls_per_hour"] = mx.get, cph.get
    relay = tk.BooleanVar(value=bool(vals["voice_relay"]))
    cb = ttk.Checkbutton(a, text="Natural voice — talk over the assistant, faster replies (Twilio ConversationRelay; "
                                 "needs Twilio's AI/ML Features Addendum)  ⓘ", variable=relay)
    cb.pack(anchor="w")
    try:
        from desk_gui_agent import _tooltip
        _tooltip(cb, RELAY_HELP, wrap=640)               # wide, so the long help stays short enough to fit
    except Exception:  # noqa: BLE001 — help is a nicety
        pass
    get["voice_relay"] = relay.get

    # ── How it helps callers
    h = ttk.LabelFrame(f, text="How it helps callers", padding=(6, 4)); h.pack(fill="x", pady=(6, 0))
    r = row(h, "Prices")
    _v, cb, get["voice_negotiation"] = combo(r, NEGOTIATION_LABELS, vals["voice_negotiation"], 46)
    cb.pack(side="left")
    ttk.Label(r, text="  steps down", font=small).pack(side="left")
    st = tk.StringVar(value=str(vals["voice_negotiation_steps"]))
    ttk.Spinbox(r, textvariable=st, from_=0, to=5, width=3).pack(side="left", padx=4)
    get["voice_negotiation_steps"] = st.get
    _v, cb, get["voice_when_unsure"] = combo(row(h, "When it isn't sure"), UNSURE_LABELS, vals["voice_when_unsure"])
    cb.pack(side="left")
    # 2026-12-01 (David: background noise): the recogniser, the pause that ends a sentence, how often to ask again
    r = row(h, "Speech recognition")
    _v, cb, get["voice_speech_model"] = combo(r, vs.SPEECH_MODELS, vals.get("voice_speech_model",
                                                                           vs.DEFAULTS["voice_speech_model"]), 34)
    cb.pack(side="left")
    ttk.Label(r, text="  Twilio charges about half a cent more per answer than \"Twilio picks\"", font=small,
              foreground="gray").pack(side="left")
    r = row(h, "Noisy calls")
    ttk.Label(r, text="pause that ends a sentence", font=small).pack(side="left")
    sw = tk.StringVar(value=str(vals.get("voice_speech_wait", vs.DEFAULTS["voice_speech_wait"])))
    ttk.Spinbox(r, textvariable=sw, from_=1, to=5, width=3).pack(side="left", padx=2)
    ttk.Label(r, text="sec    ask again up to", font=small).pack(side="left")
    rt = tk.StringVar(value=str(vals.get("voice_retries", vs.DEFAULTS["voice_retries"])))
    ttk.Spinbox(r, textvariable=rt, from_=1, to=5, width=3).pack(side="left", padx=2)
    ttk.Label(r, text="times, then take a message (to the Default, with the recording)", font=small).pack(side="left")
    get["voice_speech_wait"], get["voice_retries"] = sw.get, rt.get
    rep = tk.BooleanVar(value=bool(vals["voice_repeat_customers"]))
    ttk.Checkbutton(h, text="Offer a returning customer their usual service first", variable=rep).pack(anchor="w")
    get["voice_repeat_customers"] = rep.get
    if biz:
        sac = tk.BooleanVar(value=bool(vals.get("voice_staff_as_customer")))
        ttk.Checkbutton(h, text="Employees can get quotes, book services and file requests like a customer (after "
                                "they say no to an internal ticket) — to try it out, or to book for a customer",
                        variable=sac).pack(anchor="w")
        get["voice_staff_as_customer"] = sac.get
    same = tk.BooleanVar(value=bool(vals.get("voice_same_for_all")))
    ttk.Checkbutton(h, text=("Greet everyone the same — every caller hears the greeting above (with its recording "
                             "notice); a known customer" + (" or employee" if biz else "") + " is greeted by name "
                             "(\"Hi David.\")" + (". Only the greeting changes: employees are still asked about an "
                                                  "internal ticket" if biz else "")),
                    variable=same).pack(anchor="w")
    get["voice_same_for_all"] = same.get
    ttk.Label(h, text="House rules — plain English the assistant must follow (e.g. \"Don't book anything over two "
                      "stories; make a call-back ticket.\")", font=small).pack(anchor="w", pady=(4, 0))
    rules_box = tk.Text(h, height=4, width=100, wrap="word", font=("Arial", 9))
    rules_box.insert("1.0", vals["voice_house_rules"]); rules_box.pack(anchor="w")
    get["voice_house_rules"] = lambda: rules_box.get("1.0", "end").strip()

    # ── Messages and routing (server only)
    topic_rows = []
    m = ttk.LabelFrame(f, text=("Messages and routing — who gets each voicemail or call-back (the ticket is "
                                "assigned to them)" if biz else "Messages"), padding=(6, 4))
    m.pack(fill="x", pady=(6, 0))
    tx = tk.BooleanVar(value=bool(vals.get("voice_text_people", True)))
    ttk.Checkbutton(m, text="Text the person a message or call-back goes to — one text per ticket "
                            + ("(clear it and they see it in the app only)" if biz else
                               "(your 'My mobile for text alerts'; clear it to see them in the app only)"),
                    variable=tx).pack(anchor="w")
    get["voice_text_people"] = tx.get
    if biz:
        routing_editor(m, vals, team, queues, combo, row, get, topic_rows, keypad=True)
    else:
        ttk.Label(m, text="On this personal install every message and call-back comes to you — no topics to set up.",
                  font=small, foreground="gray").pack(anchor="w")

    # ── Transcripts
    t = ttk.LabelFrame(f, text="Transcripts and recordings", padding=(6, 4)); t.pack(fill="x", pady=(6, 0))
    r = row(t, "Keep transcripts for (days, 0 = keep)")
    kd = tk.StringVar(value=str(vals["voice_transcript_days"]))
    ttk.Spinbox(r, textvariable=kd, from_=0, to=3650, increment=30, width=6).pack(side="left")
    get["voice_transcript_days"] = kd.get
    aud = tk.BooleanVar(value=bool(vals["voice_save_audio"]))
    ttk.Checkbutton(r, text="  Keep the voicemail audio on the ticket (always kept if it couldn't be "
                            "transcribed)", variable=aud).pack(side="left", padx=(12, 0))
    get["voice_save_audio"] = aud.get
    _v, cb, get["voice_whisper_model"] = combo(row(t, "Transcriber (on this PC)"), WHISPER_LABELS,
                                               vals["voice_whisper_model"], 30)
    cb.pack(side="left")
    try:
        import desk_transcribe
        w_ok = bool(desk_transcribe.available()[0])
    except Exception:  # noqa: BLE001
        desk_transcribe, w_ok = None, False
    wlabel = tk.StringVar(value=whisper_label(w_ok))
    ttk.Label(cb.master, textvariable=wlabel, font=small, foreground="gray").pack(side="left")
    if not w_ok and desk_transcribe is not None:
        # 2026-11-28 (David): an in-app update brings the phone files but never runs pip, so this
        # installs Whisper without a full reinstall — same idea as "Install watchdog now?".
        wbtn = ttk.Button(cb.master, text="Install Whisper")
        wbtn.pack(side="left", padx=(6, 0))

        def do_install():
            from tkinter import messagebox
            if not messagebox.askyesno("Install Whisper", INSTALL_ASK, parent=f):
                return
            wbtn.configure(state="disabled")
            wlabel.set("  Whisper: installing… (a few minutes; you can keep working)")
            box = {}
            threading.Thread(target=lambda: box.update(res=desk_transcribe.install()), daemon=True,
                             name="install-whisper").start()

            def check():
                if "res" not in box:
                    f.after(1000, check)
                    return
                ok, text = box["res"]
                wlabel.set(whisper_label(ok))
                if ok:
                    wbtn.pack_forget()
                    messagebox.showinfo("Install Whisper", text, parent=f)
                else:
                    wbtn.configure(state="normal")
                    messagebox.showerror("Install Whisper", text, parent=f)
            f.after(1000, check)
        wbtn.configure(command=do_install)

    # ── buttons
    b = ttk.Frame(f); b.pack(fill="x", pady=(8, 0))
    msg = tk.StringVar()

    seen = dict(vals)

    def do_save():
        form = {k: fn() for k, fn in get.items()}
        ok, text = save(db, form, edition, team=team if biz else None, baseline=seen)
        if ok:
            try:
                seen.update(form_to_values(form, edition))
            except ValueError:
                pass
        msg.set(text)
        try:
            from desk_gui_settings import _say
            _say(app, ok, text, "Phone")
        except Exception:  # noqa: BLE001
            pass

    def on_screen():                        # Try it follows the tab as typed, saved or not
        return screen_values({k: fn() for k, fn in get.items()}, edition)

    def do_check():
        try:
            from desk_gui_settings import base_url
            base = base_url()
        except Exception:  # noqa: BLE001
            base = ""
        _check_window(f, setup_check(db, edition, base=base))

    ttk.Button(b, text="Save phone settings", command=do_save).pack(side="left")
    ttk.Button(b, text="🧪 Try it — customer",
               command=lambda: _try_window(f, db, edition, business, values_fn=on_screen)).pack(
        side="left", padx=(6, 0))
    ttk.Button(b, text="🧪 Try it — employee",
               command=lambda: _try_window(f, db, edition, business, employee=True,
                                           values_fn=on_screen)).pack(side="left", padx=6)
    ttk.Button(b, text="Test my phone setup", command=do_check).pack(side="left")

    # 2026-12-03 (David): the 🧙 Twilio setup wizard moved to Settings → 📱 SMS / Text Messaging — it sets up both
    # texting and the phone assistant's calls (step 9 checks what this tab needs from Twilio).
    ttk.Label(b, textvariable=msg, font=small, foreground="gray").pack(side="left", padx=8)
    ttk.Label(f, text="New to Twilio, or setting up the phone number? Use 🧙 Twilio setup wizard in Settings → "
                      "📱 SMS / Text Messaging.", font=small, foreground="gray").pack(anchor="w", pady=(4, 0))
    return {"get": get, "save": do_save, "topics": topic_rows}


def _check_window(parent, lines):  # pragma: no cover - GUI
    import tkinter as tk
    from tkinter import ttk
    w = tk.Toplevel(parent); w.title("Test my phone setup")
    for ok, line in lines:
        ttk.Label(w, text=("✅ " if ok else "⚠ ") + line, wraplength=640, justify="left").pack(anchor="w", padx=10,
                                                                                            pady=2)
    ttk.Label(w, text="This places no call and sends nothing. To hear it for real, ring your Twilio number.",
              font=("Arial", 8), foreground="gray").pack(anchor="w", padx=10, pady=(6, 8))


def employee_choices(edition: str, team: list | None = None) -> list:
    """[(user id, label)] for 🧪 Try it — employee: the server's team (a personal install has none)."""
    if edition != rules.BUSINESS:
        return []
    team = team_people() if team is None else team
    return [(u["id"], u["name"] + ("" if (u.get("phone") or "").strip() else "  (no mobile on file)")) for u in team]


def _try_window(parent, db, edition, business, *, employee: bool = False,
                values_fn=None):  # pragma: no cover - GUI
    """A pretend call: type what a caller would say; the assistant answers with your real
    settings. Nothing is saved, booked or texted. As a customer it uses a little AI credit;
    as an employee the internal-ticket steps are fixed and free (desk_voice.rehearse_staff)."""
    import tkinter as tk
    from tkinter import ttk

    import desk_voice
    who_kind = "an employee" if employee else "a customer"
    w = tk.Toplevel(parent); w.title(f"🧪 Try it — {who_kind} calls (nothing is saved)")
    top = ttk.Frame(w); top.pack(fill="x", padx=8, pady=6)
    team = team_people() if employee and edition == rules.BUSINESS else []
    if employee:
        ttk.Label(top, text="Pretend to be").pack(side="left")
        callers = employee_choices(edition, team)
        if not callers:
            ttk.Label(w, text=("Employee calls are for an AI-Prowler server with a team. On a personal install "
                               "every call is handled as a customer call." if edition != rules.BUSINESS else
                               "No team members found — add your team (with mobile numbers) first."),
                      wraplength=600, justify="left").pack(padx=8, pady=8)
            return
    else:
        ttk.Label(top, text="Pretend caller").pack(side="left")
        callers = caller_choices(db)
    who = tk.StringVar(value=callers[0][1])
    pick = ttk.Combobox(top, textvariable=who, state="readonly", width=40, values=[l for _, l in callers])
    pick.pack(side="left", padx=6)
    log = tk.Text(w, height=20, width=90, wrap="word", state="disabled"); log.pack(padx=8)
    hist, st = [], {}

    def screen():                          # the tab as typed right now (saved or not)
        try:
            return values_fn() if values_fn else {}
        except Exception:  # noqa: BLE001
            return {}
    mode = {**desk_db.get_settings(db), **screen()}.get("voice_mode", "assistant")

    def show(who_, text, tag=""):
        log.configure(state="normal")
        log.insert("end", f"{who_}: {text}\n" + (f"    ({tag})\n" if tag else ""))
        log.configure(state="disabled"); log.see("end")

    def start_over(*_):
        hist.clear(); st.clear()
        log.configure(state="normal"); log.delete("1.0", "end"); log.configure(state="disabled")
        if employee:                       # the call starts with the employee greeting
            uid = {l: v for v, l in callers}.get(who.get(), "")
            me = next((u for u in team if u["id"] == uid), {"id": uid, "name": who.get()})
            st.update(step="staff_offer", staff=uid, misses=0)
            hello = desk_voice.staff_greeting(me)
            hist.append(("assistant", hello))
            show("Assistant", hello)
        else:                              # a customer call starts with YOUR greeting, as typed
            hello = try_opening(db, business, screen())
            hist.append(("assistant", hello))
            show("Assistant", hello)

    pick.bind("<<ComboboxSelected>>", start_over)
    bar = ttk.Frame(w); bar.pack(fill="x", padx=8, pady=6)
    said = tk.StringVar()
    e = ttk.Entry(bar, textvariable=said, width=70); e.pack(side="left")

    def send(*_):
        text = said.get().strip()
        if not text:
            return
        said.set("")
        show("Caller", text)
        if employee and st.get("step") not in ("listen", None):
            if st.get("step") == "done":
                show("Assistant", "(the call has ended — click Start over)")
                return
            out = desk_voice.rehearse_staff(st, text, team, mode,
                                            sms=bool(desk_db.get_settings(db).get("sms_fallback_default")))
            hist.extend([("caller", text), ("assistant", out["say"])])
            show("Assistant", out["say"], out.get("would") or "")
            return
        cid = "" if employee else {l: v for v, l in callers}.get(who.get(), "")
        try:
            out = try_turn(db, list(hist), text, edition, business=business, pretend_caller=cid,
                           overrides=screen())
        except Exception as ex:  # noqa: BLE001
            show("Assistant", f"(couldn't answer: {ex})")
            return
        hist[:] = out.get("history") or hist + [("caller", text), ("assistant", out.get("say", ""))]
        show("Assistant", out.get("say", ""), out.get("would") or "")

    start_over()

    e.bind("<Return>", send)
    ttk.Button(bar, text="Say it", command=send).pack(side="left", padx=4)
    ttk.Button(bar, text="Start over", command=start_over).pack(side="left")
    e.focus_set()
