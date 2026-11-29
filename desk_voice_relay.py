"""
desk_voice_relay.py — Phase 4: natural conversation with Twilio ConversationRelay, 2026-11-27.

Twilio does the speech-to-text and text-to-speech and talks to us over a wss:// WebSocket
(/voice-relay). To keep ONE set of rules, every caller turn is run through the same tested
call flow as the Gather path (desk_voice.gathered): its spoken words are sent back as `text`
tokens, and anything that needs the phone itself (a transfer <Dial>, a voicemail <Record>,
hanging up) ends the relay with `end` + handoffData; Twilio then calls /voice-connect-action,
which returns that TwiML. If the relay can't be used, desk_voice falls back to Gather.

Needs, in the Twilio Console: Voice > Settings > Privacy & Security → accept the Predictive and
Generative AI/ML Features Addendum (spec: Server account setup).
"""
from __future__ import annotations

import html
import json
import logging
import re
import xml.sax.saxutils as _sx

import desk_voice as dv
import desk_voice_store as store

log = logging.getLogger("desk_voice_relay")

_SAY = re.compile(r"<Say>(.*?)</Say>", re.S)
_PHONE_ONLY = re.compile(r"<(Dial|Record|Hangup)\b")
_GATHER_DIGITS = re.compile(r'numDigits="(\d+)"')


def wss_url(base: str) -> str:
    b = (base or "").rstrip("/")
    if b.startswith("https://"):
        b = "wss://" + b[8:]
    elif b.startswith("http://"):
        b = "ws://" + b[7:]
    return b + "/voice-relay"


def connect_twiml(settings: dict, base: str, hello: str) -> str:
    if not base:
        raise ValueError("no public address for the WebSocket")
    import desk_voice_settings as vs
    tts = vs.RELAY_VOICES.get(settings.get("voice_voice") or vs.DEFAULTS["voice_voice"])
    voice = f'ttsProvider="{tts[0]}" voice="{tts[1]}" ' if tts else ""
    return ("<?xml version='1.0' encoding='UTF-8'?><Response>"
            f"<Connect action=\"{base.rstrip('/')}/voice-connect-action\">"
            f"<ConversationRelay url=\"{_sx.escape(wss_url(base))}\" welcomeGreeting=\"{_sx.escape(hello)}\" "
            f"{voice}interruptible=\"true\" dtmfDetection=\"true\"/></Connect></Response>")


def speech_of(twiml: str) -> str:
    return " ".join(html.unescape(m).strip() for m in _SAY.findall(twiml or "")).strip()


class Session:
    """One ConversationRelay WebSocket. on_message(dict) -> [dict, ...] to send back."""

    def __init__(self, db: str, *, edition: str, base_url: str = "", business: str = ""):
        self.db, self.edition, self.base, self.business = db, edition, base_url, business
        self.sid, self.frm = "", ""
        self.digits = ""
        self.want_digits = 1
        self.ended = False

    def _turn(self, speech: str = "", digits: str = "") -> list:
        twiml = dv.gathered(self.db, {"CallSid": self.sid, "From": self.frm, "SpeechResult": speech,
                                      "Digits": digits}, edition=self.edition, base_url=self.base,
                            business=self.business)
        m = _GATHER_DIGITS.search(twiml or "")
        self.want_digits = int(m.group(1)) if m else 1
        out = []
        words = speech_of(twiml)
        if _PHONE_ONLY.search(twiml or ""):
            if words and "<Dial" not in twiml and "<Record" not in twiml:
                out.append({"type": "text", "token": words, "last": True})
                twiml = twiml.replace(f"<Say>{_sx.escape(words)}</Say>", "")
            self.ended = True
            out.append({"type": "end", "handoffData": json.dumps({"twiml": twiml})})
            return out
        if words:
            out.append({"type": "text", "token": words, "last": True})
        return out

    def on_message(self, msg: dict) -> list:
        t = msg.get("type")
        if t == "setup":
            self.sid = msg.get("callSid") or ""
            self.frm = msg.get("from") or ""
            if not store.get(self.db, self.sid):
                store.start(self.db, self.sid, from_number=self.frm, to_number=msg.get("to") or "")
            return []
        if self.ended:
            return []
        if t == "prompt":
            if msg.get("last") is False:
                return []                       # partial result; wait for the final one
            text = (msg.get("voicePrompt") or "").strip()
            return self._turn(speech=text)
        if t == "dtmf":
            self.digits += str(msg.get("digit") or "")
            if len(self.digits) >= self.want_digits or self.want_digits == 1:
                d, self.digits = self.digits, ""
                return self._turn(digits=d)
            return []
        if t == "interrupt":
            store.add_turn(self.db, self.sid, "system",
                           f"(caller interrupted: {str(msg.get('utteranceUntilInterrupt') or '')[:200]})")
            return []
        if t == "error":
            log.warning("ConversationRelay error on %s: %s", self.sid, msg.get("description"))
            return []
        return []


def connect_action(db: str, params: dict) -> str:
    """After the relay ends: run the TwiML the session handed off (transfer, voicemail, hang up)."""
    raw = params.get("HandoffData") or params.get("handoffData") or ""
    try:
        data = json.loads(raw) if raw else {}
    except ValueError:
        data = {}
    twiml = data.get("twiml") if isinstance(data, dict) else None
    if twiml and twiml.lstrip().startswith("<?xml"):
        return twiml
    call = store.get(db, params.get("CallSid", ""))
    if call and not call.get("ended_at"):
        store.finish(db, call["call_sid"], "hung_up")
    return "<?xml version='1.0' encoding='UTF-8'?><Response><Hangup/></Response>"
