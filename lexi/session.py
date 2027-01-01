"""Lexi deterministic session service (Sprint 1 + Sprint 1.5).

One logical Lexi (LEX-040..043, spec 9.5-9.7): the server holds exactly
one session per authenticated user. Every surface (desktop GUI card,
/lexi/ panel, floating widget in each app, phone PWA) is a view of that
session: same context, mode, avatar state, task, pending confirmation,
location, and surface registry. Changes are a sequenced event log that
surfaces poll; only the last-active surface holds the voice lease and
speaks aloud. Closing a window closes a view, not Lexi.

Mode choice, setup status, provider status, location answers, canned
lines, summaries, and honest no-key answers are deterministic. Phase 3
operate (Sprint 4) adds the reasoning/tool loop on the user's own Agent
API Key behind the policy registry + pending-action confirmation
(lexi.actions); animation stays pre-rendered clips + local TTS only:
zero AI credits at runtime.
"""
from __future__ import annotations

import contextlib
import re
import secrets
import unicodedata
import threading
import time

from . import PHASE_CAPABILITY
from . import in_use
from .contracts import (BARE_YES, AuditEntry, NavigationIntent,
                        PendingAction, redact, session_event)
from .actions import PHASE, OperateEngine, sanitize_user_text
from .audit import AuditStore
from .setup_engine import SetupEngine, is_start_request, parse_command
from .summaries import FILLER, KINDS, SummaryEngine, only_about, parse_summary_request
from .settings import SettingsStore
from .speech import stt_status, tts_status
from . import answers, app_pages, debug_log, howto, howto_form, key_help, language, manual, navigation, page_help, policy, server_limits, spending
from . import files as lexi_files
from .tasks import TaskEngine, is_task_request

_sessions = {}       # (user_id, store_path) -> LexiSession (one per user)
_surface_owners = {}  # surface_id -> user_id (owner isolation)
_lock = threading.Lock()
_audit = []          # in-memory ring; durable store is lexi.audit (Sprint 4)
_audit_store = AuditStore()

SURFACE_KINDS = ("gui_card", "panel", "widget", "phone_pwa")
APPS = ("jobs", "crm", "desk", "estimator", "hr_admin", "hr_portal",
        "remote", "lexi_panel", "desktop_gui")
APP_LABELS = {"jobs": "Jobs", "crm": "CRM", "desk": "Service Desk",
              "estimator": "Estimator", "hr_admin": "HR Admin",
              "hr_portal": "HR Portal", "remote": "Remote",
              "lexi_panel": "the Lexi panel", "desktop_gui": "the desktop app"}
SURFACE_STALE_SEC = 45
SURFACE_BUSY_SEC = 180  # recording/thinking surfaces never prune
VOICE_LEASE_SEC = 120
MAX_EVENTS = 500
MAX_TURNS = 100

# Canned lines: exact transcript of the pre-rendered clip (Lexi's real
# voice, true lip-sync). Dynamic lines never claim a clip; the surface
# plays a speaking loop + captions + curated local voice instead.
CANNED = {
    "greeting": "Hi, I'm Lexi — I'll be your dispatcher here at "
                "AI-Prowler. What's on today?",
    "morning_briefing": "Morning — here's what's on today. I'll walk "
                        "you through the jobs, and flag anything that "
                        "needs your call.",
    "onboarding_opener": "Hi, I'm Lexi — I'll be your dispatcher here "
                         "at AI-Prowler. In about ten minutes I'll know "
                         "your business well enough to run your "
                         "mornings: your jobs, your customers, your "
                         "invoices. I'll ask you questions one at a "
                         "time, and you just talk — there's nothing to "
                         "fill out. Anything I get wrong, say 'fix "
                         "that' and we'll redo it. First: what's your "
                         "business called, and what do you do?",
    "done": "Done — that's sent. Anything else?",
    "held": "Held. Nothing sent. It's right here whenever you're ready.",
    "offline": "I can't reach that right now — but here's what I can "
               "do while we wait.",
}
FIRST_HELLO = ("Hi, I'm Lexi. I help you set up AI-Prowler and run it. How would you like to work with me: printed text, voice, or both? "
               "You can change it at any time.")
MODE_SAID = re.compile(r"^\s*(?:(?P<both>both|(?:printed )?text (?:and|\+|&|plus) voice|voice (?:and|\+|&|plus) text)|(?P<voice>voice(?: dialog| only)?)|"
                       r"(?P<printed>printed(?: text| only)?|text(?: only)?|print))(?: please)?\s*[.!]*\s*$")
CLIP_FILES = {
    "greeting": "/lexi/media/lexi-greeting.mp4",
    "morning_briefing": "/lexi/media/lexi-morning-briefing.mp4",
    "onboarding_opener": "/lexi/media/lexi-onboarding-opener.mp4",
    "done": "/lexi/media/lexi-done-sent.mp4",
    "held": "/lexi/media/lexi-held-nothing-sent.mp4",
    "offline": "/lexi/media/lexi-offline-line.mp4",
    # confirmation clip intentionally absent: viseme retake pending.
}


def _norm_text(text) -> str:
    """Lowercase, accent-stripped, punctuation-light (EN + ES intents)."""
    t = unicodedata.normalize("NFKD", str(text or "").lower())
    t = "".join(c for c in t if not unicodedata.combining(c))
    t = re.sub(r"[^a-z0-9? ]+", " ", t)
    return re.sub(r"\s+", " ", t).strip()


_HELP_EN = {
    "help", "?", "what can you do", "how can you help me",
    "how can you help", "how do you help me", "how do you help",
    "what do you do", "what are you able to do", "can you help me",
    "show help", "lexi help", "help lexi", "your capabilities",
    "what are your capabilities", "how can lexi help me",
}
_HELP_ES = {
    "ayuda", "como puedes ayudarme", "en que puedes ayudarme",
    "como me puedes ayudar", "en que me puedes ayudar",
    "que puedes hacer", "como puedes ayudar", "en que ayudas",
    "como ayudas", "que sabes hacer",
}

# Broad instant-help variants (2026-12-19 screenshot: "How can you
# help me to do?" missed the exact set, fell into operate, and timed
# out). A generic tail (today / to do / with my business / por mi)
# stays instant help; a specific object ("help me create a job",
# "how can you help me approve a route", "ayudame a crear un
# trabajo") never matches these anchored patterns, so it still
# routes to manual-RAG / operate / setup as before.
_HELP_TAIL_EN = (
    r"(?:\s+(?:today|now|right now|here|please|for me|to do|do|with|"
    r"this (?:morning|afternoon|evening)|in ai prowler|"
    r"with (?:my business|ai prowler|this app|my work|things|stuff|"
    r"everything|anything|this|that)))*")
_HELP_TAIL_ES = (
    r"(?:\s+(?:hoy|ahora|aqui|por favor|por mi|a hacer|con|"
    r"con (?:mi negocio|ai prowler|esto|eso)|"
    r"en (?:esto|eso|ai prowler)|"
    r"para (?:mi negocio|esto|eso)))*")
_HELP_PATTERNS_EN = [re.compile(p + _HELP_TAIL_EN + r"$") for p in (
    r"how (?:can|could|do|will) you help(?: me)?",
    r"how are you able to help(?: me)?",
    r"(?:in )?what ways can you help(?: me)?",
    r"what can you help(?: me)?(?: do| with)?",
    r"what (?:all |else )?can you do",
    r"what (?:else )?do you do",
    r"what are you (?:able to do|capable of)",
    r"what are your capabilities",
    r"(?:show|list|tell) me your capabilities",
    r"(?:can|could|will) you help(?: me)?",
    r"help(?: me)?",
    r"i need (?:some |your )?help",
    r"i (?:want|would like) (?:some )?help",
    r"can i get (?:some )?help",
    r"(?:give|show|tell) me (?:some )?help",
    r"tell me (?:how you can help(?: me)?|what you can do)",
    r"show me what you can do",
    r"what help can you (?:give|offer)(?: me)?",
    r"how does lexi help(?: me)?",
    r"what can lexi do",
    r"your capabilities",
)]
_HELP_PATTERNS_ES = [re.compile(p + _HELP_TAIL_ES + r"$") for p in (
    r"como (?:puedes|podrias) ayudarme",
    r"como me (?:puedes|podrias) ayudar",
    r"en que (?:puedes|podrias) ayudarme",
    r"en que me (?:puedes|podrias) ayudar",
    r"como (?:puedes|podrias) ayudar",
    r"(?:como|en que) (?:me )?ayudas",
    r"que (?:mas )?(?:puedes|sabes) hacer",
    r"ayudame",
    r"ayuda",
    r"necesito (?:tu |un poco de )?ayuda",
    r"(?:puedes|podrias) ayudarme",
    r"me (?:puedes|podrias) ayudar",
    r"quiero (?:tu )?ayuda",
    r"dime (?:como puedes ayudarme|que puedes hacer)",
)]


def parse_help_request(text):
    """Deterministic instant help intent -> 'en'/'es'/None.

    Broad variants only ("how can you help me to do/today/with my
    business", "what can you do for me", "help me", "I need help",
    "como puedes ayudarme hoy"): answered instantly by phase, never
    operate/manual/model. Specific help-me-do-X ("help me create a
    job", "help me approve a route", "help me set up") returns None
    so manual-RAG / operate / setup still handle it."""
    low = _norm_text(text).strip(" ?")
    if not low:
        return "en" if _norm_text(text) == "?" else None
    # Spoken/typed fillers around the ask do not change the intent.
    low = re.sub(r"^(?:(?:hey|hi|hello|hola|ok|okay|please|"
                 r"por favor|lexi)\s+)+", "", low)
    low = re.sub(r"(?:\s+(?:please|thanks|thank you|lexi|"
                 r"por favor|gracias))+$", "", low)
    if low in _HELP_ES or any(p.match(low)
                              for p in _HELP_PATTERNS_ES):
        # English only (2026-12-20): Spanish help is gated off;
        # the session answers Spanish input with the English-only
        # reply before this parser is even reached.
        return "es" if language.spanish_enabled() else None
    if low in _HELP_EN or any(p.match(low)
                              for p in _HELP_PATTERNS_EN):
        return "en"
    return None


def help_text(lang="en", setup=True) -> str:
    if not setup:                                  # in an app: without the setup, the phases counted from there (2026-12-29)
        t = re.sub(r"Phase 1, setup: .*?'check my setup'\. ", "", help_text("en"))
        return re.sub(r"Phase (\d)", lambda m: f"Phase {int(m[1]) - 1}", t)
    if lang == "es" and language.spanish_enabled():
        return (
            "Claro. Puedo ayudarte en cuatro fases. "
            "Fase 1, configuracion: dime 'ayudame a configurar' y te "
            "guio paso a paso. Fase 2, resumenes: preguntame "
            "'que esta pendiente' o 'que necesita mi atencion'. "
            "Fase 3, operar AI-Prowler: pideme buscar, crear, "
            "programar, enviar o cobrar algo; antes de cualquier "
            "accion importante te muestro una tarjeta exacta para "
            "aprobar. Fase 4, tareas y respuestas: dime un objetivo "
            "de varios pasos, preguntame por un registro, o dime "
            "'abre CRM'. Tambien: 'donde estoy', 'deshacer', "
            "'arregla eso' y 'que hiciste hoy'.")
    return (
        "Here's how I can help, by phase. "
        "Phase 1, setup: say 'help me set up' and I'll walk you "
        "through setup one step at a time (next/skip/back/done), "
        "or ask 'check my setup'. "
        "Phase 2, pending summaries: ask 'what's pending', "
        "'what needs me', 'CRM pending', 'morning briefing', or "
        "'end of day'. "
        "Phase 3, operate AI-Prowler: ask me to look something up, "
        "create, schedule, send, or charge -- I show an exact "
        "confirmation card before anything consequential runs. "
        "Phase 4, smart tasks and answers: give me a multi-step "
        "goal, ask about a record ('this estimate'), or say "
        "'open CRM' / 'open job 42' and I'll land on it. "
        "On any page of the Estimator, ask 'what do I do next?' and "
        "I'll read you the Director's next steps for that page. "
        "Also: 'where am I', 'undo', 'fix that', and "
        "'what did you do today'. Direct app use and "
        "Claude/Grok/Muse always work beside me.")


def help_spoken(lang="en") -> str:
    """Short spoken help; the full phase detail is printed only
    (2026-12-19: speaking the whole help buried the avatar)."""
    if lang == "es" and language.spanish_enabled():
        return ("Claro. Puedo guiarte en la configuracion, decirte "
                "que esta pendiente, operar AI-Prowler con tu "
                "aprobacion y hacer tareas de varios pasos. El "
                "detalle completo esta en el texto.")
    return ("Here's the short version: I can guide setup, tell you "
            "what's pending, operate AI-Prowler with your approval, "
            "and run multi-step tasks. The full detail is in the "
            "transcript.")


def provider_status() -> dict:
    """Which reasoning providers have a key configured (never the key)."""
    status = {"claude": False, "grok": False, "muse": False, "open": False,
              "selected": "claude", "ready": False}
    try:
        import desk_agent_providers as prov
        status["claude"] = bool(prov.has_agent_key("anthropic"))
        status["grok"] = bool(prov.has_agent_key("grok"))
        try:
            status["muse"] = bool(prov.has_agent_key("muse"))
        except Exception:
            pass
    except Exception:
        pass
    try:
        import task_queue_automation as tqa
        status["selected"] = tqa.load_config().get("provider", "claude")
    except Exception:
        pass
    has = key_help.which({"provider": status["selected"]})      # any saved key will do, not only the chosen one's (2026-12-27)
    status["selected"] = has or status["selected"]
    status["ready"] = bool(has)
    status["open"] = has == "open"
    status["note"] = "The AI on this PC answers, without a key." if has == "open" else "An AI key is saved." if has else "I can still show you around and tell you what's pending without one."
    return status


def setup_status(user_id: str = "owner", engine=None) -> dict:
    """Setup Center truth via the Sprint 2 engine: progress + detection,
    never a Lexi copy. Includes first-start offer flag (incomplete only)."""
    return (engine or SetupEngine()).status(user_id)


def sanitize_location(location) -> dict:
    """Location contract (spec 9.6): app + route/screen + optional safe
    record type/id/label, explicitly reported by the app. Anything else
    (page text, form values, secrets) is dropped, never stored."""
    loc = location if isinstance(location, dict) else {}
    app = str(loc.get("app") or "").strip().lower()
    if app not in APPS:
        app = ""
    out = {"app": app,
           "route": str(loc.get("route") or "")[:200],
           "screen": str(loc.get("screen") or "")[:120]}
    if app == "desktop_gui" and loc.get("follow") is True:
        # Her small window beside AI-Prowler: whichever tab is open there now (2026-12-25)
        from . import gui_bridge
        out["screen"] = gui_bridge.open_tab() or out["screen"]
    rec = loc.get("record") if isinstance(loc.get("record"), dict) else {}
    rtype = re.sub(r"[^a-z_]", "", str(rec.get("type") or "").lower())[:40]
    rid = str(rec.get("id") or "")[:80]
    label = str(rec.get("label") or "")[:120]
    # A label/id that looks like a secret is not a safe record reference.
    if re.search(r"(api[_-]?key|password|secret|token|bearer)\s*[:=]",
                 label + " " + rid, re.I):
        rid, label = "", ""
    out["record"] = ({"type": rtype, "id": rid, "label": label}
                     if (rtype or rid or label) else None)
    return out


def describe_location(location) -> str:
    loc = sanitize_location(location)
    if not loc["app"]:
        return "I don't have a current app reported yet."
    text = f"We're in {APP_LABELS.get(loc['app'], loc['app'])}"
    where = app_pages.label(loc["app"], loc["screen"]) or loc["screen"] or loc["route"]
    if where:
        text += f", on {where}"
    rec = loc["record"]
    if rec:
        name = rec["label"] or (f"{rec['type']} {rec['id']}".strip())
        if name:
            text += f", looking at {name}"
    return text + "."


_FACT = re.compile(r"\d[\d,.:/-]*\d|\S+@\S+\w")
FILE_WORDS = re.compile(r"\b(?:photos?|pictures?|images?|files?|attach\w*|pdf|spreadsheet|documents? i (?:sent|attached|gave)|page \d+|sheet \d+"
                        r"|summar\w* (?:this|it|that)|(?:save|put|store|upload|download|add) (?:this|it|that|them|these|those)|(?:this|the) (?:document|contract|letter|receipt|invoice|form|manual|label))\b")


TAKE_PICTURE = re.compile(r"^(?:(?:hey|hi|ok|okay|please|lexi|can you|could you|will you|i want to|i need to|let me|let's)[, ]+)*"
                          r"(?:(?:take|snap|shoot|get) (?:a|another|some|the) (?:new )?(?:pictures?|photos?|pics?)|(?:open|use|start|turn on) (?:the |my )?"
                          r"(?:phone'?s? )?camera)\b")
CAMERA_WORDS = ("Tap the camera button beside the box where you type, and take the picture. (On a computer, tap + and pick a picture.) "
                "Then tell me what to do with it: save it to a job, save it to a folder, or ask me about it.")


SETUP_WORDS = FILLER | frozenset("""set setup install installed installing installation get getting started start ai prowler program software app
 apps check done finished finish left next step steps help everything working ready properly correctly status review walk through guide continue
 resume configure begin wizard server""".split())
HELP_WORDS = FILLER | frozenset("""help helping assist assistance lexi today business work ai prowler app here things thing stuff more else something
 someone use you your yourself able capable skills features list commands say ask examples example getting started start""".split())
WHERE_WORDS = FILLER | frozenset("page screen app tab looking open which currently".split())
ONBOARD_WORDS = FILLER | frozenset("onboard onboarding business learn start".split())
DID_WORDS = FILLER | frozenset("today done so far just audit log yesterday this morning afternoon week lately recently".split())
WHICH_AI_WORDS = FILLER | frozenset("""ai provider providers api key keys model models claude grok muse qwen qwen4 using use uses used running run
 runs saved selected set configured connected working lexis ais now this pc local open agent current currently""".split())


class LexiSession:
    """The one logical Lexi for one authenticated user (LEX-040)."""

    def __init__(self, identity: dict, device_class: str = "browser",
                 store: SettingsStore | None = None):
        self.session_id = secrets.token_urlsafe(16)
        self.identity = identity
        self.device_class = device_class
        self.store = store or SettingsStore()
        self.created_at = time.time()
        self.turns = []
        self.voice_told = ""        # what she said about her voice last (tell_about_voice)
        self.mode = None            # session-owned (spec 9.5)
        self.avatar_state = "idle"
        self.task = None            # current setup step / task plan
        self.pending = None         # (PendingAction, approval_token)
        self.surfaces = {}          # surface_id -> registry entry
        self.mode_after = ""                     # asked before they had chosen printed, voice or both
        self.key_wait = self.key_looked = 0      # she explained the AI key: is it saved by now? (key_arrived)
        self.arrival = None         # for the open page that was brought to the front (take_arrival)
        self.active_surface_id = None
        self.location = sanitize_location(None)
        self.voice_lease = {"surface_id": None, "expires_at": 0.0}
        self.seq = 0
        self.events = []
        self.locked = False
        self.setup_engine = SetupEngine()
        self.summary_engine = SummaryEngine(
            setup_status_fn=lambda uid: self.setup_view())
        self.last_summary = None    # Sprint 3 card; session-only
        self.operate_engine = None  # Sprint 4; injectable for tests
        self.manual_engine = None   # manual-RAG help; injectable
        self.task_plan = None       # Sprint 5 multi-step plan
        self.task_engine = None
        self._operate_continuation = None
        self.private_reply = False
        self.there = ("", 0)        # what "take me there" means after an answer from the guide (manual.py, 2026-12-28)
        self.howto_offer = None     # (guide, when): "do it, show me, or explain?" (howto.py, 2026-12-26)
        self.howto_form = None      # what "do it for me" is asking for (howto_form.py)
        self.after = {}             # token -> what to do once she is there: "go to the Customers tab and check who owes me" (2026-12-26)
        self.files = lexi_files.Tray()          # photos and files attached to this conversation, in memory only
        self.intents = {}           # intent_id -> NavigationIntent
        self._seen_client_msgs = {}  # client_msg_id -> events (idempotency)
        self._greet_open_ids = {}    # open_id -> greeting events (per-open)
        self._lock = threading.Lock()
        # One Lexi, one conversation: message turns serialize so a
        # user turn and its answer can never interleave with
        # another surface's turn in the transcript/event log.
        self._message_lock = threading.RLock()

    @property
    def user_id(self) -> str:
        return str(self.identity.get("id") or self.identity.get("name") or "owner")

    # ---- server limits (2026-12-23, lexi/server_limits.py) ----
    def setup_view(self) -> dict:
        """Setup progress, for whoever may set this AI-Prowler up."""
        if not server_limits.can_setup(self.identity):
            return dict(server_limits.NO_SETUP)
        return setup_status(self.user_id, self.setup_engine)

    # 2026-12-29 (David: "It should only ask for Setup when it's in AI Prowler GUI it should never bring that up in an app"): in an app,
    # Lexi's own included, she says nothing about the setup by herself. Asked for in so many words, she still helps with it.
    def _in_an_app(self) -> bool:
        return (self.location or {}).get("app", "") not in ("", "desktop_gui")

    def _in_setup(self) -> bool:
        """Do "next", "fix that" and "take me there" mean the setup? In an app only while they are at it there."""
        if not self.setup_engine.running(self.user_id):
            return False
        return not self._in_an_app() or time.time() - (self.setup_engine.flow(self.user_id).get("updated_at") or 0) < 1800

    def setup_offer(self):
        got = self.setup_engine.offer_result(self.user_id) if server_limits.can_setup(self.identity) and not self._in_an_app() else None
        if got and (got["card"]["setup"]["next"] or {}).get("id") == "agent_key":
            self.key_wait = time.time()
        return got

    def _help_reply(self, lang="en"):
        app = self._in_an_app()
        if server_limits.on_server(self.identity):
            return self._reply(server_limits.help_text(self.identity, setup=not app),
                               spoken=server_limits.help_spoken(self.identity, setup=not app))
        if app:
            more = "" if provider_status()["ready"] else (" Phase 1 works right away. For phase 2 and for free questions I need an AI key, and there "
                                                          "isn't one yet: say 'set up my AI key'.")
            return self._reply(help_text(lang, setup=False) + more, spoken=help_spoken(lang).replace("guide setup, ", ""))
        more = "" if provider_status()["ready"] else (" Phases 1 and 2 work right away. For phase 3 and for free questions I need an AI key, and there "
                                                      "isn't one yet: say 'set up my AI key'.")
        return self._reply(help_text(lang) + more, spoken=help_spoken(lang))

    # ---- settings / mode ----
    def settings(self, device_class: str | None = None) -> dict:
        s = self.store.get(self.user_id, device_class or self.device_class)
        if self.mode is None and s.get("mode"):
            self.mode = s["mode"]       # adopt a previously chosen mode
        if self.mode is not None:
            s = dict(s, mode=self.mode)  # mode follows the one Lexi
        return s

    def set_mode(self, mode, surface_id=None):
        if mode not in ("printed", "voice", "both", None):
            raise ValueError("mode must be printed, voice, or both")
        self.mode = mode
        if surface_id:
            self._claim_voice(surface_id)
        return self._emit("state", state=self.avatar_state, mode=mode)

    # ---- sequenced event log (polling sync, spec 9.5) ----
    def _emit(self, kind, **data) -> dict:
        with self._lock:
            self.seq += 1
            ev = session_event(kind, seq=self.seq, ts=time.time(), **data)
            self.events.append(ev)
            del self.events[:-MAX_EVENTS]
            return ev

    def events_since(self, since: int = 0) -> dict:
        since = max(0, int(since or 0))
        with self._lock:              # she may be answering in another thread
            events, seq = list(self.events), self.seq
        return {"events": [e for e in events if e["seq"] > since], "seq": seq,
                "truncated": bool(events and since < events[0]["seq"] - 1)}

    def diagnostics(self) -> dict:
        """The last manual question's facts: on a company server only this person's own."""
        return debug_log.last_diagnostics(
            self.user_id if server_limits.on_server(self.identity) else "")

    def clear_transcript(self) -> list | None:
        """Empty the conversation on every open Lexi window (David, 2026-12-22). Lexi starts
        fresh: she no longer has the earlier turns either. A card waiting for approval and
        the activity log stay. None = she is in the middle of an answer; try again."""
        if not self._message_lock.acquire(blocking=False):
            return None
        try:
            with self._lock:
                self.turns = []
                self.howto_offer = self.howto_form = None
                self.files.remove()
                self.events = [e for e in self.events
                               if e["type"] not in ("transcript", "caption", "progress")]
            self._emit("files", files=[])
            return [self._emit("cleared")]
        finally:
            self._message_lock.release()

    # ---- surface registry / heartbeat / voice lease ----
    def register_surface(self, kind="widget", app="", device_class="browser",
                         location=None, client_surface_id="",
                         visible=True, focused=False, now=None) -> dict:
        """Idempotent per window: the client sends a stable per-window id
        (sessionStorage), so reloads/service-worker updates reattach to
        the same surface instead of duplicating Lexi."""
        now = time.time() if now is None else now
        kind = kind if kind in SURFACE_KINDS else "widget"
        cid = re.sub(r"[^A-Za-z0-9_-]", "", str(client_surface_id or ""))[:64]
        surface_id = f"{kind}:{app or 'lexi'}:{cid}" if cid else \
            f"{kind}:{app or 'lexi'}:{secrets.token_urlsafe(8)}"
        loc = sanitize_location(location or {"app": app})
        if not loc["app"] and app in APPS:
            loc["app"] = app
        entry = self.surfaces.get(surface_id) or {"surface_id": surface_id}
        entry.update({"kind": kind, "app": app if app in APPS else loc["app"],
                      "device_class": device_class, "location": loc,
                      "visible": bool(visible), "focused": bool(focused),
                      "last_seen": now})
        self.surfaces[surface_id] = entry
        _surface_owners[surface_id] = self.user_id
        self._prune_surfaces(now)
        if visible:
            self.active_surface_id = surface_id
            if loc["app"]:
                self.location = loc
            # A freshly opened Lexi panel/phone is the surface the
            # user is looking at: it claims voice even if
            # document.hasFocus() raced false on load, so a stale
            # widget cannot silently hold the lease (2026-12-19
            # silent greeting). Widgets claim only when focused, so
            # an app tab loading in the background never steals it.
            if focused or kind in ("panel", "phone_pwa"):
                self._claim_voice(surface_id, now=now)
        self._emit("state", state=self.avatar_state,
                   location=self.location, surface_id=surface_id,
                   voice_holder=self.voice_holder(now))
        return entry

    def heartbeat(self, surface_id, visible=True, focused=False,
                  interaction=False, focus_changed=False, location=None,
                  now=None) -> dict | None:
        """Heartbeat alone never steals the voice lease (LEX-043): only a
        Lexi interaction, or a genuine focus change to a visible surface,
        moves it. A background window/phone in a pocket cannot take it."""
        now = time.time() if now is None else now
        entry = self.surfaces.get(surface_id or "")
        if entry is None:
            return None
        entry.update({"visible": bool(visible), "focused": bool(focused),
                      "last_seen": now})
        if location is not None:
            entry["location"] = sanitize_location(location)
        if interaction or (focus_changed and visible and focused):
            self.active_surface_id = surface_id
            if entry["location"].get("app"):
                self.location = entry["location"]
            self._claim_voice(surface_id, now=now)
        self._prune_surfaces(now)
        return entry

    def report_location(self, surface_id, location, now=None) -> dict | None:
        now = time.time() if now is None else now
        entry = self.surfaces.get(surface_id or "")
        if entry is None:
            return None
        entry["location"] = sanitize_location(location)
        entry["last_seen"] = now
        # Only the last-active surface's location is Lexi's current one;
        # other surfaces keep theirs as registry state only (spec 9.6).
        if surface_id == self.active_surface_id:
            self.location = entry["location"]
            self._emit("state", state=self.avatar_state,
                       location=self.location, surface_id=surface_id)
        return entry

    def touch_surface(self, surface_id, busy=False, now=None):
        """Refresh a surface on activity. While recording/thinking
        (busy) it is pinned for SURFACE_BUSY_SEC so the 45s stale
        prune can never expire the surface mid-turn -- background
        tabs throttle heartbeat timers past 45s (2026-12-19)."""
        now = time.time() if now is None else now
        entry = self.surfaces.get(surface_id or "")
        if entry is None:
            return None
        entry["last_seen"] = now
        if busy:
            entry["busy_until"] = now + SURFACE_BUSY_SEC
        return entry

    def repair_surface(self, surface_id, kind="", app="",
                       device_class="browser", location=None,
                       now=None) -> dict:
        """Re-register an authenticated same-user surface on demand.

        After a server restart/deploy the in-memory registry is
        empty but the open panel/widget still holds its surface_id;
        erroring ('not registered') stranded the user. The session
        object itself is owner-scoped (one per authenticated user),
        so re-registering the presented id here can never reach
        another user's session. The exact id is preserved so the
        client's state stays valid; approval still needs the exact
        pending card + token in THIS session."""
        now = time.time() if now is None else now
        sid = str(surface_id or "").strip()[:160]
        owner = _surface_owners.get(sid)
        if owner is not None and owner != self.user_id:
            return None  # another user's live surface: never repair
        parts = sid.split(":")
        k = kind if kind in SURFACE_KINDS else (
            parts[0] if parts and parts[0] in SURFACE_KINDS else "widget")
        a = app if app in APPS else (
            parts[1] if len(parts) > 1 and parts[1] in APPS else "")
        if not sid:
            return self.register_surface(kind=k, app=a,
                                         device_class=device_class,
                                         location=location, now=now)
        loc = sanitize_location(location or {"app": a})
        if not loc["app"] and a:
            loc["app"] = a
        entry = self.surfaces.get(sid) or {"surface_id": sid}
        entry.update({"kind": k, "app": a or loc["app"],
                      "device_class": device_class, "location": loc,
                      "visible": True, "focused": True,
                      "last_seen": now, "repaired_at": now})
        self.surfaces[sid] = entry
        _surface_owners[sid] = self.user_id
        self.active_surface_id = sid
        if loc["app"]:
            self.location = loc
        self._claim_voice(sid, now=now)
        self._emit("state", state=self.avatar_state,
                   location=self.location, surface_id=sid,
                   voice_holder=self.voice_holder(now))
        return entry

    def _prune_surfaces(self, now=None):
        now = time.time() if now is None else now
        stale = [sid for sid, e in list(self.surfaces.items())
                 if now - e.get("last_seen", now) > SURFACE_STALE_SEC
                 and float(e.get("busy_until") or 0) <= now]
        for sid in stale:
            self.surfaces.pop(sid, None)
            if _surface_owners.get(sid) == self.user_id:
                _surface_owners.pop(sid, None)
            if self.active_surface_id == sid:
                self.active_surface_id = None
            # Lease holder closing mid-line: speech stops there; the line
            # is never restarted on another surface (spec 9.5).
            if self.voice_lease["surface_id"] == sid:
                self.voice_lease = {"surface_id": None, "expires_at": 0.0}

    def _claim_voice(self, surface_id, now=None):
        now = time.time() if now is None else now
        if surface_id in self.surfaces:
            self.voice_lease = {"surface_id": surface_id,
                                "expires_at": now + VOICE_LEASE_SEC}

    def voice_holder(self, now=None):
        now = time.time() if now is None else now
        if self.voice_lease["expires_at"] <= now:
            return None
        return self.voice_lease["surface_id"]

    def can_speak(self, surface_id, now=None) -> bool:
        # Strictly the lease holder speaks (2026-12-19 overlap):
        # holder None used to mean EVERY surface could speak. Every
        # speaking path claims first -- register (panel/phone or
        # focused widget), greet, message, summary, operate/task/
        # setup actions, repair, interaction heartbeat -- so no
        # legitimate speaker is silenced by requiring the holder.
        return bool(surface_id) and \
            self.voice_holder(now) == surface_id

    def _tag_reply_events(self, events, surface_id):
        """Target spoken lines at the acting surface so every other
        surface stays silent for them, whatever its lease snapshot
        says (one conversation, one voice)."""
        if surface_id:
            for ev in events or []:
                if ev.get("type") == "transcript" and \
                        ev.get("role") == "lexi" and \
                        not ev.get("target_surface_id"):
                    ev["target_surface_id"] = surface_id
        return events

    # ---- pending confirmation (server-owned, spec 9.5/12.2) ----
    def create_pending(self, *, tool, summary, payload=None, amount_usd=None,
                       destructive=False, ttl_sec=300, now=None) -> dict:
        action, token = PendingAction.create(
            user_id=self.user_id, session_id=self.session_id, tool=tool,
            summary=summary, payload=payload, amount_usd=amount_usd,
            destructive=destructive, ttl_sec=ttl_sec, now=now)
        self.pending = (action, token)
        self.avatar_state = "needs_you"
        card = self.pending_card()
        self._emit("confirmation_request", card=card, state="needs_you")
        return card

    def pending_card(self):
        """Identical exact card + token + expiry on every surface."""
        if not self.pending:
            return None
        action, token = self.pending
        if action.used or time.time() > action.expires_at:
            return None
        return dict(action.card(), approval_token=token,
                    session_id=self.session_id)

    def resolve_pending(self, *, surface_id=None, action_id="", token="",
                        method="tap", phrase="", now=None) -> dict:
        """Approve/decline from any surface of the same user. Bare 'yes'
        never sends/charges/deletes (contracts.evaluate enforces it).
        Sprint 4: approval executes the exact pending tool once and
        resumes the reasoning loop; decline executes nothing."""
        if surface_id and surface_id not in self.surfaces:
            self.repair_surface(surface_id)  # same-user; token gates
        if not self.pending:
            return {"ok": False, "error": "no_pending"}
        action, _token = self.pending
        if action_id and action_id != action.action_id:
            return {"ok": False, "error": "wrong_action"}
        if method == "decline":
            if not token or token != _token:
                return {"ok": False, "error": "bad_token"}
            self.pending = None
            self.avatar_state = "idle"
            result = self._operate().resume(self, approved=False,
                                             surface_id=surface_id)
            result = self._task_after_confirmation(result, surface_id)
            events = self._tag_reply_events(self._reply(
                result["text"], card=result.get("card"),
                clip="held" if not result.get("card") else None),
                surface_id)
            self._emit("card", card={"type": "confirmation_resolved",
                                     "action_id": action.action_id,
                                     "outcome": "held"})
            return {"ok": True, "outcome": "held", "events": events}
        ok, reason = action.consume(
            token=token, method=method, phrase=phrase,
            user_id=self.user_id, session_id=self.session_id, now=now)
        if not ok:
            return {"ok": False, "error": reason,
                    "card": self.pending_card()}
        self.pending = None
        self.avatar_state = "idle"
        if surface_id:
            self._claim_voice(surface_id)
        result = self._operate().resume(self, approved=True,
                                         surface_id=surface_id)
        result = self._task_after_confirmation(result, surface_id)
        events = self._tag_reply_events(self._reply(
            result["text"], card=result.get("card"),
            clip="done" if not result.get("card") else None),
            surface_id)
        self._emit("card", card={"type": "confirmation_resolved",
                                 "action_id": action.action_id,
                                 "outcome": "approved"})
        self._audit("confirm", "approved", action.tool)
        return {"ok": True, "outcome": "approved", "events": events}

    # ---- Phase 3 operate (Sprint 4) ----
    def _manual(self):
        if self.manual_engine is None:
            self.manual_engine = manual.ManualEngine(self._operate())
        return self.manual_engine

    def prewarm_manual(self, reason="greet"):
        """Nonblocking cold-RAG prewarm on greet/session (2026-12-20):
        the first guide search after startup pays Chroma/embedding
        init, so start it in the background before the first how-to
        question. Single-flight in lexi.manual; never blocks greet."""
        try:
            if self.settings().get("enabled", True):
                if key_help.which() == "open":               # it wakes up and reads who she is, before the first question
                    threading.Thread(target=self._operate().warm, args=(self,), daemon=True, name="lexi-local-warm").start()
                return self._manual().prewarm(self, reason=reason)
        except Exception:
            pass
        return {"started": False}

    def _operate(self):
        if self.operate_engine is None:
            budget = float(self.settings().get("operate_budget_usd", 0.50))
            self.operate_engine = OperateEngine(budget_usd=budget)
        return self.operate_engine

    def operate_action(self, action, surface_id=None):
        """Undo / fix-that / audit-today card buttons + commands."""
        if surface_id and surface_id in self.surfaces:
            self.active_surface_id = surface_id
            self._claim_voice(surface_id)
        eng = self._operate()
        if action == "undo":
            result = eng.undo(self)
        elif action == "fix":
            result = eng.fix_that(self)
        elif action == "audit_today":
            result = {"text": eng.audit.today_summary(self.user_id)}
        else:
            result = {"text": "I don't know that action."}
        return self._tag_reply_events(
            self._reply(result["text"], card=result.get("card")),
            surface_id)

    # ---- Phase 4 smart tasks / answers / navigation (Sprint 5) ----
    def _tasks(self):
        if self.task_engine is None:
            self.task_engine = TaskEngine(self._operate())
        return self.task_engine

    def _task_after_confirmation(self, result, surface_id=None):
        plan = getattr(self, "task_plan", None)
        if plan is not None and plan.status in ("running", "paused"):
            return self._tasks().resume_after_confirmation(
                self, result, surface_id=surface_id)
        return result

    def task_action(self, action, surface_id=None, goal=""):
        self.touch_surface(surface_id, busy=True)
        self._operate().progress_cb = \
            lambda stage: self._progress(stage, surface_id)
        if surface_id and surface_id in self.surfaces:
            self.active_surface_id = surface_id
            self._claim_voice(surface_id)
        if action == "start_task":
            result = self._tasks().start(self, goal, surface_id=surface_id)
        else:
            result = self._tasks().action(self, action,
                                           surface_id=surface_id)
        card = result.get("pending") or result.get("card")
        return self._tag_reply_events(
            self._reply(result["text"], card=card), surface_id)

    def _tab_asked_for(self, text, surface_id) -> str:
        """"Go to the Settings tab", said beside the AI-Prowler window."""
        if self.pending or (self.location or {}).get("app") != "desktop_gui" or \
                (self.surfaces.get(surface_id or "") or {}).get("device_class") == "phone" or \
                not server_limits.can_setup(self.identity):
            return ""
        return navigation.parse_tab_command(text, server_limits.on_server(self.identity))

    def open_tab(self, tab, show="", surface_id=None, rest=""):
        """Open a tab of the AI-Prowler window on this PC (gui_bridge.enqueue_show)."""
        from . import gui_bridge
        got = gui_bridge.enqueue_show(self.user_id, tab, show)
        p = app_pages.page("desktop_gui", tab)
        if got["ok"]:
            self.location = sanitize_location({"app": "desktop_gui", "screen": tab})
            say = f"Here's {p['label']}. {p['about']}" + ("" if rest else " Ask me what to do next if you'd like the steps.")
        else:
            say = f"I can't reach the AI-Prowler window just now. Click {p['label'].replace('the ', 'its ', 1)} there."
        self._audit("open_tab", "ok" if got["ok"] else got["error"], tab)
        return self._tag_reply_events(self._reply(say, card=self._then_card(rest, self.location) if got["ok"] else None), surface_id)

    def _later(self, rest, location=None, keep=180) -> str:
        """Keeps what is to be done after a move; the page asks for it by this token when it's there. '' when there is nothing."""
        if not rest:
            return ""
        now = time.time()
        self.after = {k: v for k, v in self.after.items() if now - v["at"] < v.get("keep", 180)}
        token = secrets.token_urlsafe(12)
        self.after[token] = {"text": rest, "at": now, "location": location, "keep": keep}
        return token

    def _then_card(self, rest, location=None):
        """For a move that this page doesn't make itself (a tab of the AI-Prowler window): the rest follows a moment later."""
        return {"type": "then", "then": self._later(rest, location)} if rest else None

    def take_arrival(self, surface_id, focused=False):
        """What the page that was just brought to the front still has to do; once, and only for that page (open_tab.py, 2026-12-27)."""
        a, s = self.arrival, self.surfaces.get(surface_id or "") or {}
        if not a:
            return None
        age = time.time() - a["at"]
        if age > 30:
            self.arrival = None
            return None
        if s.get("app") != a["app"] or s.get("kind") != "widget" or surface_id == a["from"] or not (focused or age > 2.5):
            return None
        self.arrival = None
        return {"route": a["route"], "popup": a["popup"]}

    def open_window(self, tab="", surface_id=None, rest=""):
        """Bring the AI-Prowler window to the front, from any app (2026-12-26: "Lexi should be able to go ... to/from AI-Prowler GUI")."""
        from . import gui_bridge
        server = server_limits.on_server(self.identity)
        surface = self.surfaces.get(surface_id or "") or {}
        where = "the server PC" if server else "your PC"
        if not server_limits.can_setup(self.identity):
            say = "The AI-Prowler window is on the server PC, and only the owner uses it."
        elif self._on_phone(surface_id):
            say = f"The AI-Prowler window is on {where}, so I can't show it on this phone. Click me there and I'll take you to any of its tabs."
        else:
            got = gui_bridge.enqueue_show(self.user_id, tab, "", front=True, popup=surface.get("popup"))
            self._audit("open_window", "ok" if got["ok"] else got["error"], tab)
            if got["ok"]:
                p = app_pages.page("desktop_gui", tab) if tab else None
                self.location = sanitize_location({"app": "desktop_gui", "screen": tab or gui_bridge.open_tab()})
                say = (f"Here's {p['label']} of the AI-Prowler window" + (" on the server PC. " if server else ". ") + p["about"]) if p else \
                    ("I've brought the AI-Prowler window to the front" + (" on the server PC." if server else "."))
                return self._tag_reply_events(self._reply(say, card=self._then_card(rest, self.location)), surface_id)
            say = f"The AI-Prowler window isn't open on {where}. Open AI-Prowler there, and I'll be in it."
        return self._tag_reply_events(self._reply(say), surface_id)

    def _on_phone(self, surface_id) -> bool:
        return (self.surfaces.get(surface_id or "") or {}).get("device_class") == "phone" or ":assistant-" in str(surface_id or "")

    def places(self, surface_id=None) -> str:
        """Where she can take them from here. The AI-Prowler window is a program on the PC: never offered on a phone, nor to who doesn't use it
        (2026-12-29, the owner: "that is not possible on a cell phone")."""
        return "any app, any of its tabs, or my own Lexi app" + (
            "" if self._on_phone(surface_id) or not server_limits.can_setup(self.identity) else ", or the AI-Prowler window")

    def open_lexi(self, surface_id=None, rest=""):
        """Her own page, /lexi/: the Lexi app on a phone, of this same AI-Prowler. The conversation goes along (2026-12-29)."""
        surface = self.surfaces.get(surface_id or "") or {}
        if ":assistant-" in str(surface_id or ""):
            return self._tag_reply_events(self._reply("I can't open an app from here. Open Lexi from your phone's home screen."), surface_id)
        if surface.get("kind") in ("panel", "phone_pwa"):
            return self._tag_reply_events(self._reply("You're in the Lexi app already.", card=self._then_card(rest)), surface_id)
        route = "/lexi/?intent=here" + (f"&lexi_then={self._later(rest)}" if rest else "")
        intent = NavigationIntent.create(user_id=self.user_id, target_id="app.lexi", session_id=self.session_id, origin_surface_id=surface_id or "",
                                         origin_app=surface.get("app", ""), destination_app="lexi", destination_route=route)
        self.intents[intent.intent_id] = intent
        return self._tag_reply_events(self._reply("Opening the Lexi app.", card={
            "type": "navigation", "app": "lexi", "route": route, "exact": False, "record_type": "", "record_id": "", "highlight": False, "fallback": "",
            "intent": {"intent_id": intent.intent_id, "surface_id": surface_id or "", "expires_at": intent.expires_at, "route": route}}), surface_id)

    # ---- going somewhere: any app, any tab, the AI-Prowler window (2026-12-26) ----
    def _where_to(self, text, surface_id):
        """What this asks to be taken to: ("tab", its name) of the window, ("window", tab or ""), ("app", app), ("place", howto.place) or None."""
        tab = self._tab_asked_for(text, surface_id)
        if tab:
            return "tab", tab
        app = navigation.parse_app(text)
        if app:
            return ("window", "") if app == "desktop_gui" else ("app", app)
        here, server = (self.location or {}).get("app") or "", server_limits.on_server(self.identity)
        m = re.search(r"(?i)^(.*?)\s+(?:in|on|of|from)\s+(?:the\s+)?(?:ai[- ]?prowler(?:'s)?(?: (?:gui|window|program|app))?|gui|main window)[\s.!?]*$", text)
        if m:                                                 # "the Settings tab in the AI-Prowler window"
            tab = navigation.parse_tab_command(m[1] if re.search(r"\b(?:tab|page)\b", m[1]) else m[1] + " tab", server)
            if tab:
                return "window", tab
        p = howto.place(text, here)
        if p and (here not in howto.PAGES or p["app"] == here or server_limits.app_block(self.identity, p["app"]) == ""):
            return "place", p
        tab = navigation.parse_tab_command(text, server) if server_limits.can_setup(self.identity) else ""
        if tab:                                               # a tab that only the window has: Smart Scan, Index Docs, Small Business ...
            return "window", tab
        return ("place", p) if p else None

    def _go(self, text, surface_id=None, rest=""):
        """Takes them there, then does the rest of the sentence there. None: this asks for something else."""
        d = self._where_to(text, surface_id)
        if d is None and not rest:
            for first, after in navigation.split_go(text):
                d = self._where_to(first, surface_id)
                if d:
                    rest = after
                    break
        if d is None:
            none = howto.no_such_tab(text, (self.location or {}).get("app") or "")
            return self._howto_say(none, surface_id) if none else None
        kind, what = d
        if rest and ":assistant-" in str(surface_id or ""):      # Hey Siri: nothing to move, so just what was asked
            return self._message_impl(rest, surface_id, rest={"text": rest})
        if kind == "tab":
            return self.open_tab(what, surface_id=surface_id, rest=rest)
        if kind == "window":
            if (self.location or {}).get("app") == "desktop_gui" and self._beside_window(surface_id):
                if what:
                    return self.open_tab(what, surface_id=surface_id, rest=rest)
                return self._tag_reply_events(self._reply("You're in the AI-Prowler window already.", card=self._then_card(rest, self.location)), surface_id)
            return self.open_window(what, surface_id, rest)
        if kind == "app":
            if what == "lexi":
                return self.open_lexi(surface_id, rest)
            if what == "hr":
                what = "hr_portal"                        # HR Admin only when it's asked for by name (2026-12-29, the owner)
            return self.open_record({"app": what}, surface_id=surface_id, rest=rest)
        return self._howto_go(what, surface_id, rest)

    def open_record(self, req, surface_id=None, rest=""):
        blocked = server_limits.app_block(self.identity, req.get("app", ""))
        if blocked and self._beside_window(surface_id) and server_limits.switched_off(self.identity, req.get("app", "")):
            return self._switch(req["app"], "on", surface_id)      # in the AI-Prowler window she shows where it is switched on
        if blocked:
            return self._tag_reply_events(self._reply(blocked), surface_id)
        here = (self.location or {}).get("app") or ""
        if req.get("app") == here and not req.get("record_id") and (self.surfaces.get(surface_id or "") or {}).get("kind") == "widget":
            say = f"You're in {navigation.APP_LABELS.get(here, here)} already."
            return self._tag_reply_events(self._reply(say, card=self._then_card(rest)), surface_id)
        land = navigation.landing(req.get("app", ""),
                                  record_type=req.get("record_type", ""),
                                  record_id=req.get("record_id", ""))
        origin = self.surfaces.get(surface_id or "", {})
        intent = NavigationIntent.create(
            user_id=self.user_id,
            target_id=f"app.{land['app']}" if land["app"] else "app.jobs",
            record_id=land["record_id"], session_id=self.session_id,
            origin_surface_id=surface_id or "",
            origin_app=origin.get("app", ""),
            destination_app=land["app"],
            destination_route=land["route"])
        self.intents[intent.intent_id] = intent
        label = navigation.APP_LABELS.get(land["app"], land["app"])
        if ":assistant-" in str(surface_id or ""):
            # Hey Siri, Ask Lexi: there is no screen of hers to open it on, and it mustn't open on the PC instead
            return self._tag_reply_events(self._reply(
                f"I can't open an app from here. Open {label} from your phone's home screen, or ask me in the Lexi app."),
                surface_id)
        # surface_id: every Lexi window sees the card, only the one that asked follows it (David, 2026-12-23)
        card = {"type": "navigation", **land,
                "intent": {"intent_id": intent.intent_id,
                         "surface_id": surface_id or "",
                         "expires_at": intent.expires_at,
                         "route": land["route"]}}
        if rest:
            card["route"] = card["intent"]["route"] = land["route"] + ("&" if "?" in land["route"] else "?") + "lexi_then=" + self._later(rest)
            card["fallback"] = ""
        if land["exact"]:
            text = (f"Opening {land['record_type'].replace('_', ' ')} "
                    f"{land['record_id']} in {label}, highlighted.")
        else:
            text = f"Opening {label}."
            card["fallback"] = ""
        return self._tag_reply_events(
            self._reply(text, card=card), surface_id)

    # ---- Phase 1 guided setup (Sprint 2) ----
    def setup_action(self, action, step_id="", surface_id=None):
        """Deterministic setup flow action. take_me_there mints a
        user-bound expiring NavigationIntent and queues the desktop
        GUI bridge command; web steps carry their deep-link route.
        No tool execution, no model spend."""
        if surface_id and surface_id in self.surfaces:
            self.active_surface_id = surface_id
            self._claim_voice(surface_id)
        if not server_limits.can_setup(self.identity):
            self._audit("setup", "refused_not_owner", action)
            return self._tag_reply_events(
                self._reply(server_limits.SETUP_OWNER_ONLY), surface_id)
        result = self.setup_engine.action(self.user_id, action, step_id)
        card = result.get("card") or {}
        if (card.get("step") or {}).get("id") == "agent_key" and card["step"]["state"] == "not_started":
            self.key_wait = time.time()
        target = result.pop("target", None)
        if target is not None:
            origin = self.surfaces.get(surface_id or "", {})
            intent = NavigationIntent.create(
                user_id=self.user_id, target_id=target["target_id"],
                session_id=self.session_id,
                origin_surface_id=surface_id or "",
                origin_app=origin.get("app", ""),
                destination_app="desktop" if target["desktop_required"]
                else target["route"].strip("/"),
                destination_route=target["route"])
            self.intents[intent.intent_id] = intent
            card = dict(card)
            card["intent"] = {
                "intent_id": intent.intent_id,
                "target_id": intent.target_id,
                "expires_at": intent.expires_at,
                "tab": target["tab"], "section": target["section"],
                "route": target["route"],
                "desktop_required": target["desktop_required"],
                "fallback": target["fallback"]}
            if target["desktop_required"] and origin.get("device_class") == "phone":
                # asked on the phone: the window on the PC stays as it is; the card says where to go there
                card["intent"]["gui_queued"] = False
            elif target["desktop_required"]:
                try:
                    from . import gui_bridge
                    queued = gui_bridge.enqueue(intent)
                    card["intent"]["gui_queued"] = bool(queued.get("ok"))
                except Exception:
                    card["intent"]["gui_queued"] = False
            self._audit("setup_navigate", target["target_id"],
                        target["fallback"])
        self.task = {"kind": "setup",
                     "current": (card.get("step") or {}).get("id", "")}
        return self._tag_reply_events(
            self._reply(result["text"], card=card), surface_id)

    # ---- Phase 2 pending summaries (Sprint 3) ----
    def next_steps(self, surface_id=None) -> list:
        """The open page's next steps (page_help.py). Reads only."""
        self.avatar_state = "thinking"
        got = page_help.answer(self)
        if got.get("summary"):
            return self.summary_action(got["summary"],
                                       surface_id=surface_id)
        return self._reply(got["text"], card=got.get("card"),
                           spoken=got.get("spoken"))

    def summary_action(self, kind="pending", surface_id=None,
                       scheduled=False):
        """Deterministic read-only summary. Morning kind plays the
        canned briefing clip intro, then the dynamic summary lines
        (lip-sync rig + captions on the surface). No writes, no model
        spend; only the voice-lease holder speaks (surface rule)."""
        if surface_id and surface_id in self.surfaces:
            self.active_surface_id = surface_id
            self._claim_voice(surface_id)
        if kind == "setup" and not server_limits.can_setup(self.identity):
            return self._tag_reply_events(
                self._reply(server_limits.SETUP_OWNER_ONLY), surface_id)
        role = server_limits.role_of(self.identity)
        extra = {"identity": self.identity} if \
            server_limits.on_server(self.identity) else {}
        if self._in_an_app() and kind != "setup":
            extra["setup"] = False
        card = self.summary_engine.build(
            kind=kind, role=role, user_id=self.user_id, **extra)
        self.last_summary = card
        self.task = {"kind": "summary", "current": card["kind"]}
        events = []
        if card["kind"] == "morning":
            events += self._reply(CANNED["morning_briefing"],
                                  clip="morning_briefing")
        events += self._reply(card["spoken"], card=card)
        if scheduled or card["kind"] in ("morning", "eod"):
            # A delivered/explicit briefing satisfies that period, so
            # the scheduled one is never repeated (no nagging).
            try:
                self.summary_engine.mark_delivered(
                    user_id=self.user_id, kind=card["kind"])
            except Exception:
                pass
        self._audit("summary", card["kind"],
                    f"{card['total_items']} items")
        return self._tag_reply_events(events, surface_id)

    def open_summary_item(self, index, surface_id=None):
        """Tap-to-open: mint a user-bound expiring navigation intent
        for an item from THIS session's last summary (client cannot
        supply an arbitrary route)."""
        card = self.last_summary or {}
        items = card.get("items") or []
        try:
            item = items[int(index)]
        except (TypeError, ValueError, IndexError):
            return self._reply(
                "That summary item is no longer on the card. "
                "Ask me what's pending and I'll refresh it.")
        origin = self.surfaces.get(surface_id or "", {})
        land = navigation.landing(
            item.get("source_app", ""), kind=item.get("kind", ""),
            record_type=item.get("record_type", ""),
            record_id=str(item.get("record_id") or ""),
            label=item.get("anchor", ""))
        intent = NavigationIntent.create(
            user_id=self.user_id,
            target_id=item.get("target_id") or "app.jobs",
            record_id=str(item.get("record_id") or ""),
            session_id=self.session_id,
            origin_surface_id=surface_id or "",
            origin_app=origin.get("app", ""),
            destination_app=str(item.get("source_app") or ""),
            destination_route=land["route"])
        self.intents[intent.intent_id] = intent
        out = dict(item)
        out["intent"] = {"intent_id": intent.intent_id,
                         "surface_id": surface_id or "",
                         "expires_at": intent.expires_at,
                         "route": land["route"], "exact": land["exact"],
                         "fallback": land["fallback"]}
        return self._tag_reply_events(self._reply(
            f"Opening {item.get('title', 'that item')} in "
            f"{item.get('source_app', 'the app')}.",
            card={"type": "summary_open", "item": out}), surface_id)

    def due_scheduled_briefing(self):
        """Opt-in morning/eod briefing due now, or None. Quiet hours
        and once-per-period delivery live in the engine."""
        try:
            return self.summary_engine.due_briefing(
                user_id=self.user_id, settings=self.settings())
        except Exception:
            return None

    def claim_intent(self, intent_id, now=None):
        """Owner-checked, expiring intent validation (Sprint 0 contract)."""
        intent = self.intents.get(str(intent_id or ""))
        if intent is None or not intent.valid_for(self.user_id, now):
            return None
        return intent

    def lock(self):
        """Sign-out/lock: pending confirmations expire everywhere at
        once, location is cleared (no location trail), surfaces drop."""
        self.locked = True
        self.pending = None
        self.intents = {}
        self.location = sanitize_location(None)
        self.surfaces = {}
        self.active_surface_id = None
        self.voice_lease = {"surface_id": None, "expires_at": 0.0}
        self.avatar_state = "idle"
        self._emit("state", state="locked")

    # ---- snapshot / capabilities ----
    def snapshot(self, surface_id=None, now=None) -> dict:
        self._prune_surfaces(now)
        return {"session_id": self.session_id, "seq": self.seq,
                "mode": self.mode, "avatar_state": self.avatar_state,
                "task": self.task, "location": self.location,
                "location_text": describe_location(self.location),
                "surfaces": list(self.surfaces.values()),
                "active_surface_id": self.active_surface_id,
                "voice_holder": self.voice_holder(now),
                "can_speak": self.can_speak(surface_id, now)
                if surface_id else False,
                "pending_card": self.pending_card(),
                "task_plan": (self.task_plan.card()
                              if getattr(self, "task_plan", None)
                              else None),
                "setup_flow": self.setup_engine.flow(self.user_id),
                "diagnostics": self.diagnostics(),
                "files": self.files.public(),
                "turns": self.turns[-50:]}

    def attach_file(self, name: str, data: bytes) -> dict:
        got = self.files.add(name, data)
        self._audit("attach", "ok", f"{got['kind']}, {len(data)} bytes")       # never its name or what it says
        self._emit("files", files=self.files.public())
        return got

    def remove_file(self, fid: str = "") -> None:
        self.files.remove(fid)
        self._emit("files", files=self.files.public())

    def capabilities(self, device_class: str | None = None,
                     surface_id=None) -> dict:
        s = self.settings(device_class)
        return {
            "session_id": self.session_id,
            "user": {"name": self.identity.get("name", ""),
                     "role": server_limits.role_of(self.identity)},
            "mode_of_install": self.identity.get("mode", "personal"),
            "phase_capability": PHASE_CAPABILITY,
            "settings": s,
            "needs_mode_choice": s["mode"] is None,
            "setup": self.setup_view(),
            "summaries": {"opt_in": bool(s.get("briefing_opt_in")),
                          "morning_time": s.get("briefing_morning_time"),
                          "evening_time": s.get("briefing_evening_time"),
                          "quiet_hours": s.get("quiet_hours"),
                          "commands": ["what's pending", "what needs me",
                                       "morning briefing", "end of day"]},
            "operate": {"phase": 3,
                        "budget_usd_per_request":
                            s.get("operate_budget_usd", 0.50),
                        "confirmation": "exact card; bare yes never "
                                        "sends/charges/deletes; tap "
                                        "required destructive and over "
                                        "threshold",
                        "commands": ["undo", "fix that",
                                     "what did you do today"]},
            "diagnostics": self.diagnostics(),
            "provider": provider_status(),
            "stt": stt_status(), "tts": tts_status(),
            "avatar": {"clips": "pre-rendered, zero runtime AI credits",
                       "canned_clips": CLIP_FILES,
                       "speaking_loop": "muted greeting clip loop + "
                                        "captions + local voice "
                                        "(not true lip-sync)",
                       "confirmation_clip": "not shipped (viseme retake pending)"},
            "snapshot": self.snapshot(surface_id),
        }

    def _audit(self, action, outcome, detail="", tool="",
               duration_ms=None, error_kind="", cost_usd=None,
               tool_count=None, request_id=""):
        _audit_store.append({
            "user_id": self.user_id, "role": self.identity.get("role", ""),
            "surface": self.device_class, "session_id": self.session_id,
            "phase": PHASE_CAPABILITY,
            "mode": self.settings()["mode"] or "printed",
            "action": action, "outcome": outcome, "tool": tool,
            "duration_ms": duration_ms, "error_kind": error_kind,
            "cost_usd": cost_usd, "tool_count": tool_count,
            "request_id": request_id,
            "detail": redact(str(detail))[:500]})
        _audit.append(AuditEntry(
            user_id=self.user_id, surface=self.device_class,
            session_id=self.session_id, action=action, outcome=outcome,
            role=self.identity.get("role", ""),
            mode=self.settings()["mode"] or "printed",
            detail=detail).to_dict())
        del _audit[:-200]

    # ---- local abilities (2026-12-20) ----
    # Used by the fixed phrase matchers AND by the operate model when it
    # recognises one of these requests the matchers missed (it calls a
    # lexi_* local tool; actions returns {"local": kind}).
    def _repeat_last_reply(self):
        last = next((t for t in reversed(self.turns[:-1])
                     if t.get("role") == "lexi" and not t.get("notice")), None)
        if last:
            full = last.get("text") or ""
            if last.get("private"):
                self.private_reply = True
            return self._reply(
                "Sure. Here's what I said:\n\n" + full,
                spoken="Sure. " + answers.speech_text(full))
        return self._reply("I haven't said anything yet to repeat.")

    def _transcript_reply(self, lang="en"):
        prior = [dict(t, text=t["spoken_text"]) if t.get("private") else t for t in self.turns[:-1]
                 if str(t.get("text") or "").strip()]
        chunks = answers.transcript_chunks(prior, lang)
        printed = "\n\n".join(chunks)
        return self._reply(printed, spoken=chunks[0],
                           speech_chunks=chunks)

    def _local_reply(self, result, text, surface_id=None):
        kind = result.get("local")
        if kind == "transcript":
            return self._transcript_reply("en")
        if kind == "repeat":
            return self._repeat_last_reply()
        if kind == "help":
            return self._help_reply("en")
        if kind == "last_error":
            diag = self.diagnostics()
            return self._reply(
                diag["summary"],
                card={"type": "diagnostics", "summary": diag["summary"],
                      "log_path": diag["log_path"],
                      "last": diag.get("last")})
        if kind == "next_steps":
            return self.next_steps(surface_id=surface_id)
        if kind == "go_to":
            args = result.get("args") or {}
            where, rest = str(args.get("place") or "")[:80], str(args.get("then") or "")[:500]
            got = self._go(f"go to {where}", surface_id, rest)
            return got if got is not None else self._reply(
                f"I don't know a page called {where or 'that'}. I can go to {self.places(surface_id)}. "
                "For example: \"go to the Customers tab in the CRM\".")
        if kind == "pending":
            want = str((result.get("args") or {}).get("kind") or "pending")
            return self.summary_action(want if want in KINDS else "pending", surface_id=surface_id)
        if kind == "howto":                                            # her walk-through when there is one, else the guide
            question = str(result.get("question") or text)
            app, server = (self.location or {}).get("app") or "", server_limits.on_server(self.identity)
            g = howto.match(question, app, server)
            return self._howto_ask(g, surface_id) if g else self._howto_reply(question, "en", surface_id)
        return self._reply(result.get("text") or "Done.")

    def _ai_answers(self) -> bool:
        """Is there an AI to ask: a key in use, or the AI on this PC switched on, and budget left?"""
        return bool(provider_status()["ready"]) and not spending.why_not(self.identity)

    def _howto_reply(self, text, howto_lang, surface_id=None):
        self.avatar_state = "thinking"
        _started = time.perf_counter()
        result = self._manual().answer(
            self, text, lang=howto_lang, surface_id=surface_id,
            progress=lambda stage: self._progress(stage, surface_id))
        _diag = result.get("diagnostics") or {}
        self._audit(
            "manual",
            _diag.get("error_kind") or result.get("error_kind")
            or "answered",
            detail=(f"searches={_diag.get('search_count')} "
                    f"guide_indexed={_diag.get('guide_indexed')} "
                    f"model={_diag.get('model') or ''}"),
            tool="search_documents",
            duration_ms=_diag.get("duration_ms") if
            _diag.get("duration_ms") is not None else int(
                (time.perf_counter() - _started) * 1000),
            error_kind=_diag.get("error_kind") or
            result.get("error_kind") or "",
            cost_usd=_diag.get("cost_usd", 0.0),
            tool_count=_diag.get("tool_count"),
            request_id=result.get("request_id", ""))
        card = result.get("pending") or result.get("card")
        return self._reply(result["text"], card=card,
                           spoken=result.get("spoken"))

    # ---- conversation ----
    def follow_on(self, token, surface_id=None) -> list | None:
        """She is there: now the rest of what was asked. Once, and only by the token this session gave out."""
        got = self.after.pop(str(token or ""), None)
        if got is None or time.time() - got["at"] > got.get("keep", 180):
            return None
        return self.message(got["text"], surface_id, rest=got)

    def message(self, text: str, surface_id=None,
                client_msg_id=None, rest=None) -> list:
        """Idempotent wrapper: a retried/double-submitted turn (same
        client_msg_id) returns the original events without recording
        the turn or running anything again (2026-12-19 duplicate fix).

        Transcript order (2026-12-19 screenshot: the timeout answer
        rendered BEFORE the "You" turn): the returned events always
        include this turn's user transcript event, sorted by server
        seq, so the acting surface renders user-before-answer from
        the response itself instead of racing the poll that used to
        be the only path carrying the user turn. Turns serialize on
        _message_lock so two surfaces cannot interleave."""
        with self._message_lock:
            cid = str(client_msg_id or "").strip()[:128]
            if cid and cid in self._seen_client_msgs:
                return list(self._seen_client_msgs[cid])
            start_seq = self.seq
            self.touch_surface(surface_id, busy=True)
            try:
                events = self._tag_reply_events(
                    self._message_impl(text, surface_id=surface_id, **({"rest": rest} if rest else {})),
                    surface_id)
            finally:
                self.touch_surface(surface_id)
            events = list(events or [])
            seen = {e.get("seq") for e in events}
            user_events = [
                e for e in self.events
                if (e.get("seq") or 0) > start_seq
                and e.get("type") == "transcript"
                and e.get("role") == "user"
                and e.get("seq") not in seen]
            if user_events:
                events = sorted(user_events + events,
                                key=lambda e: e.get("seq") or 0)
            if cid:
                self._seen_client_msgs[cid] = list(events)
                while len(self._seen_client_msgs) > 50:
                    self._seen_client_msgs.pop(
                        next(iter(self._seen_client_msgs)))
            return events

    def _message_impl(self, text: str, surface_id=None, rest=None) -> list:
        """Deterministic replies as sequenced session events. The acting
        surface becomes last-active and takes the voice lease. rest: the second half of a sentence that is in the
        transcript already ("go to ... and ..."), done in the place it names."""
        text = (text or "").strip()
        low = text.lower()
        if surface_id and surface_id in self.surfaces:
            self.active_surface_id = surface_id
            self._claim_voice(surface_id)
            loc = self.surfaces[surface_id].get("location") or {}
            if loc.get("app"):
                self.location = loc
        if rest and rest.get("location"):
            self.location = dict(rest["location"])
        # LEX-034: a secret pasted/spoken to Lexi is never stored or
        # echoed. Redact before the turn/transcript exist.
        if redact(text) != text:
            text = redact(text)
            low = text.lower()
            self.turns.append({"role": "user", "text": text})
            del self.turns[:-MAX_TURNS]
            self._emit("transcript", role="user", text=text,
                       surface_id=surface_id)
            return self._reply(
                "Stop - that looked like a password, token, or API key, "
                "so I redacted it and did not store it. Never speak or "
                "type secrets to Lexi. Enter them only in the real "
                "setting box in AI-Prowler; I only check whether one "
                "is present. If that secret was real, consider "
                "rotating it where you got it.")
        if not rest:
            self.turns.append({"role": "user", "text": text})
            del self.turns[:-MAX_TURNS]
            self._emit("transcript", role="user", text=text,
                       surface_id=surface_id)
        s = self.settings()
        if not s["enabled"]:
            return self._reply(
                "Lexi is switched off for you. Turn her on from the "
                "Home tab card or the settings here — direct app use "
                "and Claude/Grok/Muse still work as always.")
        # The answer to what "do it for me" just asked: a name can be Spanish, "today" is a day here (2026-12-26).
        _form = self._howto_answer(text, surface_id)
        if _form is not None:
            return _form
        # English only (2026-12-20, lexi/language.py): Spanish
        # input gets one deterministic English reply here, before
        # help/transcript/summaries/manual/operate/model -- zero
        # model or tool spend. English input is untouched.
        _en_only = language.english_only_reply(text)
        if _en_only:
            return self._reply(_en_only)
        # A photo or file attached with this question, or a question about one still attached: it goes to the AI with the
        # file, never to the fixed answers ("summarize this", "how do I fix it") (2026-12-25).
        if s["mode"] is not None and not self.pending and (
                self.files.fresh() or (FILE_WORDS.search(low) and self.files.public())):
            return self._operate_reply(text, surface_id)
        if s["mode"] is not None and not self.pending and TAKE_PICTURE.match(low):
            return self._reply(CAMERA_WORDS)
        # 2026-12-31 (the owner: "when the AI model is local, installed, selected, I would think all questions should just go to the Local AI
        # ... when there is an API key ... should all questions just go to the API key"): with an AI ready, a real question is the AI's, and
        # it can use the fixed answers itself (actions.LOCAL_TOOLS). Without one they answer as before. Approvals, secrets, plain commands
        # ("stop", "repeat that", "open Jobs") and a question about nothing but one of her lists never need the AI.
        ai = self._ai_answers()
        help_lang = parse_help_request(text)
        if help_lang and (not ai or only_about(text, HELP_WORDS)):
            return self._help_reply(help_lang)
        # Repeat last message (2026-12-19): deterministic, never the
        # model. Speaks the FULL last Lexi message cleanly; caption
        # is a clean sentence-boundary short form, no ellipsis cut.
        # 2026-12-20: reworded / misheard forms too ("can you say that
        # again", "I didn't catch that"); transcript requests win.
        if answers.parse_repeat_request(text) and \
                not answers.parse_transcript_request(text):
            return self._repeat_last_reply()
        # Read the transcript (2026-12-20): deterministic, local,
        # pre-operate like help -- session turns only, NO model and
        # NO tools (the exact phrase used to fall into operate, the
        # model called voice_calls, it timed out, and the raw fenced
        # error leaked to the user). Chunked serial speech through
        # the client queue; Stop cancels the remaining chunks;
        # Printed mode prints the same text and never speaks.
        _tx_lang = answers.parse_transcript_request(text)
        if _tx_lang:
            return self._transcript_reply(_tx_lang)
        # Someone lost on a page gets the help first, whatever they still have to choose (2026-12-25).
        if s["mode"] is None and not page_help.parse_next_request(text):
            _mode = MODE_SAID.match(low)
            if _mode:                                            # typed instead of tapped
                m = next(k for k, v in _mode.groupdict().items() if v)
                return self._reply("Good.", card={"type": "mode_choice", "chosen": m, "then": self._later(self.mode_after)})
            self.mode_after = text                               # answered as soon as they have chosen
            return self._reply(
                "One thing first: how would you like to work with me? "
                "Printed text, voice, or both?", card=self._mode_card(text))
        # No AI key yet: what one is, why, where to get it and where it goes, in her own words (key_help.py, 2026-12-27).
        _key = "" if self.pending else key_help.asks(text)
        if _key and not provider_status()["ready"]:
            return self._key_reply(_key, surface_id)
        # "Turn on the CRM", "change my choices" (2026-12-30): the button in the AI-Prowler window. No AI, and she never presses it.
        _turn = None if self.pending else navigation.parse_switch(text)
        if _turn is not None:
            _done = self._switch(*_turn, surface_id)
            if _done is not None:
                return _done
        # "Go back to the Jobs app", "go to the Customers tab and check who owes me" (2026-12-26): first there, then the rest.
        _go = self._go(text, surface_id)
        if _go is not None:
            return _go
        # "How do I add a customer?", "show me", "take me to the Customers tab" (2026-12-26): her own walk-throughs, no AI.
        # Before a waiting card's words: "how do I send ..." is not "send it".
        _howto = self._howto(text, surface_id, ai)
        if _howto is not None:
            return _howto
        # Pending card by voice/text: decline means decline; an
        # action-bound phrase may approve where tap is not required;
        # bare yes never sends/charges/deletes.
        if self.pending and low.strip(".!") in (
                "hold", "decline", "no", "cancel that", "don't", "do not"):
            action, token = self.pending
            out = self.resolve_pending(surface_id=surface_id,
                                       action_id=action.action_id,
                                       token=token, method="decline")
            return out.get("events") or self._reply(
                "Held. Nothing sent.", card=self.pending_card())
        # Task pause/cancel/status outrank the pending-card phrase
        # check: "cancel task" contains the verb "cancel" and was
        # misread as a phrase-approval attempt, so a held task could
        # never be cancelled by voice/text (2026-12-19 E2E).
        _task_cmd = low.strip(".!")
        if _task_cmd in ("pause task", "pause the task",
                         "resume task", "resume the task",
                         "continue task", "continue the task",
                         "cancel task", "cancel the task",
                         "stop task", "stop the task",
                         "task status", "what is the task status",
                         "how is the task going"):
            if _task_cmd.startswith(("cancel", "stop")):
                self.pending = None  # held card dies with the task
            return self.task_action(
                "pause_task" if _task_cmd.startswith("pause") else
                "resume_task" if _task_cmd.startswith(
                    ("resume", "continue")) else
                "cancel_task" if _task_cmd.startswith(
                    ("cancel", "stop")) else "status",
                surface_id=surface_id)
        if self.pending and low.strip(".!") not in BARE_YES and any(
                v in low.split() for v in
                ("send", "charge", "delete", "approve", "book", "schedule",
                 "email", "text", "pay", "create", "update", "cancel")):
            action, token = self.pending
            out = self.resolve_pending(surface_id=surface_id,
                                       action_id=action.action_id,
                                       token=token, method="phrase",
                                       phrase=text)
            if out.get("ok"):
                return out.get("events") or []
            return self._reply(
                "I need you to tap Approve on the exact card for that one.",
                card=self.pending_card())
        if self.pending and low.strip(".!") in BARE_YES:
            return self._reply(
                "I need you to tap Approve on the exact card — a bare "
                "'yes' never sends, charges, or deletes anything.",
                card=self.pending_card())
        if any(p in low for p in ("where are you", "where am i",
                                  "what are you looking at",
                                  "which app", "what screen",
                                  "donde estoy", "dónde estoy",
                                  "donde estas", "dónde estás")) and (not ai or only_about(text, WHERE_WORDS)):
            return self._reply(describe_location(self.location))
        # "What do I do next?" on the open page (2026-12-23, David): the
        # Director's own answer, no AI. In the AI-Prowler window a setup in
        # progress keeps its steps; in an app it's always about the page.
        if page_help.parse_next_request(text):
            if self._in_an_app() or not self.setup_engine.running(self.user_id):
                return self.next_steps(surface_id=surface_id)
            return self.setup_action("repeat", surface_id=surface_id)      # in the middle of the setup: its step
        if spending.asked(text):               # what she has cost, from her own records: no AI (2026-12-25)
            return self._reply(spending.words(self.identity))
        m = re.search(r"\bthis (estimate|job|customer|ticket|invoice|"
                      r"employee|record)\b", low)
        if m and not ai:                       # the AI knows what was said before, and the page that is open
            rec = self.location.get("record")
            if not (rec and (rec["type"] == m.group(1) or not rec["type"])):
                return self._reply(
                    f"{describe_location(self.location)} I don't have a "
                    f"current {m.group(1)} reported by this app, so I "
                    "won't guess which one you mean. Open it in the app "
                    "or tell me its name or number.")
            if low.startswith(("what about", "which ")) or \
                    low.strip(".!?") == "this " + m.group(1):
                return self._reply(
                    f"You are looking at {rec.get('label') or m.group(1)} "
                    f"in {describe_location(self.location)} Tell me what "
                    "you want to know or do with it — for example, "
                    "summarize it, check its status, or make a change, "
                    "and I will confirm any change first.")
            # Resolved from surface location: fall through to operate
            # with the record in context (never guessed).
        if low.strip(".!") in ("hi", "hello", "hey", "hi lexi",
                               "hello lexi", "hey lexi"):
            events = self._reply(CANNED["greeting"], clip="greeting")
            offer = self.setup_offer()
            if offer:   # incomplete setup only; complete = no nagging
                events += self._reply(offer["text"], card=offer["card"])
            due = self.due_scheduled_briefing()
            if due:     # opt-in only, once per period, quiet hours win
                events += self.summary_action(
                    due, surface_id=surface_id, scheduled=True)
            return events
        if any(p in low for p in ("onboard", "get to know my business",
                                  "know my business")) and (not ai or only_about(text, ONBOARD_WORDS)):
            return self._reply(CANNED["onboarding_opener"],
                               clip="onboarding_opener")
        if low.strip(".!") in ("undo", "undo that"):
            return self.operate_action("undo", surface_id=surface_id)
        if low.strip(".!") in ("fix that", "fix it") and not \
                self._in_setup():
            return self.operate_action("fix", surface_id=surface_id)
        if low.strip(".!?") in ("what went wrong", "what just went wrong",
                                "why did that fail", "why did it fail",
                                "last error", "diagnostics",
                                "show diagnostics", "lexi diagnostics"):
            diag = self.diagnostics()
            return self._reply(
                diag["summary"],
                card={"type": "diagnostics",
                      "summary": diag["summary"],
                      "log_path": diag["log_path"],
                      "last": diag.get("last")})
        if any(p in low for p in ("what did you do", "what have you done",
                                  "audit log", "your audit")) and (not ai or only_about(text, DID_WORDS)):
            return self.operate_action("audit_today",
                                       surface_id=surface_id)
        low_clean = low.strip(".!")
        if low_clean in ("pause task", "pause the task"):
            return self.task_action("pause_task", surface_id=surface_id)
        if low_clean in ("resume task", "resume the task",
                         "continue task", "continue the task"):
            return self.task_action("resume_task", surface_id=surface_id)
        if low_clean in ("cancel task", "cancel the task",
                         "stop task", "stop the task"):
            return self.task_action("cancel_task", surface_id=surface_id)
        if low_clean in ("task status", "what is the task status",
                         "how is the task going"):
            return self.task_action("status", surface_id=surface_id)
        tab = self._tab_asked_for(text, surface_id)
        if tab:
            return self.open_tab(tab, surface_id=surface_id)
        open_req = navigation.parse_open_command(text)
        if open_req and not self.pending:
            return self.open_record(open_req, surface_id=surface_id)
        summary_kind = parse_summary_request(text)
        if summary_kind:
            return self.summary_action(summary_kind,
                                       surface_id=surface_id)
        # Phase 1 guided setup (Sprint 2): start/check phrases, plus
        # flow commands (next/skip/back/repeat/done/stop/fix that/
        # take me there) while a setup flow is active. Same flow in
        # Printed, Voice, and Text+Voice; voice lease already claimed
        # by the acting surface above.
        cmd = parse_command(text)
        if (is_start_request(text) or "help me set" in low) and (not ai or only_about(text, SETUP_WORDS)):
            if "check my setup" in low or "setup status" in low:
                return self.setup_action("check", surface_id=surface_id)
            if "review setup" in low:
                return self.setup_action("review", surface_id=surface_id)
            return self.setup_action("start", surface_id=surface_id)
        if cmd and (cmd in ("resume",) or self._in_setup()):
            return self.setup_action(cmd, surface_id=surface_id)
        # Each only when the question is about nothing else: "how much to install a gate" and "the model of the pump" are for the AI (2026-12-31).
        if server_limits.can_setup(self.identity) and not self._in_an_app() and any(
                w in low for w in ("set up", "setup", "install",
                                   "get started")) and only_about(text, SETUP_WORDS):
            return self.setup_action("check", surface_id=surface_id)
        if any(w in low for w in ("provider", "api key", "which ai", "model")) and only_about(text, WHICH_AI_WORDS):
            p = provider_status()
            if not (server_limits.can_setup(self.identity)):
                return self._reply(server_limits.provider_words(p["ready"]))
            have = [k for k in ("claude", "grok", "muse") if p[k]]
            if p["open"]:
                return self._reply(key_help.local_words(), card={"type": "provider_status", "provider": p})
            return self._reply(
                ("Agent API Key configured for: " + ", ".join(have) +
                 f". Selected provider: {p['selected']}. " if have else
                 "No AI key is saved yet. ") + p["note"],
                card={"type": "provider_status", "provider": p})
        if parse_help_request(text):
            _hl = parse_help_request(text)
            return self._help_reply(_hl)
        # Core function: how-to/setup/help-me-use -> manual RAG
        # (COMPLETE_USER_GUIDE in built-in ChromaDB) before generic
        # operate/task. Grounded + cited; index offer if missing.
        if manual.parse_index_guide_request(text):
            result = self._manual().index_offer(
                self, lang="es" if language.spanish_enabled()
                and ("guia" in text.lower()
                     or "guía" in text.lower()) else "en")
            return self._reply(result["text"],
                               card=result.get("pending"))
        howto_lang = manual.parse_howto_request(text)
        if howto_lang and not ai:
            return self._howto_reply(text, howto_lang, surface_id)
        # Phase 4 smart Lexi (Sprint 5): multi-step goals become a
        # visible task plan; questions get grounded cited answers.
        if is_task_request(text):
            goal = text.split(":", 1)[1].strip() if low.startswith(
                ("task:", "plan:")) else text
            self.avatar_state = "thinking"
            return self.task_action("start_task", surface_id=surface_id,
                                    goal=goal)
        return self._operate_reply(text, surface_id)

    # ---- the very first time: printed, voice or both? ----
    def _mode_card(self, after=""):
        return {"type": "mode_choice", "options": ["printed", "voice", "both"], "highlight": "both", "then": self._later(after, keep=3600)}

    # ---- no AI key yet (key_help.py, 2026-12-27) ----
    def _setup_open(self) -> bool:
        return server_limits.can_setup(self.identity) and not self._in_an_app() and bool(self.setup_engine.status(self.user_id).get("offer"))

    def _key_reply(self, kind, surface_id=None):
        if not server_limits.can_setup(self.identity):
            return self._reply(key_help.NOT_OWNER)
        self.key_wait = time.time()
        if kind == "show":
            return self.howto_action("show", "win_key", surface_id)
        got = key_help.answer(kind, self._setup_open())
        return self._reply(got["text"], card=got["card"], spoken=got["spoken"])

    def no_key(self) -> dict:
        """For something that needs the AI, while there is no key (actions.py)."""
        if not server_limits.can_setup(self.identity):
            return {"text": key_help.NOT_OWNER, "deterministic": True}
        self.key_wait = time.time()
        return key_help.needed(self._setup_open())

    def key_arrived(self, surface_id=None) -> None:
        """She was asked for the key's place and waits: is it saved now? Then she says so, and goes on with the setup if that was open.
        Looked at every few seconds at most, for three hours. Only whether there is a key, never the key."""
        now = time.time()
        if not self.key_wait or now - self.key_looked < 3:
            return
        self.key_looked = now
        if now - self.key_wait > 3 * 3600:
            self.key_wait = 0
            return
        p = provider_status()
        if not p["ready"] or not self._message_lock.acquire(blocking=False):
            return
        try:
            self.key_wait = 0
            flow = self.setup_engine.flow(self.user_id)
            if flow["active"] and flow["current_id"] == "agent_key" and self._in_setup():
                self._tag_reply_events(self._reply(key_help.saved(p["selected"], False)["text"]), surface_id)
                self.setup_action("done", surface_id=surface_id)
            else:
                got = key_help.saved(p["selected"], self._setup_open())
                self._tag_reply_events(self._reply(got["text"], card=got["card"], spoken=got["spoken"]), surface_id)
        finally:
            self._message_lock.release()

    # ---- "How do I ...?": do it, show it, explain it (howto.py, howto_form.py, 2026-12-26) ----
    def _howto(self, text, surface_id=None, ai=False):
        """Events, or None when it isn't about this. ai: an AI is ready, so it decides if a question wants a walk-through."""
        offer, now = self.howto_offer, time.time()
        if offer and now - offer[1] > 600:
            offer = self.howto_offer = None
        want = howto.choice(text) if offer and not self.pending else ""
        if want:
            return self.howto_action(want, offer[0]["id"], surface_id)
        go, at = self.there
        if go and now - at < 600 and not self.pending and \
                re.fullmatch(r"(?:yes |yeah |sure |ok |okay |please |lexi )*take me (?:there|to it)(?: please| now)*", re.sub(r"[^a-z ]", "", text.lower()).strip()) and \
                not (self.setup_engine.flow(self.user_id).get("updated_at", 0) > at and self.setup_engine.running(self.user_id)):      # else: the setup's own step
            self.there = ("", 0)
            return self._go(go, surface_id)
        app = (self.location or {}).get("app") or ""
        # The AI on this PC needs 6 to 40 seconds for what is written ahead: her walk-through answers at once (the owner's yes, 2026-12-31).
        g = None if ai and key_help.which() != "open" else howto.match(text, app, server_limits.on_server(self.identity))
        return self._howto_ask(g, surface_id) if g else None

    def _beside_window(self, surface_id) -> bool:
        """Is this her popup in the AI-Prowler window itself?"""
        return (self.location or {}).get("app") == "desktop_gui" and (self.surfaces.get(surface_id or "") or {}).get("device_class") != "phone" and \
            server_limits.can_setup(self.identity)

    def _howto_say(self, text, surface_id, card=None):
        self._audit("howto", (card or {}).get("type", "said"), (card or {}).get("title", "")[:80])
        return self._tag_reply_events(self._reply(text, card=card, spoken=text), surface_id)

    def _howto_can_do(self, g) -> bool:
        if g["do"]:
            return policy.is_offered(howto_form.FORMS[g["do"]]["tool"], mode=self.settings().get("mode") or "printed", role=server_limits.role_of(self.identity),
                                     phase=PHASE, install_mode="server" if server_limits.on_server(self.identity) else "personal")
        return bool(g["example"]) and bool(provider_status()["ready"])

    def _switch(self, app, way, surface_id=None):
        """An app is turned on or off with Change my choices, by the person. None: this asks for something else."""
        server, beside = server_limits.on_server(self.identity), self._beside_window(surface_id)
        g = howto.GUIDES["win_apps_server" if server else "win_apps"]
        if not app:
            if way == "use" and not beside:                       # "add a service" in the Jobs app is one with a price
                return None
            if way == "list" and not (beside and server_limits.can_setup(self.identity)):      # in an app: only the answer, nothing about setting up
                return self._howto_say(self._apps_now(), surface_id)
            return self._howto_ask(g, surface_id, self._apps_now() if beside else "")
        if app == "hr" and not server:
            return None if way == "use" else self._howto_say(server_limits.app_block(self.identity, "hr_portal"), surface_id)
        off = server_limits.switched_off(self.identity, "hr_portal" if app == "hr" else app)
        if way == "use" and not off:                              # "how do I use the CRM" while it's there: that's about the app
            return None
        name = "The HR apps" if app.startswith("hr") else server_limits.app_name(app)
        be = "are" if name.endswith("apps") else "is"
        if server_limits.can_setup(self.identity):
            if way == "on" and not off:
                return self._howto_say(f"{name} {be} on already. If you turned it on just now, restart AI-Prowler first.", surface_id)
            if way == "off" and off:
                return self._howto_say(f"{name} {be} off already.", surface_id)
        box = navigation.SWITCH_BOX["hr" if app.startswith("hr") else app]
        return self._howto_ask(g, surface_id, f"{name} {be} installed, but switched off. The box to tick is \"{box}\"." if off else
                               f"{name} {be} on. The box is \"{box}\".")

    def _apps_now(self) -> str:
        here = ["jobs", "crm", "desk", "estimator"] + (["hr_portal"] if server_limits.on_server(self.identity) else [])
        say = {True: [], False: []}
        for a in here:
            n = "the HR apps" if a == "hr_portal" else server_limits.app_name(a)
            say[server_limits.switched_off(self.identity, a)].append(n[0].lower() + n[1:])
        return " ".join(f"{w}: {', '.join(x)}." for w, x in (("On now", say[False]), ("Switched off", say[True])) if x)

    def _howto_ask(self, g, surface_id, first=""):
        why = howto.not_for(self.identity, g)
        if why:
            return self._howto_say(why, surface_id)
        if g["app"] == "lexi":                                    # done on the phone, in her own settings: in words
            return self._howto_say(f"{first}\n{howto.explain(g)}".strip(), surface_id)
        where = howto.APP_NAME[g["app"]]
        if ":assistant-" in str(surface_id or ""):              # Hey Siri: no screen of hers to show it on
            return self._howto_say(f"{first}\n{howto.explain(g)}".strip(), surface_id)
        self.howto_offer, can = (g, time.time()), self._howto_can_do(g)
        if g["app"] == "desktop_gui" and not self._beside_window(surface_id):
            from . import gui_bridge
            phone = (self.surfaces.get(surface_id or "") or {}).get("device_class") == "phone"
            if phone or not gui_bridge.open_tab():               # nothing to show it on: the words, and doing it when she can
                say = f"{first}\n{howto.explain(g)}".strip() + "\nThat's on the PC AI-Prowler runs on. Click me there and I can show you."
                return self._howto_say(say, surface_id, {"type": "howto_choice", "title": g["title"][0].upper() + g["title"][1:], "id": g["id"],
                                                         "options": [{"id": "do", "label": "Do it for me"}]} if can else None)
        # Showing is the standard way (2026-12-26: "I like the cursor movements and light up buttons ... make that the default"); the other
        # two stay one tap away in her popup.
        more = "I can also do it for you, or just explain it." if can else "I can also just explain it."
        return self._howto_show(g, surface_id, f"{first} Here's how to {g['title']}{'' if g['app'] == 'desktop_gui' else ' in ' + where}. Watch my cursor. {more}".strip(), first)

    def _howto_show(self, g, surface_id, say, first=""):
        if g["app"] == "desktop_gui":
            return self._howto_window(g, surface_id, say, first)
        return self._howto_say(say, surface_id, self._howto_card(self.howto_tour(g)))

    def howto_action(self, want, gid, surface_id=None):
        """One of the three buttons, or the same in words."""
        g = howto.GUIDES.get(gid)
        why = howto.not_for(self.identity, g) if g else "I don't have that one any more. Please ask me again."
        if why:
            return self._howto_say(why, surface_id)
        self.howto_offer = (g, time.time())
        if want == "explain":
            return self._howto_say(howto.explain(g), surface_id, {"type": "howto_choice", "title": "Want to see it?", "id": g["id"],
                                                                  "options": [{"id": "show", "label": "Show me"}]})
        if want == "show":
            self.howto_form = None
            return self._howto_show(g, surface_id, "Watch my cursor. Pause, Back and Stop are on the bar, and I won't save or send anything.")
        if not self._howto_can_do(g):
            return self._howto_say("I can't do that one for you here, but I can show you.", surface_id,
                                   {"type": "howto_choice", "title": g["title"], "id": g["id"], "options": [{"id": "show", "label": "Show me"}]})
        self.howto_offer = None
        if not g["do"]:
            return self._howto_say(f"Just tell me in one sentence, with the name and the details. For example: \"{g['example']}\". "
                                   "I'll show you what I'm about to change before I change it.", surface_id)
        self.howto_form = howto_form.Form(g["do"], self._howto_list, time.time())
        return self._howto_next({"state": "ask", "text": "Happy to. " + self.howto_form.field["ask"]}, surface_id)

    def _howto_window(self, g, surface_id, say, first=""):
        """The AI-Prowler window walks it itself (gui_tour.py); her popup steps aside and speaks along (widget.js)."""
        from . import gui_bridge
        surface, beside = self.surfaces.get(surface_id or "") or {}, self._beside_window(surface_id)
        if not beside and (surface.get("device_class") == "phone" or not server_limits.can_setup(self.identity)):
            return self._howto_say(howto.explain(g), surface_id)
        got = gui_bridge.enqueue_tour(self.user_id, g["id"], voice=(self.settings().get("mode") or "printed") != "printed",
                                      front=not beside, popup=None if beside else surface.get("popup"))
        if not got["ok"]:
            return self._howto_say(f"{first} I can't reach the AI-Prowler window just now, so here it is in words. ".lstrip() + howto.explain(g), surface_id)
        return self._howto_say(say if beside else f"{first} Here's how to {g['title']}. It's in the AI-Prowler window: I've brought it to the front. Watch my cursor there.".strip(),
                               surface_id, {"type": "howto_window", "title": g["title"], "id": g["id"], "at": got["at"], "beside": beside,
                                            "options": self._howto_options(g, "show")})

    def _howto_go(self, p, surface_id, rest=""):
        why = howto.place_block(self.identity, p)
        if why:
            return self._howto_say(why, surface_id)
        if ":assistant-" in str(surface_id or ""):
            return self._howto_say(f"I can't open a page from here. Open {howto.APP_NAME[p['app']]} on your phone and ask me there.", surface_id)
        t = howto.place_tour(p)
        return self._howto_say(t["say"], surface_id, self._howto_card(t, rest))

    def _howto_card(self, t, rest="") -> dict:
        then = self._later(rest)
        return {"type": "howto_tour", "title": t["title"], "tour": t, "then": then, "options": t.get("options") or [],
                "route": navigation.APP_ROUTES[t["app"]] + "?lexi_show=" + t["id"] + (f"&lexi_then={then}" if then else "")}

    def howto_tour(self, g) -> dict:
        """The walk-through with what else she can do about it, for her popup beside it."""
        return dict(howto.tour(g), options=self._howto_options(g, "show"))

    def _howto_options(self, g, but="") -> list:
        out = ([("do", "Do it for me")] if self._howto_can_do(g) else []) + [("show", "Show me"), ("explain", "Just explain")]
        return [{"id": i, "label": t} for i, t in out if i != but]

    def _howto_list(self, sheet) -> str:
        """The person's own customers or jobs, read as that person."""
        eng = self._operate()
        ex = eng._executor_for(self.identity)
        try:
            return str(ex.call_tool("read_job_spreadsheet", {"sheet_name": sheet, "max_rows": 5000}))
        except Exception as e:  # noqa: BLE001
            return f"ERROR {e}"
        finally:
            if eng.executor is None:
                ex.close()

    def _howto_answer(self, text, surface_id=None):
        """The open form takes this as its answer. None: no form, or it's a question about something else."""
        form, now = self.howto_form, time.time()
        if form is None or self.pending:
            return None
        if form.over(now):
            self.howto_form = None
            return None
        said = howto_form.plain(text)
        ours = said in howto_form._CANCEL | howto_form._GO_ON | howto_form._BACK
        if not ours and (form.paused or form.field is None or text.rstrip().endswith("?") or howto.match(text, "", server_limits.on_server(self.identity)) or self._where_to(text, surface_id) or
                         page_help.parse_next_request(text) or self.files.fresh()):
            form.paused = True                                   # answered as always; "go on" comes back here
            return None
        return self._howto_next(form.answer(text, now), surface_id)

    def _howto_next(self, got, surface_id):
        form = self.howto_form
        if got["state"] == "cancelled":
            self.howto_form = None
            return self._howto_say(got["text"], surface_id, {"type": "howto_over"})
        if got["state"] == "new_customer":                       # the job is for someone who isn't in the list yet
            first = howto_form.Form("customer", self._howto_list, time.time())
            first.then, self.howto_form = form, first
            return self._howto_next(first.answer(got["name"], time.time()), surface_id)
        if got["state"] == "ask":
            return self._howto_say(got["text"], surface_id, form.card())
        name, args = form.spec["tool"], form.args()
        card = self.create_pending(tool=name, summary=form.summary(), payload={"args": args})
        self._operate_continuation = {"howto": form, "call": {"name": name, "args": args}, "messages": [], "executed": [], "failures": []}
        return self._tag_reply_events(self._reply(f"Here it is. {form.summary()} Press Approve and I'll save it.", card=card), surface_id)

    def _operate_reply(self, text, surface_id=None) -> list:
        # Phase 3 operate: reasoning loop on the user's own key with a
        # policy-filtered catalog; confirmation pauses return the card.
        self.avatar_state = "thinking"
        result = self._operate().run(
            self, text, surface_id=surface_id,
            progress=lambda stage: self._progress(stage, surface_id))
        if result.get("local"):
            return self._local_reply(result, text, surface_id)
        if result.get("error_kind"):
            # Timeout/provider failure is a non-answer: honest retry
            # line only, never an 'Answer - no source' card.
            return self._reply(result["text"])
        if answers.is_question(text) and not result.get("pending") \
                and not answers.is_deterministic(result):
            result = dict(result)
            result["text"] = answers.ground_text(result["text"], result)
            result["card"] = answers.answer_card(result, text)
        card = result.get("pending") or result.get("card")
        return self._reply(result["text"], card=card,
                           spoken=result.get("spoken"))

    def _progress(self, stage, surface_id=None):
        """Operate progress for polling surfaces (caption, never a
        transcript turn); also pins the acting surface busy."""
        self.touch_surface(surface_id, busy=True)
        labels = {"connecting": "Connecting to AI-Prowler tools...",
                  "thinking": "Thinking...",
                  "working": "Working on it...",
                  "manual_initializing":
                      "Starting the manual search -- initializing "
                      "the guide search, first search after startup "
                      "can take a bit. Your question is queued, "
                      "not lost...",
                  "manual_searching":
                      "Searching the user guide..."}
        text = labels.get(str(stage), str(stage))
        return self._emit("progress", stage=str(stage), text=text,
                          surface_id=surface_id)

    def greet(self, surface_id=None, open_id=None) -> list:
        """Greet once per FRESH panel/widget open (2026-12-19).

        The panel used to send "hi" only when the snapshot had no
        turns, so a fresh tab/reload reattaching to the existing
        session never greeted. Now every fresh open sends this intent
        with a per-load open_id: the same open_id retried returns the
        original events (no duplicate), a new open_id greets again.
        The greeting transcript turn is appended only the first time;
        replays emit a greeting_replay transcript event targeted at
        the opening surface, so the transcript never spams and other
        surfaces do not speak it. Setup offer / due briefing fire
        only on the first greeting, never on replay.
        """
        oid = str(open_id or "").strip()[:128]
        if oid and oid in self._greet_open_ids:
            return list(self._greet_open_ids[oid])
        self.prewarm_manual(reason="greet")
        s = self.settings()
        events = []
        if s["enabled"] and s["mode"] is not None:
            if surface_id and surface_id in self.surfaces:
                self.active_surface_id = surface_id
                self._claim_voice(surface_id)
                loc = self.surfaces[surface_id].get("location") or {}
                if loc.get("app"):
                    self.location = loc
            already = any(t.get("role") == "lexi" and
                          t.get("text") == CANNED["greeting"]
                          for t in self.turns)
            if already:
                self.avatar_state = "speaking"
                events = [
                    self._emit("state", state="speaking"),
                    self._emit("transcript", role="lexi",
                               text=CANNED["greeting"],
                                 spoken_text=answers.speech_text(
                                     CANNED["greeting"]),
                                 caption_text=answers.caption_text(
                                     CANNED["greeting"]),
                                 clip="greeting",
                               clip_file=CLIP_FILES.get("greeting"),
                               greeting_replay=True,
                               target_surface_id=surface_id),
                    self._emit("caption", text=CANNED["greeting"]),
                    self._emit("done")]
                self.avatar_state = "needs_you" if self.pending else "idle"
                self._audit("message", "greeting_replay",
                            CANNED["greeting"][:120])
            else:
                events = self._reply(
                    CANNED["greeting"], clip="greeting",
                    greeting_replay=False,
                    target_surface_id=surface_id)
                offer = self.setup_offer()
                if offer:   # incomplete setup only; complete = no nagging
                    events += self._reply(offer["text"], card=offer["card"])
                due = self.due_scheduled_briefing()
                if due:     # opt-in only, once per period, quiet hours win
                    events += self.summary_action(
                        due, surface_id=surface_id, scheduled=True)
        elif s["enabled"]:
            # The very first time (2026-12-27: a new user saw an empty popup, and was asked "printed or voice?" only after a question).
            self.mode_after = "check my setup" if self.setup_offer() else ""
            if any(t.get("text") == FIRST_HELLO for t in self.turns):
                events = [self._emit("card", card=self._mode_card(self.mode_after))]
            else:
                events = self._reply(FIRST_HELLO, card=self._mode_card(self.mode_after))
        events = self._tag_reply_events(events, surface_id)
        if oid:
            self._greet_open_ids[oid] = list(events)
            while len(self._greet_open_ids) > 50:
                self._greet_open_ids.pop(
                    next(iter(self._greet_open_ids)))
        return events

    def _repeats_private(self, text) -> bool:
        """A follow-up answered from the conversation ("what was his pay again?"): it says a figure, date or address that was
        shown in a private answer, so it isn't read out either."""
        shown = " ".join(t.get("text") or "" for t in self.turns[-30:] if t.get("private"))
        return bool(shown) and bool(set(_FACT.findall(shown)) & set(_FACT.findall(text)))

    def notice(self, text):
        """A line in the chat that nobody asked for. It isn't spoken, and it doesn't touch an answer she is working on."""
        self.turns.append({"role": "lexi", "text": text, "spoken_text": text, "caption_text": text, "notice": True})
        del self.turns[:-MAX_TURNS]
        return self._emit("transcript", role="lexi", text=text, spoken_text=text, caption_text=text, quiet=True)

    def _reply(self, text, card=None, clip=None, spoken=None,
               **event_extra):
        # Confirmation / needs-you lines jump the client speech
        # queue (after the current line, never over it).
        if card and card.get("type") == "confirmation_card":
            event_extra.setdefault("priority", "confirmation")
        # Text rendering choke point (2026-12-19 screenshot): printed
        # transcript = full detail with markdown stripped; spoken =
        # short summary for long answers (exact confirmation lines
        # and canned clips speak in full); stage caption = concise
        # truncation, full text stays in the transcript.
        # User-facing choke point: outsider markers / raw tool
        # errors never reach a transcript turn, caption, or TTS,
        # whatever path produced the text (2026-12-20 leak).
        text = sanitize_user_text(text)
        private, self.private_reply = self.private_reply or self._repeats_private(text), False
        if private:            # an employee's record, a phone call: on the screen only, in every mode and on every path
            event_extra.pop("speech_chunks", None)
            clip = None
            spoken = policy.SCREEN_ONLY_CARD if card and card.get("type") == "confirmation_card" else policy.SCREEN_ONLY_WORDS
        speech_chunks = event_extra.pop("speech_chunks", None)
        if speech_chunks:
            speech_chunks = [sanitize_user_text(c)
                             for c in speech_chunks if str(c).strip()]
            event_extra["speech_chunks"] = speech_chunks
        printed = answers.strip_markdown(text)
        if speech_chunks:
            spoken_text = answers.speech_text(speech_chunks[0])
        elif clip or (card and card.get("type") == "confirmation_card"):
            spoken_text = answers.speech_text(spoken or printed)
        else:
            spoken_text = answers.spoken_summary(printed, spoken or "")
        caption = answers.caption_text(printed, spoken_text)
        if isinstance(card, dict):
            card = dict(card)
            for _k in ("summary", "uncertainty", "question"):
                if isinstance(card.get(_k), str):
                    card[_k] = answers.strip_markdown(
                        sanitize_user_text(card[_k]))
            for _k in ("executed", "failures"):
                if isinstance(card.get(_k), list):
                    card[_k] = [sanitize_user_text(x)
                                for x in card[_k]]
        self.turns.append({"role": "lexi", "text": printed,
                           "spoken_text": spoken_text,
                           "caption_text": caption, **({"private": True} if private else {})})
        del self.turns[:-MAX_TURNS]
        self.avatar_state = "speaking"
        events = [self._emit("state", state="speaking"),
                  self._emit("transcript", role="lexi", text=printed,
                             spoken_text=spoken_text,
                             caption_text=caption,
                             clip=clip, clip_file=CLIP_FILES.get(clip),
                             **event_extra),
                  self._emit("caption", text=caption,
                             spoken_text=spoken_text)]
        if card:
            kind = ("confirmation_request"
                    if card.get("type") == "confirmation_card" else "card")
            events.append(self._emit(kind, card=card))
        events.append(self._emit("done"))
        self.avatar_state = "needs_you" if self.pending else "idle"
        self._audit("message", "replied", printed[:120])
        return events


def _key(user_id, store):
    path = str(getattr(store, "path", "")) if store is not None else ""
    return (str(user_id), path)


def get_or_create_session(identity: dict, device_class: str = "browser",
                          store=None) -> LexiSession:
    """Resume the one logical Lexi for this user; never fork (9.5)."""
    store = store or SettingsStore()
    user_id = str(identity.get("id") or identity.get("name") or "owner")
    key = _key(user_id, store)
    with _lock:
        sess = _sessions.get(key)
        if sess is None or sess.locked:
            sess = LexiSession(identity, device_class, store)
            _sessions[key] = sess
        else:
            sess.identity = identity
            # While she is answering, the same person's other window may ask for news: that
            # must not change the device the answer is being made for (2026-12-25).
            if not _answering.get(key) or getattr(_this_thread, "answering", False):
                sess.device_class = device_class
                sess.store = store
    return sess


_answering = {}                       # session key -> turns being answered now
_this_thread = threading.local()


@contextlib.contextmanager
def answering(identity: dict, store):
    """Around one turn (a question, an approval, a card button)."""
    key = _key(str(identity.get("id") or identity.get("name") or "owner"), store)
    with _lock:
        _answering[key] = _answering.get(key, 0) + 1
    _this_thread.answering = True
    try:
        yield
    finally:
        _this_thread.answering = False
        with _lock:
            _answering[key] -= 1
            if not _answering[key]:
                del _answering[key]


# Sprint 1 name kept; it now get-or-creates instead of minting per call.
def create_session(identity: dict, device_class: str = "browser",
                   store=None) -> LexiSession:
    return get_or_create_session(identity, device_class, store)


def get_session(session_id: str, user_id: str, store=None):
    """Owner-checked lookup: another user's session is invisible."""
    with _lock:
        candidates = list(_sessions.values())
    for sess in candidates:
        if sess.session_id == (session_id or "") and \
                sess.user_id == str(user_id):
            return sess
    return None


def end_session(user_id: str, store=None) -> bool:
    """Sign-out/lock ends the logical session on all surfaces (9.7)."""
    store = store or SettingsStore()
    with _lock:
        sess = _sessions.pop(_key(user_id, store), None)
    if sess is None:
        return False
    sess.lock()
    return True


def anyone_wants(predicate) -> bool:
    """Does any open Lexi session have settings where predicate(settings) is true, on
    any device it is open on? Used to unload Lexi's voice pack when no one will hear
    her (2026-12-21)."""
    with _lock:
        live = [s for s in _sessions.values() if not s.locked]
    for sess in live:
        devices = {sess.device_class} | {str(e.get("device_class") or "")
                                         for e in list(sess.surfaces.values())}
        for dc in sorted(d for d in devices if d):
            try:
                if predicate(sess.settings(dc)):
                    return True
            except Exception:  # noqa: BLE001 - a broken store never keeps the GPU busy
                continue
    return False


def anyone_uses(predicate, now=None, phones=True) -> bool:
    """anyone_wants, but only where Lexi is open now or was a moment ago (in_use.py, 2026-12-27)."""
    now = time.time() if now is None else now
    with _lock:
        live = [s for s in _sessions.values() if not s.locked]
    for sess in live:
        devices = {str(e.get("device_class") or "") for e in list(sess.surfaces.values()) if in_use.until(e) > now}
        spoke = getattr(sess, "spoke", None)              # (when, device): a line of hers was asked for
        if spoke and now - spoke[0] < in_use.KEEP_CLOSED:
            devices.add(spoke[1])
        for dc in sorted(d for d in devices if d and (phones or d != "phone")):
            try:
                if predicate(sess.settings(dc)):
                    return True
            except Exception:  # noqa: BLE001 - a broken store never keeps the GPU busy
                continue
    return False


def tell_about_voice(about: str, words: str, back: str, predicate, now=None):
    """Everyone who has her open and hears her is told once why her voice changed, and once that it's back (room.py, 2026-12-31).
    "chosen" is the owner's own choice in Settings: nothing to tell."""
    now = time.time() if now is None else now
    with _lock:
        live = [s for s in _sessions.values() if not s.locked]
    for sess in live:
        told = sess.voice_told
        if about == told:
            continue
        devices = {str(e.get("device_class") or "") for e in list(sess.surfaces.values()) if in_use.until(e) > now}
        if not any(predicate(sess.settings(d)) for d in devices if d):
            continue
        sess.voice_told = about
        if about and about != "chosen":
            sess.notice(words)
        elif not about and told.startswith("aside"):
            sess.notice(back)


def reset_sessions_for_tests():
    with _lock:
        _sessions.clear()
        _surface_owners.clear()
        _audit.clear()


def audit_entries(user_id=None) -> list:
    durable = _audit_store.entries(user_id)
    if durable:
        return durable
    return [e for e in _audit if user_id is None or e["user_id"] == str(user_id)]
