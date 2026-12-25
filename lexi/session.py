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

import re
import secrets
import unicodedata
import threading
import time

from . import PHASE_CAPABILITY
from .contracts import (BARE_YES, AuditEntry, NavigationIntent,
                        PendingAction, redact, session_event)
from .actions import OperateEngine, sanitize_user_text
from .audit import AuditStore
from .setup_engine import SetupEngine, is_start_request, parse_command
from .summaries import SummaryEngine, parse_summary_request
from .settings import SettingsStore
from .speech import stt_status, tts_status
from . import answers, debug_log, language, manual, navigation, page_help, server_limits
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


def help_text(lang="en") -> str:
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
    status = {"claude": False, "grok": False, "muse": False,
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
    status["ready"] = bool(status.get(status["selected"]))
    status["note"] = ("Deterministic setup help works without a key. "
                      "Free-form questions need an Agent API Key "
                      "(Small Business tab) or Claude/Grok/Muse via MCP."
                      if not status["ready"] else
                      "A reasoning provider key is configured.")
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
    where = loc["screen"] or loc["route"]
    if where:
        text += f", on {where}"
    rec = loc["record"]
    if rec:
        name = rec["label"] or (f"{rec['type']} {rec['id']}".strip())
        if name:
            text += f", looking at {name}"
    return text + "."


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
        self.mode = None            # session-owned (spec 9.5)
        self.avatar_state = "idle"
        self.task = None            # current setup step / task plan
        self.pending = None         # (PendingAction, approval_token)
        self.surfaces = {}          # surface_id -> registry entry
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

    def setup_offer(self):
        return self.setup_engine.offer_result(self.user_id) if \
            server_limits.can_setup(self.identity) else None

    def _help_reply(self, lang="en"):
        if server_limits.on_server(self.identity):
            return self._reply(server_limits.help_text(self.identity),
                               spoken=server_limits.help_spoken(self.identity))
        return self._reply(help_text(lang), spoken=help_spoken(lang))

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
        evs = [e for e in self.events if e["seq"] > since]
        return {"events": evs, "seq": self.seq,
                "truncated": bool(self.events and since < self.events[0]["seq"] - 1)}

    def clear_transcript(self) -> list | None:
        """Empty the conversation on every open Lexi window (David, 2026-12-22). Lexi starts
        fresh: she no longer has the earlier turns either. A card waiting for approval and
        the activity log stay. None = she is in the middle of an answer; try again."""
        if not self._message_lock.acquire(blocking=False):
            return None
        try:
            with self._lock:
                self.turns = []
                self.events = [e for e in self.events
                               if e["type"] not in ("transcript", "caption", "progress")]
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
        stale = [sid for sid, e in self.surfaces.items()
                 if now - e.get("last_seen", now) > SURFACE_STALE_SEC
                 and float(e.get("busy_until") or 0) <= now]
        for sid in stale:
            del self.surfaces[sid]
            if _surface_owners.get(sid) == self.user_id:
                del _surface_owners[sid]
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

    def open_record(self, req, surface_id=None):
        blocked = server_limits.app_block(self.identity, req.get("app", ""))
        if blocked:
            return self._tag_reply_events(self._reply(blocked), surface_id)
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
        if land["exact"]:
            text = (f"Opening {land['record_type'].replace('_', ' ')} "
                    f"{land['record_id']} in {label}, highlighted.")
        else:
            text = f"Opening {label}. {land['fallback']}"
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
                "diagnostics": debug_log.last_diagnostics(),
                "turns": self.turns[-50:]}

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
            "diagnostics": debug_log.last_diagnostics(),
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
                     if t.get("role") == "lexi"), None)
        if last:
            full = last.get("text") or ""
            return self._reply(
                "Sure. Here's what I said:\n\n" + full,
                spoken="Sure. " + answers.speech_text(full))
        return self._reply("I haven't said anything yet to repeat.")

    def _transcript_reply(self, lang="en"):
        prior = [t for t in self.turns[:-1]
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
            diag = debug_log.last_diagnostics()
            return self._reply(
                diag["summary"],
                card={"type": "diagnostics", "summary": diag["summary"],
                      "log_path": diag["log_path"],
                      "last": diag.get("last")})
        if kind == "next_steps":
            return self.next_steps(surface_id=surface_id)
        if kind == "howto":
            question = str(result.get("question") or text)
            return self._howto_reply(question, "en", surface_id)
        return self._reply(result.get("text") or "Done.")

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
    def message(self, text: str, surface_id=None,
                client_msg_id=None) -> list:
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
                    self._message_impl(text, surface_id=surface_id),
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

    def _message_impl(self, text: str, surface_id=None) -> list:
        """Deterministic replies as sequenced session events. The acting
        surface becomes last-active and takes the voice lease."""
        text = (text or "").strip()
        low = text.lower()
        if surface_id and surface_id in self.surfaces:
            self.active_surface_id = surface_id
            self._claim_voice(surface_id)
            loc = self.surfaces[surface_id].get("location") or {}
            if loc.get("app"):
                self.location = loc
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
        # English only (2026-12-20, lexi/language.py): Spanish
        # input gets one deterministic English reply here, before
        # help/transcript/summaries/manual/operate/model -- zero
        # model or tool spend. English input is untouched.
        _en_only = language.english_only_reply(text)
        if _en_only:
            return self._reply(_en_only)
        help_lang = parse_help_request(text)
        if help_lang:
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
        if s["mode"] is None:
            return self._reply(
                "How would you like to work with Lexi? Printed text, "
                "Voice dialog, or Both (text + voice)?",
                card={"type": "mode_choice",
                      "options": ["printed", "voice", "both"],
                      "highlight": "both"})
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
                                  "donde estas", "dónde estás")):
            return self._reply(describe_location(self.location))
        # "What do I do next?" on the open page (2026-12-23, David): the
        # Director's own answer, no AI. A setup in progress keeps its steps.
        if page_help.parse_next_request(text) and not (
                self.setup_engine.flow(self.user_id)["active"] and
                self.location.get("app") != "estimator"):
            return self.next_steps(surface_id=surface_id)
        m = re.search(r"\bthis (estimate|job|customer|ticket|invoice|"
                      r"employee|record)\b", low)
        if m:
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
                                  "know my business")):
            return self._reply(CANNED["onboarding_opener"],
                               clip="onboarding_opener")
        if low.strip(".!") in ("undo", "undo that"):
            return self.operate_action("undo", surface_id=surface_id)
        if low.strip(".!") in ("fix that", "fix it") and not \
                self.setup_engine.flow(self.user_id)["active"]:
            return self.operate_action("fix", surface_id=surface_id)
        if low.strip(".!?") in ("what went wrong", "what just went wrong",
                                "why did that fail", "why did it fail",
                                "last error", "diagnostics",
                                "show diagnostics", "lexi diagnostics"):
            diag = debug_log.last_diagnostics()
            return self._reply(
                diag["summary"],
                card={"type": "diagnostics",
                      "summary": diag["summary"],
                      "log_path": diag["log_path"],
                      "last": diag.get("last")})
        if any(p in low for p in ("what did you do", "what have you done",
                                  "audit log", "your audit")):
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
        flow = self.setup_engine.flow(self.user_id)
        if is_start_request(text) or "help me set" in low:
            if "check my setup" in low or "setup status" in low:
                return self.setup_action("check", surface_id=surface_id)
            if "review setup" in low:
                return self.setup_action("review", surface_id=surface_id)
            return self.setup_action("start", surface_id=surface_id)
        if cmd and (flow["active"] or cmd in ("resume",)):
            return self.setup_action(cmd, surface_id=surface_id)
        if server_limits.can_setup(self.identity) and any(
                w in low for w in ("set up", "setup", "install",
                                   "get started")):
            return self.setup_action("check", surface_id=surface_id)
        if any(w in low for w in ("what needs", "pending", "today",
                                  "summary")):
            return self.summary_action("pending",
                                       surface_id=surface_id)
        if any(w in low for w in ("provider", "api key", "which ai", "model")):
            p = provider_status()
            if not (server_limits.can_setup(self.identity)):
                return self._reply(server_limits.provider_words(p["ready"]))
            have = [k for k in ("claude", "grok", "muse") if p[k]]
            return self._reply(
                ("Agent API Key configured for: " + ", ".join(have) +
                 f". Selected provider: {p['selected']}. " if have else
                 "No Agent API Key is configured yet. ") + p["note"],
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
        if howto_lang:
            return self._howto_reply(text, howto_lang, surface_id)
        # Phase 4 smart Lexi (Sprint 5): multi-step goals become a
        # visible task plan; questions get grounded cited answers.
        if is_task_request(text):
            goal = text.split(":", 1)[1].strip() if low.startswith(
                ("task:", "plan:")) else text
            self.avatar_state = "thinking"
            return self.task_action("start_task", surface_id=surface_id,
                                    goal=goal)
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
        events = self._tag_reply_events(events, surface_id)
        if oid:
            self._greet_open_ids[oid] = list(events)
            while len(self._greet_open_ids) > 50:
                self._greet_open_ids.pop(
                    next(iter(self._greet_open_ids)))
        return events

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
                           "caption_text": caption})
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
            sess.device_class = device_class
            sess.store = store
    return sess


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
                                         for e in sess.surfaces.values()}
        for dc in sorted(d for d in devices if d):
            try:
                if predicate(sess.settings(dc)):
                    return True
            except Exception:  # noqa: BLE001 - a broken store never keeps the GPU busy
                continue
    return False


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
