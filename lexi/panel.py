"""Lexi web panel + API (Sprint 1 + Sprint 1.5).

Static shell at /lexi/ (no sign-in to load, like /crm/ and /jobs/);
every /lexi-api call requires an identity resolved by ai_prowler_mcp.py
from existing AI-Prowler sign-in (personal Bearer token via /pwa-verify,
server name+token via /lexi-login). No Lexi-only password, no fallback
identity on network routes.

Sprint 1.5: /lexi-api/session and /lexi-api/status get-or-create the ONE
logical Lexi for the authenticated user (never mint a fork); surfaces
register/heartbeat/report location; sequenced events are polled with
/lexi-api/events?since=<seq> (POST body form also accepted); only the
last-active surface holds the voice lease. Surface IDs and polling are
owner-checked on every call: one user's surface can never register
into, poll, speak for, or approve another user's session.
"""
from __future__ import annotations

import asyncio
import contextvars
import hashlib
import json
import os
import queue
import re
import threading
import time
import mimetypes
import weakref
from concurrent.futures import Future
from pathlib import Path
from urllib.parse import parse_qs

from . import app_address
from . import assistant_keys
from . import debug_log
from . import face_pack
from . import in_use
from . import files
from . import howto
from . import server_limits
from . import session as lexi_session
from . import room
from . import voice_pack
from .settings import SettingsStore
from .speech import transcribe_audio

WEB_ROOT = Path(__file__).with_name("web")

# ---- many people at once (David, 2026-12-25: "50 people are using that server") --------------
# Her voice (and Live Lexi) is ONE program for everybody; what each person has of their own is a
# small conversation (session.py). Nothing here may run on the server's event loop: a question can
# take a minute (tools, a model), and everyone else's Lexi, Jobs, Service Desk... would stand still.
#   TURNS   questions, approvals, card buttons: one at a time per person, many people together
#   QUICK   "anything new?", settings, opening her: never behind a question
#   VOICE   sentences and moving pictures: waiting for them uses nobody else's threads
class Pool:
    """Up to `most` worker threads, started as needed. Daemon threads, unlike ThreadPoolExecutor's:
    closing AI-Prowler never waits for a question she is still working on."""

    def __init__(self, most: int, name: str):
        self.most, self.name = most, name
        self.jobs, self.lock = queue.SimpleQueue(), threading.Lock()
        self.threads = self.busy = 0          # busy: running or waiting to run

    def submit(self, fn) -> Future:
        f = Future()
        with self.lock:
            self.busy += 1
            start = self.busy > self.threads < self.most
            if start:
                self.threads += 1
        self.jobs.put((f, fn))
        if start:
            threading.Thread(target=self._work, daemon=True, name=self.name).start()
        return f

    def _work(self):
        while True:
            f, fn = self.jobs.get()
            try:
                if f.set_running_or_notify_cancel():
                    try:
                        f.set_result(fn())
                    except BaseException as e:  # noqa: BLE001 - raised where it is awaited
                        f.set_exception(e)
            finally:
                with self.lock:
                    self.busy -= 1
                f = fn = None                 # don't hold the last answer until the next job


TURNS, QUICK, VOICE = Pool(64, "lexi-turn"), Pool(16, "lexi-quick"), Pool(64, "lexi-line")
_TURN_PATHS = frozenset({"/lexi-api/message", "/lexi-api/greet", "/lexi-api/ask", "/lexi-api/setup",
                         "/lexi-api/summary", "/lexi-api/action", "/lexi-api/task", "/lexi-api/approve",
                         "/lexi-api/decline", "/lexi-api/transcribe"})
_person_locks = weakref.WeakKeyDictionary()        # event loop -> {person: asyncio.Lock}


async def _run(pool, fn, *args):
    """fn in one of the pools above, keeping the request's context variables."""
    ctx = contextvars.copy_context()
    return await asyncio.wrap_future(pool.submit(lambda: ctx.run(fn, *args)))


def _person_lock(user_id: str) -> asyncio.Lock:
    locks = _person_locks.setdefault(asyncio.get_running_loop(), {})
    return locks.setdefault(user_id, asyncio.Lock())


def _who(identity) -> str:
    return str((identity or {}).get("id") or (identity or {}).get("name") or "owner")

# Sprint 6 hardening: per-user rate limits on the expensive/action API
# routes (polling routes exempt), plain errors, off-switch gate.
_RATE_LIMITS = {"/lexi-api/message": 30, "/lexi-api/greet": 30,
                "/lexi-api/transcribe": 20,
                "/lexi-api/attach": 20,
                "/lexi-api/tts": 240,   # one request per spoken sentence
                "/lexi-api/face": 240,  # Live Lexi: one per spoken sentence
                "/lexi-api/approve": 30, "/lexi-api/decline": 30,
                "/lexi-api/setup": 60, "/lexi-api/summary": 30,
                "/lexi-api/action": 30, "/lexi-api/task": 30,
                "/lexi-api/ask": 20,              # phone voice assistant (2026-12-21)
                "/lexi-api/assistant-keys": 20,
                "/lexi-api/desktop": 120, "/lexi-api/howto": 60,
                "/lexi-api/client-log": 60, "/lexi-api/clear": 30}
_RATE_WINDOW_SEC = 60
_rate_hits: dict = {}
MAX_MESSAGE_CHARS = 8000
_OFF_GATED = frozenset({"/lexi-api/message", "/lexi-api/greet",
                        "/lexi-api/setup",
                        "/lexi-api/summary", "/lexi-api/action",
                        "/lexi-api/task", "/lexi-api/approve",
                        "/lexi-api/decline", "/lexi-api/transcribe",
                        "/lexi-api/attach"})


def _rate_ok(user_id: str, path: str, now: float | None = None) -> bool:
    limit = _RATE_LIMITS.get(path)
    if not limit:
        return True
    now = time.time() if now is None else now
    key = (user_id, path)
    hits = [t for t in _rate_hits.get(key, [])
            if now - t < _RATE_WINDOW_SEC]
    if len(hits) >= limit:
        _rate_hits[key] = hits
        return False
    hits.append(now)
    _rate_hits[key] = hits
    return True


def reset_rate_limits_for_tests() -> None:
    _rate_hits.clear()
STATIC_FILES = frozenset({
    "index.html", "manifest.json", "sw.js", "icon-192.png", "icon-512.png",
    "portrait.png", "widget.js", "stage.js", "tour.js", "window.html",
    "media/lexi-idle-loop.mp4", "media/lexi-stage-base.jpg",
    "media/lexi-home-pose.jpg",
    "media/lexi-viseme-sprite.jpg", "media/lexi-keyshapes.jpg",
    "media/lexi-keyshapes-v3.jpg",
    "media/lexi-listening-loop.mp4", "media/lexi-thinking-loop.mp4",
    "media/lexi-greeting.mp4", "media/lexi-morning-briefing.mp4",
    "media/lexi-onboarding-opener.mp4", "media/lexi-done-sent.mp4",
    "media/lexi-held-nothing-sent.mp4", "media/lexi-offline-line.mp4",
    # media/lexi-confirmation-prompt.mp4 intentionally absent:
    # viseme retake pending, not shippable (spec 10.4).
})


def is_lexi_path(path: str) -> bool:
    return path in ("/lexi", "/lexi-login", "/lexi-logout") or \
        path.startswith("/lexi/") or path.startswith("/lexi-api/")


def _sw_cache_version() -> str:
    h = hashlib.sha256()
    for name in ("sw.js", "index.html", "manifest.json", "widget.js", "stage.js"):
        try:
            h.update((WEB_ROOT / name).read_bytes())
        except OSError:
            pass
    return "lexi-" + h.hexdigest()[:12]


def static_response(rel: str):
    """(status, body, content_type, extra_headers) for a /lexi/ file."""
    rel = (rel or "index.html").strip("/") or "index.html"
    if rel not in STATIC_FILES:
        if "." in rel.rsplit("/", 1)[-1]:
            return 404, b"Not Found", "text/plain; charset=utf-8", []
        rel = "index.html"
    fp = WEB_ROOT / rel
    if not fp.is_file():
        return 404, b"Lexi app file not found", "text/plain; charset=utf-8", []
    body = fp.read_bytes()
    if rel == "sw.js":
        body = body.replace(b"const CACHE = 'auto';",
                            f"const CACHE = '{_sw_cache_version()}';".encode(), 1)
    ctype = "application/manifest+json" if rel == "manifest.json" else (
        mimetypes.guess_type(str(fp))[0] or "application/octet-stream")
    if ctype.startswith(("text/", "application/javascript")):
        ctype += "; charset=utf-8"
    extra = [("service-worker-allowed", "/lexi/")] if rel == "sw.js" else []
    if rel in ("widget.js", "stage.js", "tour.js", "window.html"):
        # Shared floating-widget asset, included by the seven app shells.
        extra.append(("cache-control", "no-cache"))
    return 200, body, ctype, extra


def _surface(sess, req, device="browser"):
    """Owner-checked surface lookup with same-user auto-repair.

    Identity is already authenticated and `sess` is that user's one
    logical Lexi, so an unknown surface_id here means a stale view
    (server restart/deploy, 45s prune, session recreated) -- never
    another user's surface. Re-register it on demand and proceed
    instead of erroring 'not registered' into the transcript
    (2026-12-19). Approval still needs the exact card + token."""
    surface_id = str(req.get("surface_id") or "")
    if not surface_id:
        return None, None
    entry = sess.surfaces.get(surface_id)
    if entry is None:
        surf = req.get("surface") if isinstance(
            req.get("surface"), dict) else {}
        entry = sess.repair_surface(
            surface_id, kind=str(req.get("kind") or surf.get("kind", "")),
            app=str(req.get("app") or surf.get("app", "")),
            device_class=device,
            location=req.get("location") or surf.get("location"))
        if entry is None:
            return None, (403, {"ok": False,
                                "error": "unknown_surface",
                                "message": "This Lexi surface is not "
                                           "registered to your session."})
    sess.touch_surface(surface_id, busy=bool(req.get("busy")))
    return entry, None


def go_to_open_page(sess, identity, req):
    """Before an app is opened: is it open in this PC's browser already? Then that page comes to the front, as it was left (open_tab.py)."""
    from . import open_tab
    app = str(req.get("app") or "")
    if app not in open_tab.TITLES:
        return 400, {"ok": False, "error": "unknown_app"}
    no = server_limits.app_block(identity, app)
    if no:
        return 200, {"ok": False, "error": "not_here", "message": no}
    route = open_tab.good_route(app, str(req.get("route") or "")[:400])
    beside = req.get("here") is True and server_limits.can_setup(identity)            # her page in the AI-Prowler window
    if req.get("open") is True:
        port = req.get("port")
        port = port if isinstance(port, int) and 0 < port < 65536 else 0
        if beside:
            return 200, {"ok": open_tab.open_new(app, route, port)}
        # asked in one of the apps, and the browser wouldn't open a tab (2026-12-28): only when that page is on this PC's own screen
        if not open_tab.allowed():
            return 200, {"ok": False, "error": "none_open"}
        if open_tab.is_here(str(req.get("mark") or "")[:40]) is None:
            return 200, {"ok": False, "error": "elsewhere"}
        return 200, {"ok": open_tab.open_new(app, route, port, str(req.get("host") or "")[:20])}
    got = open_tab.bring(app, str(req.get("mark") or "")[:40], beside)
    if got == "front":
        sess.arrival = {"app": app, "route": route, "popup": req.get("popup") is True, "at": time.time(), "from": str(req.get("surface_id") or "")}
    return 200, {"ok": got == "front", "error": "" if got == "front" else got or "none_open"}


def api_response(path: str, method: str, body: bytes, identity,
                 content_type: str = "", store=None, query: str = ""):
    """(status, obj) for /lexi-api/*. Identity None -> 401, always."""
    if not identity:
        return _api_response(path, method, body, identity, content_type, store, query)
    store = store or SettingsStore()
    said = debug_log.USER.set(_who(identity))
    try:
        if path not in _TURN_PATHS:
            return _api_response(path, method, body, identity, content_type, store, query)
        with lexi_session.answering(identity, store):
            return _api_response(path, method, body, identity, content_type, store, query)
    finally:
        debug_log.USER.reset(said)


def _api_response(path: str, method: str, body: bytes, identity,
                  content_type: str = "", store=None, query: str = ""):
    """(status, obj) for /lexi-api/*. Identity None -> 401, always."""
    if not identity:
        return 401, {"ok": False, "error": "unauthorized",
                     "message": "Please sign in."}
    store = store or SettingsStore()
    user_id = str(identity.get("id") or identity.get("name") or "owner")
    if identity.get("assistant_key_id") and path != "/lexi-api/ask":
        # A phone voice-assistant key opens /lexi-api/ask only (defence in depth:
        # the router already sends such keys nowhere else).
        return 401, {"ok": False, "error": "unauthorized", "message": "Please sign in."}
    if not _rate_ok(user_id, path):
        return 429, {"ok": False, "error": "rate_limited",
                     "say": "I'm getting questions too fast. Wait a moment and ask again.",
                     "message": "Lexi is getting requests too fast. "
                                "Wait a moment and try again. "
                                "Nothing was changed or sent."}
    try:
        req = json.loads(body or b"{}") if body and path != "/lexi-api/attach" else {}
        if not isinstance(req, dict):
            req = {}
    except ValueError:
        req = {}
    if query:
        for k, vals in parse_qs(query).items():
            req.setdefault(k, vals[0] if vals else "")
    device = "phone" if path == "/lexi-api/ask" else str(req.get("device_class", "browser"))
    # The one logical Lexi for this user, resumed on every call.
    sess = lexi_session.get_or_create_session(identity, device, store)
    if path in _OFF_GATED and not sess.settings(device).get("enabled", True):
        # Rollback/off switch (Sprint 6): no message, setup, summary,
        # action, task, approval, or transcription while Lexi is off.
        # Settings/session/end stay reachable so she can be turned back on.
        return 403, {"ok": False, "error": "lexi_off",
                     "message": "Lexi is switched off for you. Turn her "
                                "on from the Home tab card or Lexi "
                                "settings. Direct app use and "
                                "Claude/Grok/Muse still work as always."}
    if path == "/lexi-api/message" and \
            len(str(req.get("text", ""))) > MAX_MESSAGE_CHARS:
        return 413, {"ok": False, "error": "message_too_long",
                     "message": "That message is too long for Lexi. "
                                "Please shorten it and try again."}

    if path in ("/lexi-api/session", "/lexi-api/status") and \
            method in ("GET", "POST"):
        surface_id = None
        surf = req.get("surface") if isinstance(req.get("surface"), dict) else None
        if surf:
            entry = sess.register_surface(
                kind=str(surf.get("kind", "panel")),
                app=str(surf.get("app", "")),
                device_class=device,
                location=surf.get("location"),
                client_surface_id=str(surf.get("client_surface_id", "")),
                visible=bool(surf.get("visible", True)),
                focused=bool(surf.get("focused", False)))
            surface_id = entry["surface_id"]
            in_use.mark(entry, surf.get("open", True))
        sess.prewarm_manual(reason="session")
        # Her cloned voice (2026-12-21): start the local voice pack when
        # Lexi opens, so it is warm by the first answer; the page uses it
        # only while "ready", else the browser voice as before. Never for
        # text-only use: no GPU memory or load time when she won't speak.
        if not surf or in_use.showing(entry):
            load_her(sess.settings(device), device)
        return 200, {"ok": True, "surface_id": surface_id, "apps_at": app_address.base(), "apps_not_here": server_limits.apps_not_here(identity),
                     **sess.capabilities(device, surface_id),
                     "voice_pack": pack_status()}

    if path == "/lexi-api/surface" and method == "POST":
        action = str(req.get("action", "register"))
        if action == "register":
            entry = sess.register_surface(
                kind=str(req.get("kind", "widget")),
                app=str(req.get("app", "")),
                device_class=device,
                location=req.get("location"),
                client_surface_id=str(req.get("client_surface_id", "")),
                visible=bool(req.get("visible", True)),
                focused=bool(req.get("focused", False)))
            in_use.mark(entry, req.get("open", True))
            if in_use.showing(entry):              # only her small picture: nothing is loaded (2026-12-27)
                load_her(sess.settings(device), device)
            return 200, {"ok": True, "surface_id": entry["surface_id"], "apps_at": app_address.base(), "apps_not_here": server_limits.apps_not_here(identity),
                         "snapshot": sess.snapshot(entry["surface_id"]),
                         "settings": sess.settings(device),
                         "session_id": sess.session_id,
                         "voice_pack": pack_status()}
        entry, err = _surface(sess, req, device)
        if err:
            return err
        if entry is None:
            return 400, {"ok": False, "error": "surface_id_required"}
        if action == "heartbeat":
            if req.get("busy"):
                sess.touch_surface(entry["surface_id"], busy=True)
            sess.heartbeat(entry["surface_id"],
                           visible=bool(req.get("visible", True)),
                           focused=bool(req.get("focused", False)),
                           interaction=bool(req.get("interaction", False)),
                           focus_changed=bool(req.get("focus_changed", False)),
                           location=req.get("location"))
            if in_use.mark(entry, req.get("open", True)):      # her popup was just opened, or is in view again
                load_her(sess.settings(device), device)
        elif action == "location":
            sess.report_location(entry["surface_id"], req.get("location"))
        elif action == "claim_voice":
            sess.heartbeat(entry["surface_id"], interaction=True)
        else:
            return 400, {"ok": False, "error": "unknown_action"}
        return 200, {"ok": True, "surface_id": entry["surface_id"], "apps_at": app_address.base(),
                     "snapshot": sess.snapshot(entry["surface_id"])}

    if path == "/lexi-api/events" and method in ("GET", "POST"):
        entry, err = _surface(sess, req, device)
        if err:
            return err
        try:
            since = int(req.get("since") or 0)
        except (TypeError, ValueError):
            since = 0
        if entry:
            sess.key_arrived(entry["surface_id"])
        out = sess.events_since(since)
        arrive = sess.take_arrival(entry["surface_id"], bool(req.get("focused"))) if entry else None
        return 200, {"ok": True, **out, **({"arrive": arrive} if arrive else {}),
                     "snapshot": sess.snapshot(
                         entry["surface_id"] if entry else None)}

    if path == "/lexi-api/settings" and method == "POST":
        try:
            settings = store.update(user_id, device, req.get("patch") or {})
        except ValueError as e:
            return 400, {"ok": False, "error": str(e)}
        patch = req.get("patch") or {}
        if "mode" in patch:
            # Mode follows the one Lexi everywhere (spec 9.5).
            sess.set_mode(patch["mode"],
                          str(req.get("surface_id") or "") or None)
            settings = sess.settings(device)
        sync_voice_pack(settings)
        # Reduced motion / avatar / voice switched back on: load Live Lexi again now, not
        # only when Lexi is next opened (David, 2026-12-22).
        warm_face(settings, device, changed=True)
        # Every other open Lexi window on this kind of device follows at once.
        sess._emit("state", state=sess.avatar_state, settings=settings, settings_for=device,
                   surface_id=str(req.get("surface_id") or ""))
        return 200, {"ok": True, "settings": settings,
                     "snapshot": sess.snapshot(
                         str(req.get("surface_id") or "") or None),
                     "voice_pack": pack_status()}

    if path == "/lexi-api/desktop" and method == "POST":
        # "Show me" in her window beside AI-Prowler: that window opens the tab and lights the button up (2026-12-25).
        from . import gui_bridge
        if "app" in req:
            return go_to_open_page(sess, identity, req)
        if not server_limits.can_setup(identity):
            return 403, {"ok": False, "error": "forbidden", "message": "Only the owner can use the AI-Prowler window."}
        if "spot_since" in req:
            # where that button is, so she can move aside when she covers it
            return 200, {"ok": True, "spot": gui_bridge.shown_spot(req.get("spot_since"))}
        if "tour_since" in req:
            # how far the walk-through in the window is, to speak along
            return 200, {"ok": True, "tour": gui_bridge.tour_state(req.get("tour_since"))}
        got = gui_bridge.enqueue_show(user_id, str(req.get("tab") or "")[:60], str(req.get("show") or "")[:80])
        if got["ok"]:
            return 200, {"ok": True, "at": got["at"]}
        return 409, {**got, "message": "The AI-Prowler window isn't open on this PC." if got["error"] == "window_closed" else
                     "I can't point at that one."}

    if path == "/lexi-api/ask" and method == "POST":
        return ask_reply(sess, identity, req)

    if path == "/lexi-api/assistant-keys" and method == "POST":
        if identity.get("assistant_key_id"):     # a phone key can't mint or revoke keys
            return 403, {"ok": False, "error": "forbidden"}
        return assistant_keys_reply(identity, req)

    if path == "/lexi-api/client-log" and method == "POST":
        # What sound did on a phone (iPhone silent, 2026-12-21): kinds like
        # voice_play_ok / voice_play_blocked / browser_voice_silent. Short
        # codes only, never message text; written to the redacted debug log.
        evs = req.get("events") if isinstance(req.get("events"), list) else []
        ua = re.sub(r"[^\w .;:/()-]", "", str(req.get("ua") or ""))[:160]
        primed = req.get("primed") if isinstance(req.get("primed"), dict) else {}
        for ev in evs[:20]:
            if not isinstance(ev, dict):
                continue
            debug_log.log_event(
                "client_audio", user=user_id, device=device,
                kind=re.sub(r"[^a-z_]", "", str(ev.get("kind") or ""))[:40],
                detail=str(ev.get("detail") or "")[:80], ua=ua,
                standalone=bool(req.get("standalone")),
                primed_audio=bool(primed.get("audio")),
                primed_speech=bool(primed.get("speech")))
        return 200, {"ok": True}

    if path == "/lexi-api/voice-pack" and method in ("GET", "POST"):
        # Settings card: is her voice loaded, and what memory it uses.
        return 200, {"ok": True, "voice_pack": pack_status()}

    if path == "/lexi-api/message" and method == "POST":
        # Stale session_id (server restart recreated the session)
        # WITH a surface_id: repair transparently -- the snapshot
        # returns the new id and the client adopts it. A bogus
        # session_id with no surface is still refused (isolation).
        if req.get("session_id") and \
                str(req["session_id"]) != sess.session_id and \
                not req.get("surface_id"):
            return 409, {"ok": False, "error": "session_expired",
                         "message": "Please reopen Lexi."}
        entry, err = _surface(sess, req, device)
        if err:
            return err
        # The page that's open as the question is asked (2026-12-25): the five-second
        # heartbeat can still hold the page before it.
        if entry and isinstance(req.get("location"), dict):
            sess.report_location(entry["surface_id"], req["location"])
        if entry and isinstance(req.get("popup"), bool):
            entry["popup"] = req["popup"]           # as open as it is here, it is in the AI-Prowler window when she goes there
        if req.get("then"):
            # She has arrived ("go to ... and ..."): the rest, by the token the server gave out. The words never come from the page.
            events = sess.follow_on(str(req["then"])[:60], entry["surface_id"] if entry else None) or []
        else:
            events = sess.message(
                str(req.get("text", "")),
                entry["surface_id"] if entry else None,
                client_msg_id=str(req.get("client_msg_id", "")) or None)
        return 200, {"ok": True, "events": events, "seq": sess.seq,
                     "snapshot": sess.snapshot(
                         entry["surface_id"] if entry else None)}

    if path == "/lexi-api/greet" and method == "POST":
        # Greeting once per fresh panel/widget open (2026-12-19):
        # per-load open_id dedupes retries; transcript stays once.
        entry, err = _surface(sess, req, device)
        if err:
            return err
        events = sess.greet(
            entry["surface_id"] if entry else None,
            open_id=str(req.get("open_id", "")) or None)
        return 200, {"ok": True, "events": events, "seq": sess.seq,
                     "snapshot": sess.snapshot(
                         entry["surface_id"] if entry else None)}

    if path == "/lexi-api/clear" and method == "POST":
        # Clear the transcript, on every open Lexi window (David, 2026-12-22).
        entry, err = _surface(sess, req, device)
        if err:
            return err
        events = sess.clear_transcript()
        if events is None:
            return 409, {"ok": False, "error": "busy",
                         "message": "I'm still working on an answer. Clear again when I'm done."}
        return 200, {"ok": True, "events": events, "seq": sess.seq,
                     "snapshot": sess.snapshot(entry["surface_id"] if entry else None)}

    if path == "/lexi-api/howto" and method == "POST":
        # An app that was opened to show something (?lexi_show=...): the walk-through, if this person may see it (2026-12-26).
        t, why = howto.find_tour(identity, str(req.get("id") or "")[:120])
        if t and t["id"] in howto.GUIDES:
            t = sess.howto_tour(howto.GUIDES[t["id"]])          # with "Do it for me" and "Just explain" beside it
        return (200, {"ok": True, "tour": t}) if t else (200, {"ok": False, "error": "not_for_you", "message": why})

    if path == "/lexi-api/setup" and method == "POST":
        # Phase 1 guided setup (Sprint 2): deterministic flow actions
        # from card buttons; same flow as voice/text commands.
        entry, err = _surface(sess, req, device)
        if err:
            return err
        action = str(req.get("action", "check"))
        if action not in ("start", "resume", "review", "check", "next",
                          "skip", "back", "repeat", "done", "stop",
                          "fix", "take_me_there"):
            return 400, {"ok": False, "error": "unknown_setup_action"}
        events = sess.setup_action(
            action, step_id=str(req.get("step_id", "")),
            surface_id=entry["surface_id"] if entry else None)
        return 200, {"ok": True, "events": events, "seq": sess.seq,
                     "snapshot": sess.snapshot(
                         entry["surface_id"] if entry else None)}

    if path == "/lexi-api/summary" and method == "POST":
        # Phase 2 pending summaries (Sprint 3): deterministic,
        # read-only; open mints a navigation intent for a card item.
        entry, err = _surface(sess, req, device)
        if err:
            return err
        action = str(req.get("action", "build"))
        surface_id = entry["surface_id"] if entry else None
        if action == "open":
            events = sess.open_summary_item(req.get("index"),
                                            surface_id=surface_id)
        elif action == "build":
            kind = str(req.get("kind", "pending"))
            if kind not in ("morning", "eod", "needs_you", "pending",
                            "today", "jobs", "crm", "desk", "estimator",
                            "hr", "money", "setup"):
                return 400, {"ok": False, "error": "unknown_summary_kind"}
            events = sess.summary_action(kind, surface_id=surface_id)
        else:
            return 400, {"ok": False, "error": "unknown_summary_action"}
        return 200, {"ok": True, "events": events, "seq": sess.seq,
                     "snapshot": sess.snapshot(surface_id)}

    if path == "/lexi-api/action" and method == "POST":
        # Phase 3 operate card buttons: undo / fix-that / audit-today.
        entry, err = _surface(sess, req, device)
        if err:
            return err
        action = str(req.get("action", ""))
        if action not in ("undo", "fix", "audit_today"):
            return 400, {"ok": False, "error": "unknown_action"}
        events = sess.operate_action(
            action, surface_id=entry["surface_id"] if entry else None)
        return 200, {"ok": True, "events": events, "seq": sess.seq,
                     "snapshot": sess.snapshot(
                         entry["surface_id"] if entry else None)}

    if path == "/lexi-api/task" and method == "POST":
        # Phase 4 smart tasks (Sprint 5): pause/resume/cancel/status.
        entry, err = _surface(sess, req, device)
        if err:
            return err
        action = str(req.get("action", "status"))
        if action not in ("pause_task", "resume_task", "cancel_task",
                          "status"):
            return 400, {"ok": False, "error": "unknown_task_action"}
        events = sess.task_action(
            action, surface_id=entry["surface_id"] if entry else None)
        return 200, {"ok": True, "events": events, "seq": sess.seq,
                     "snapshot": sess.snapshot(
                         entry["surface_id"] if entry else None)}

    if path in ("/lexi-api/approve", "/lexi-api/decline") and method == "POST":
        entry, err = _surface(sess, req, device)
        if err:
            return err
        result = sess.resolve_pending(
            surface_id=entry["surface_id"] if entry else None,
            action_id=str(req.get("action_id", "")),
            token=str(req.get("approval_token", "")),
            method=("decline" if path.endswith("decline")
                    else str(req.get("method", "tap"))),
            phrase=str(req.get("phrase", "")))
        status = 200 if result.get("ok") else 409
        return status, {"ok": bool(result.get("ok")), **result,
                        "snapshot": sess.snapshot(
                            entry["surface_id"] if entry else None)}

    if path == "/lexi-api/end" and method == "POST":
        # Sign-out/lock ends the logical session on all surfaces.
        lexi_session.end_session(user_id, store)
        sync_voice_pack({})            # last one out: her voice is unloaded
        return 200, {"ok": True, "ended": True}

    if path == "/lexi-api/transcribe" and method == "POST":
        # Push-to-talk audio -> local faster-whisper. Printed mode never
        # calls this; surfaces only record while Talk is held/pressed.
        sid = str(req.get("surface_id") or "")
        if sid:
            _surface(sess, {"surface_id": sid, "busy": True}, device)
        result = transcribe_audio(body or b"", content_type)
        if result.get("ok") and not str(result.get("text") or "").strip():
            result = {"ok": True, "text": "", "empty": True,
                      "message": "I didn't catch that -- please "
                                 "try again or type it."}
        return (200 if result.get("ok") else 422), result

    if path == "/lexi-api/attach" and method == "POST":
        # The file itself is the body, its name is in the address (2026-12-25). Kept in this person's conversation only.
        try:
            got = sess.attach_file(str(req.get("name") or ""), body or b"")
        except files.FileProblem as e:
            return 422, {"ok": False, "error": "file", "message": str(e), "files": sess.files.public()}
        return 200, {"ok": True, "id": got["id"], "files": sess.files.public()}
    if path == "/lexi-api/attach-remove" and method == "POST":
        sess.remove_file(str(req.get("id") or ""))
        return 200, {"ok": True, "files": sess.files.public()}

    if path == "/lexi-api/audit" and method in ("GET", "POST"):
        return 200, {"ok": True, "entries": lexi_session.audit_entries(user_id)}

    return 404, {"ok": False, "error": "not_found"}


MAX_TTS_CHARS = voice_pack.MAX_TEXT

# ---- "Ask Lexi" from a phone voice assistant (2026-12-21) -------------------
# iPhone: Siri Shortcut ("Hey Siri, Ask Lexi"). Android: the HTTP Shortcuts app.
# One question in, one plain spoken answer out ({"say": ...}); Siri / the phone's
# own voice reads it. Same conversation, same safety rules as the Lexi app:
# a bare "yes" never sends, charges or deletes; an action-bound phrase ("send it")
# approves where a tap is not required; deletes and big charges wait for a tap.
ASK_SAY_MAX = 900
_MD_RE = re.compile(r"[*_`#>|]+")
# Screen-only wording (David, 2026-12-22): a voice-assistant answer has no card and
# nothing to tap ("Plus 17 more on the card. Tap any item on the card to open it.").
_VOICE_REWRITES = (
    (re.compile(r"\s*(?:Tap|Click) (?:any|an|each) item on (?:the|this) card to open it\.",
                re.I), ""),
    (re.compile(r"\b(?:on|in) (?:the|this) card\b", re.I), "in the Lexi app"),
    (re.compile(r"\b(?:shown|listed|see) below\b", re.I), "in the Lexi app"),
)


def _voice_wording(t: str) -> str:
    for pat, rep in _VOICE_REWRITES:
        t = pat.sub(rep, t)
    return " ".join(t.split())


def _speakable_answer(events) -> str:
    parts = []
    for ev in events or []:
        if ev.get("type") == "transcript" and ev.get("role") == "lexi":
            t = str(ev.get("spoken_text") or ev.get("text") or "")
            t = _MD_RE.sub("", re.sub(r"\[([^\]]*)\]\([^)]*\)", r"\1", t))
            t = _voice_wording(t)
            if t:
                parts.append(t)
    say = " ".join(parts)
    if len(say) > ASK_SAY_MAX:
        cut = say.rfind(". ", 0, ASK_SAY_MAX)
        say = say[:cut + 1 if cut > 200 else ASK_SAY_MAX].rstrip() + \
            " The rest is in the Lexi app."
    return say


def ask_reply(sess, identity: dict, req: dict) -> tuple:
    """(status, obj) for /lexi-api/ask. obj always has "say" (what to read aloud)."""
    text = " ".join(str(req.get("text") or req.get("question") or "").split())
    if not text:
        return 400, {"ok": False, "say": "I didn't hear a question. Please try again.",
                     "needs_confirm": False}
    if len(text) > MAX_MESSAGE_CHARS:
        return 413, {"ok": False, "say": "That was too long for me. Please ask again "
                                         "more briefly.", "needs_confirm": False}
    s = sess.settings("phone")
    if not s.get("enabled", True):
        return 403, {"ok": False, "needs_confirm": False,
                     "say": "Lexi is switched off for you. Turn her on in Lexi settings."}
    if s.get("mode") is None:
        return 200, {"ok": False, "needs_confirm": False,
                     "say": "Open Lexi once on your phone or computer and choose how you "
                            "want to work with her, then ask me again."}
    kid = re.sub(r"[^A-Za-z0-9_-]", "", str(identity.get("assistant_key_id") or "app"))[:40]
    entry = sess.register_surface(kind="phone_pwa", app="", device_class="phone",
                                  client_surface_id="assistant-" + kid,
                                  visible=True, focused=True)
    events = sess.message(text, entry["surface_id"],
                          client_msg_id=str(req.get("id") or "")[:128] or None)
    say = _speakable_answer(events) or "Done."
    card = sess.pending_card()
    out = {"ok": True, "say": say, "needs_confirm": bool(card)}
    if card:
        if card.get("approval") == "tap_required":
            out["needs_confirm"] = False       # nothing a voice reply can do
            out["say"] = (say + " This one needs a tap on Approve in the Lexi app. "
                          "It will wait there for you.")
        else:
            out["prompt"] = ("To go ahead, say what to do, like \"send it\" or "
                             "\"create it\". Or say cancel.")
            out["say"] = say + " " + out["prompt"]
    # Plain text the shortcut apps can test easily: "confirm" = ask the user again
    # and send their reply as the next question; "done" = finished.
    out["next"] = "confirm" if out["needs_confirm"] else "done"
    return 200, out


# ---- One-tap "Add Ask Lexi to Siri" (David, 2026-12-21) ----
# iPhone does not let a web page create a Siri Shortcut. Instead AI-Prowler LLC shares ONE
# master "Ask Lexi" shortcut as an iCloud link; it holds no address or key. On install it
# asks for a setup code ("LEXI1|<address>|<key>") that the Lexi app copies for the phone.
# The shipped link goes in SIRI_SHORTCUT_LINK; the owner can also set one in Lexi Settings
# (saved in ~/.ai-prowler/lexi_siri_shortcut.json, which wins). LEXI_SIRI_SHORTCUT_LINK
# overrides both (tests).
# Master "Ask Lexi" shortcut, built and shared by AI-Prowler LLC 2026-12-22 (no address
# or key inside; it asks for the setup code on install).
SIRI_SHORTCUT_LINK = "https://www.icloud.com/shortcuts/1b9ef7ed91dd4f24816406974bfcacc9"
_SIRI_LINK_RE = re.compile(r"^https://www\.icloud\.com/shortcuts/[A-Za-z0-9]{16,64}/?$")


def _siri_link_file():
    env = os.environ.get("LEXI_SIRI_SHORTCUT_FILE")
    return Path(env) if env else Path.home() / ".ai-prowler" / "lexi_siri_shortcut.json"


def siri_shortcut_link() -> str:
    env = os.environ.get("LEXI_SIRI_SHORTCUT_LINK")
    if env is not None:
        return env if _SIRI_LINK_RE.match(env) else ""
    try:
        saved = json.loads(_siri_link_file().read_text(encoding="utf-8")).get("url", "")
        if _SIRI_LINK_RE.match(str(saved)):
            return str(saved)
    except (OSError, ValueError, AttributeError):
        pass
    return SIRI_SHORTCUT_LINK if _SIRI_LINK_RE.match(SIRI_SHORTCUT_LINK) else ""


def set_siri_shortcut_link(url: str) -> str:
    """Save (or with "" clear) the owner's iCloud link. Raises ValueError if not one."""
    url = str(url or "").strip()
    p = _siri_link_file()
    if not url:
        try:
            p.unlink()
        except OSError:
            pass
        return siri_shortcut_link()
    if not _SIRI_LINK_RE.match(url):
        raise ValueError("That isn't an iCloud shortcut link "
                         "(it starts https://www.icloud.com/shortcuts/).")
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps({"url": url}), encoding="utf-8")
    return url


def assistant_keys_reply(identity: dict, req: dict) -> tuple:
    """Create / list / revoke this user's phone voice-assistant keys."""
    user_id = str(identity.get("id") or identity.get("name") or "owner")
    action = str(req.get("action") or "list")
    is_owner = user_id == "owner" or str(identity.get("role") or "") == "owner"
    extra = {"siri_link": siri_shortcut_link(), "can_set_siri_link": is_owner}
    if action == "create":
        try:
            rec, secret = assistant_keys.create(user_id, str(identity.get("name") or ""),
                                                str(req.get("label") or ""))
        except ValueError as e:
            return 409, {"ok": False, "error": "too_many_keys", "message": str(e), **extra}
        return 200, {"ok": True, "key": rec, "secret": secret,
                     "keys": assistant_keys.list_for(user_id), **extra}
    if action == "revoke":
        ok = assistant_keys.revoke(user_id, str(req.get("key_id") or ""))
        return (200 if ok else 404), {"ok": ok, "keys": assistant_keys.list_for(user_id),
                                      **extra}
    if action == "set_siri_link":
        if not is_owner:
            return 403, {"ok": False, "error": "forbidden",
                         "message": "Only the AI-Prowler owner can set this link."}
        try:
            link = set_siri_shortcut_link(str(req.get("url") or ""))
        except ValueError as e:
            return 400, {"ok": False, "error": "bad_link", "message": str(e), **extra}
        return 200, {"ok": True, "keys": assistant_keys.list_for(user_id),
                     "siri_link": link, "can_set_siri_link": True}
    return 200, {"ok": True, "keys": assistant_keys.list_for(user_id), **extra}


def voice_wanted(s: dict) -> bool:
    """Will Lexi speak aloud with these settings? Only then is her voice pack loaded
    (about 17 s and 3-4 GB of GPU memory) or used. Text-only (printed) mode, Lexi
    turned off, or her voice turned off: never (David, 2026-12-21)."""
    s = s or {}
    return bool(s.get("enabled", True) and s.get("lexi_voice", True)
                and s.get("mode", "both") != "printed")


def sync_voice_pack(settings: dict | None):
    """After a settings change or sign-out: load her voice if these settings want it;
    unload it when NO open Lexi session (any user, any device) wants it -- frees its
    GPU memory (about 3-4 GB) and RAM (David, 2026-12-21). Never raises."""
    try:
        if settings and voice_wanted(settings):
            voice_pack.PACK.ensure_started()
        if not (settings and face_wanted(settings)):       # (face_wanted includes the voice)
            # Unloading waits for the voice program to exit: never on the request path.
            threading.Thread(target=_unload_voice_if_unused, daemon=True,
                             name="lexi-voice-unload").start()
    except Exception:  # noqa: BLE001 - voice housekeeping never breaks a settings save
        pass


_pack_lock = threading.Lock()      # unloading and loading again never cross each other


def load_her(settings: dict, device: str):
    """She is open: her voice (and Live Lexi after it), if she will speak. Watched from then on, and unloaded a moment after
    she's closed (2026-12-27). Never raises."""
    try:
        if not voice_wanted(settings):
            return
        in_use.tell(True, face_for_device(device) and face_wanted(settings) or _face_in_use())
        if _pack_lock.acquire(blocking=False):
            try:
                voice_pack.PACK.ensure_started()
            finally:
                _pack_lock.release()
        else:                                          # being unloaded this very moment: load after that
            def after():
                with _pack_lock:
                    if lexi_session.anyone_uses(voice_wanted):
                        voice_pack.PACK.ensure_started()
            threading.Thread(target=after, daemon=True, name="lexi-voice-load").start()
        warm_face(settings, device)
        _watch()
    except Exception:  # noqa: BLE001 - she talks with the device's voice then
        pass


WATCH_EVERY = 5.0
_watch_lock = threading.Lock()
_watcher = None


def _watch():
    """One thread, only while her programs may be loaded: is she still open anywhere?"""
    global _watcher
    with _watch_lock:
        if (_watcher is None or not _watcher.is_alive()) and voice_pack.installed():
            _watcher = threading.Thread(target=_watch_job, daemon=True, name="lexi-in-use")
            _watcher.start()


def _watch_job():
    global _watcher
    while True:
        time.sleep(WATCH_EVERY)
        try:
            if _look():
                continue
        except Exception:  # noqa: BLE001 - looked at again next time
            continue
        with _watch_lock:
            if not lexi_session.anyone_uses(voice_wanted):        # not opened again meanwhile
                _watcher = None
                return


def _face_in_use() -> bool:
    """Phones show her still photo, so a phone alone never keeps Live Lexi in memory."""
    return lexi_session.anyone_uses(face_wanted, phones=False)


def _look() -> bool:
    """One look. False when there's nothing left to watch."""
    voice = lexi_session.anyone_uses(voice_wanted)
    face = _face_in_use()
    in_use.tell(voice, face)
    if not (voice and face):
        _unload_voice_if_unused()
    if voice:
        _keep_room()
    return voice or in_use.elsewhere("voice")


def _keep_room():
    """Her own voice only while there's room for it (room.py, 2026-12-31), and she says why when there isn't."""
    pack = voice_pack.PACK
    off = voice_pack.no_room()
    ready = bool(pack.status().get("ready"))
    changed = "" if off else room.ROOM.look(ready)
    if (off or room.aside()) and ready:
        end = time.time() + 20
        while pack.speaking() and time.time() < end:           # the line she is on is finished first
            time.sleep(0.2)
        with _pack_lock:
            for p in (face_pack.PACK, pack):                   # her face moves only with her own voice
                p.stop()
    elif changed == "back":
        with _pack_lock:
            pack.ensure_started()
        if _face_in_use():
            threading.Thread(target=_warm_face_job, daemon=True, name="lexi-face-warm", kwargs={"still_wanted": True}).start()
    lexi_session.tell_about_voice(*room.note(), room.BACK, voice_wanted)


def _unload_voice_if_unused():
    with _pack_lock:
        for pack, used, name in ((voice_pack.PACK, lambda: lexi_session.anyone_uses(voice_wanted), "voice"),
                                 (face_pack.PACK, _face_in_use, "face")):
            try:
                pack.stop_unless(lambda u=used, n=name: u() or in_use.elsewhere(n))
            except Exception:  # noqa: BLE001
                pass


# ---- Live Lexi: her face moving while she talks (David, 2026-12-22) ----------
def face_wanted(s: dict) -> bool:
    """Only with her own voice, her picture shown and motion allowed."""
    s = s or {}
    return bool(voice_wanted(s) and s.get("avatar_on", True) and not s.get("reduced_motion"))


def face_for_device(device: str) -> bool:
    """Not on phones: the picture stream is several megabits a second and would use up
    mobile data. A phone keeps the still photo."""
    return device != "phone"


def pack_status() -> dict:
    """Her voice pack's status with Live Lexi's inside ("face")."""
    return {**voice_pack.PACK.status(), "face": face_pack.PACK.status()}


def warm_face(settings: dict, device: str, changed: bool = False):
    """Load Live Lexi when Lexi opens, AFTER her voice is ready (the voice matters more when
    graphics memory is short). In the background; never raises. changed: a setting was just
    switched, so "ready" may be a program that is being unloaded this very moment - the job
    checks again itself."""
    if not (face_for_device(device) and face_wanted(settings)):
        return
    st = face_pack.PACK.status()
    if st["installed"] and st["enabled"] and (changed or not (st["ready"] or st["starting"])) \
            and voice_pack.PACK.status()["installed"]:
        threading.Thread(target=_warm_face_job, daemon=True, name="lexi-face-warm",
                         kwargs={"still_wanted": True}).start()


_warm_lock = threading.Lock()


def _warm_face_job(wait_sec: float = 90.0, still_wanted: bool = False):
    if not _warm_lock.acquire(blocking=False):
        return
    try:
        end = time.time() + wait_sec
        while time.time() < end and not voice_pack.PACK.status()["ready"]:
            time.sleep(1.0)
        if voice_pack.PACK.status()["ready"]:
            with _pack_lock:                       # after any unloading has finished
                if not still_wanted or _face_in_use():
                    face_pack.PACK.ensure_started()
    except Exception:  # noqa: BLE001
        pass
    finally:
        _warm_lock.release()


async def face_response(body: bytes, identity, store=None):
    """(status, json) or (200, generator) for /lexi-api/face: the moving face for one line of
    her voice. The line's audio comes from the voice cache (the page has just fetched it).
    Any problem is a plain "no": the page shows the still photo and she talks as usual."""
    def no(status, error, message=""):
        return status, {"ok": False, "error": error, "message": message[:200]}

    if not identity:
        return no(401, "unauthorized", "Please sign in.")
    user_id = str(identity.get("id") or identity.get("name") or "owner")
    if not _rate_ok(user_id, "/lexi-api/face"):
        return no(429, "rate_limited")
    try:
        req = json.loads(body or b"{}")
        req = req if isinstance(req, dict) else {}
    except ValueError:
        req = {}
    text = str(req.get("text") or "").strip()
    if not text or len(text) > MAX_TTS_CHARS:
        return no(400, "bad_text")
    device = str(req.get("device_class", "browser"))
    sess = lexi_session.get_or_create_session(identity, device, store or SettingsStore())
    s = sess.settings(device)
    if not (face_for_device(device) and face_wanted(s)):
        return no(403, "live_lexi_off")
    try:
        pitch = float(req.get("pitch"))
        if not 0.5 <= pitch <= 2.0:
            raise ValueError
    except (TypeError, ValueError):
        pitch = s.get("speech_pitch", 1.0)

    def begin():
        wav, _d, _w = voice_pack.PACK.synthesize(text, 60.0, voice_pack.pitch_semitones(pitch))
        return face_pack.PACK.draw(wav)
    try:
        voice_pack.FOR_USER.set(user_id)
        return 200, await _run(VOICE, begin)
    except (voice_pack.VoicePackUnavailable, face_pack.FacePackUnavailable) as e:
        return no(503, "live_lexi_unavailable", str(e))
    except Exception:  # noqa: BLE001 - never leak; the still photo is shown
        return no(503, "live_lexi_error")


async def send_face(receive, send, frames):
    """Stream her frames as they are drawn. Stops the drawing the moment the page leaves
    (Stop pressed, tab closed), so the next line isn't kept waiting."""
    gone = asyncio.Event()

    async def watch():
        while True:
            if (await receive()).get("type") == "http.disconnect":
                gone.set()
                return
    watcher = asyncio.ensure_future(watch())
    done = object()
    try:
        await send({"type": "http.response.start", "status": 200, "headers": [
            [b"content-type", b"application/octet-stream"], [b"cache-control", b"no-store, no-transform"],
            [b"x-accel-buffering", b"no"], [b"x-content-type-options", b"nosniff"]]})
        while not gone.is_set():
            b = await _run(VOICE, next, frames, done)
            if b is done:
                break
            await send({"type": "http.response.body", "body": b, "more_body": True})
        await send({"type": "http.response.body", "body": b"", "more_body": False})
    except Exception:  # noqa: BLE001 - page gone, or drawing failed: she keeps talking
        pass
    finally:
        watcher.cancel()
        close = getattr(frames, "close", None)
        if close:
            await _run(VOICE, close)


async def tts_response(body: bytes, identity, store=None):
    """(status, content_type, body, extra_headers) for /lexi-api/tts.

    One sentence of Lexi's cloned voice as audio/wav, made by the local voice
    pack in a worker thread (never on the event loop). Any problem returns
    JSON with fallback=true and the page speaks that line with the browser
    voice instead -- the answer is never lost."""
    import asyncio

    def j(status, obj):
        return status, "application/json; charset=utf-8", json.dumps(obj).encode(), []

    if not identity:
        return j(401, {"ok": False, "error": "unauthorized", "message": "Please sign in."})
    user_id = str(identity.get("id") or identity.get("name") or "owner")
    if not _rate_ok(user_id, "/lexi-api/tts"):
        return j(429, {"ok": False, "error": "rate_limited", "fallback": True})
    try:
        req = json.loads(body or b"{}")
        req = req if isinstance(req, dict) else {}
    except ValueError:
        req = {}
    text = str(req.get("text") or "").strip()
    if not text or len(text) > MAX_TTS_CHARS:
        return j(400, {"ok": False, "error": "bad_text", "fallback": True})
    store = store or SettingsStore()
    sess = lexi_session.get_or_create_session(identity, str(req.get("device_class", "browser")), store)
    s = sess.settings(str(req.get("device_class", "browser")))
    if not voice_wanted(s):
        return j(403, {"ok": False, "error": "lexi_voice_off", "fallback": True})
    sess.spoke = (time.time(), str(req.get("device_class", "browser")))      # she speaks: in use, also without her popup
    _watch()
    # Pitch (David, 2026-12-22): her own voice follows the pitch setting. The page sends the
    # value it shows (a quick "Test voice" right after tapping +/- must not wait for the
    # save); anything missing or odd uses the saved setting.
    try:
        pitch = float(req.get("pitch"))
        if not 0.5 <= pitch <= 2.0:
            raise ValueError
    except (TypeError, ValueError):
        pitch = s.get("speech_pitch", 1.0)
    semis = voice_pack.pitch_semitones(pitch)
    try:
        voice_pack.FOR_USER.set(user_id)
        wav, duration, words = await _run(VOICE, voice_pack.PACK.synthesize, text, 60.0, semis)
    except voice_pack.VoicePackUnavailable as e:
        return j(503, {"ok": False, "error": "voice_pack_unavailable", "fallback": True,
                       "message": str(e)[:200]})
    except Exception:  # noqa: BLE001 - never leak; browser voice takes over
        return j(503, {"ok": False, "error": "voice_pack_error", "fallback": True})
    # X-Lexi-Words: when each word really starts/ends in this audio, so her mouth follows
    # the voice (2026-12-21). ASCII JSON, already validated by voice_pack.clean_words.
    return 200, "audio/wav", wav, [
        ("X-Lexi-Duration", f"{duration:.3f}"),
        ("X-Lexi-Words", json.dumps(voice_pack.clean_words(words), separators=(",", ":")))]


async def asgi(scope, receive, send, identity):
    """Serve /lexi/* static and /lexi-api/* (identity pre-resolved)."""
    path = scope.get("path", "")
    method = (scope.get("method") or "GET").upper()

    # Her video clips are the big files: let this browser keep them for an hour, so the page
    # doesn't fetch the greeting again for every <video> (David, 2026-12-22). "private": not
    # stored by the tunnel. Everything else is checked for a newer version every time.
    def cache_rule(status):
        if not path.startswith("/lexi/"):
            return b"no-store"
        if status in (200, 206) and path.startswith("/lexi/media/") and path.endswith(".mp4"):
            return b"private, max-age=3600"
        return b"no-cache"

    async def out(status, body, ctype, extra=()):
        headers = [[b"content-type", ctype.encode()],
                   [b"content-length", str(len(body)).encode()],
                   [b"cache-control", cache_rule(status)],
                   [b"x-content-type-options", b"nosniff"],
                    [b"x-frame-options", b"DENY"],
                    [b"referrer-policy", b"no-referrer"],
                    [b"permissions-policy",
                     b"microphone=(self), camera=(), geolocation=()"],
                    [b"content-security-policy",
                     b"default-src 'self'; script-src 'self' "
                     b"'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
                     b"img-src 'self' data: blob:; media-src 'self' blob:; "
                     b"connect-src 'self'; frame-ancestors 'none'; "
                     b"base-uri 'none'; form-action 'self'"]]
        headers += [[k.encode(), v.encode()] for k, v in extra
                    if k.lower() != "cache-control"]
        await send({"type": "http.response.start", "status": status,
                    "headers": headers})
        await send({"type": "http.response.body", "body": body,
                    "more_body": False})

    if path == "/lexi":
        await send({"type": "http.response.start", "status": 301,
                    "headers": [[b"location", b"/lexi/"]]})
        await send({"type": "http.response.body", "body": b"Moved",
                    "more_body": False})
        return
    if path.startswith("/lexi-api/"):
        chunks, total = [], 0
        while True:
            msg = await receive()
            if msg.get("type") != "http.request":
                break
            chunk = msg.get("body", b"")
            total += len(chunk)
            if total > (files.MAX_BYTES + 1024 if path == "/lexi-api/attach" else 9 * 1024 * 1024):
                await out(413, b'{"ok":false,"error":"too_large","message":"That file is over 25 MB. Send a smaller one."}',
                          "application/json")
                return
            chunks.append(chunk)
            if not msg.get("more_body", False):
                break
        headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
        query = (scope.get("query_string") or b"").decode("latin-1")
        if path == "/lexi-api/tts" and method == "POST":
            status, ctype, payload, extra = await tts_response(b"".join(chunks), identity)
            await out(status, payload, ctype, extra)
            return
        if path == "/lexi-api/face" and method == "POST":
            status, result = await face_response(b"".join(chunks), identity)
            if status == 200:
                await send_face(receive, send, result)
            else:
                await out(status, json.dumps(result).encode(), "application/json; charset=utf-8")
            return
        try:
            call = (api_response, path, method, b"".join(chunks), identity,
                    headers.get("content-type", ""), None, query)
            if identity and path in _TURN_PATHS:
                async with _person_lock(_who(identity)):
                    status, obj = await _run(TURNS, *call)
            else:
                status, obj = await _run(VOICE if path == "/lexi-api/attach" else QUICK, *call)    # reading a long PDF takes a while
        except Exception:  # never leak stack/secrets to the surface
            status, obj = 500, {
                "ok": False, "error": "lexi_error",
                "say": "Something went wrong in Lexi. Nothing was changed or sent.",
                "message": "Something went wrong in Lexi. Nothing was "
                           "changed or sent. Please try again, or use "
                           "the app directly."}
        await out(status, json.dumps(obj).encode(),
                  "application/json; charset=utf-8")
        return
    rel = path[len("/lexi/"):] if path.startswith("/lexi/") else "index.html"
    status, body, ctype, extra = static_response(rel.split("?", 1)[0])
    req_headers = {k.decode("latin-1").lower(): v.decode("latin-1")
                   for k, v in scope.get("headers", [])}
    status, body, extra = byte_range(status, body, ctype, extra,
                                     req_headers.get("range", ""))
    if method == "HEAD":
        await send({"type": "http.response.start", "status": status,
                    "headers": [[b"content-type", ctype.encode()],
                                [b"content-length", str(len(body)).encode()]] +
                               [[k.encode(), v.encode()] for k, v in extra]})
        await send({"type": "http.response.body", "body": b"", "more_body": False})
        return
    await out(status, body, ctype, extra)


_RANGE_RE = re.compile(r"^\s*bytes\s*=\s*(\d*)\s*-\s*(\d*)\s*$", re.I)


def byte_range(status, body, ctype, extra, range_header):
    """HTTP Range for Lexi's video/audio clips (iPhone silent, 2026-12-21).

    iPhone Safari will not play a <video>/<audio> file unless the server answers
    byte-range requests with 206 Partial Content: it asks for bytes=0-1 first and
    gives up on a whole-file 200. Desktop browsers do not care, which is why Lexi's
    greeting played on the PC and never on the phone."""
    extra = list(extra)
    if status != 200 or not ctype.startswith(("video/", "audio/")):
        return status, body, extra
    extra.append(("accept-ranges", "bytes"))
    m = _RANGE_RE.match(range_header or "")
    if not m or (not m.group(1) and not m.group(2)):
        return status, body, extra          # no (or a multi-part) range: whole file
    size = len(body)
    if m.group(1):
        start = int(m.group(1))
        end = min(int(m.group(2)), size - 1) if m.group(2) else size - 1
    else:                                   # bytes=-N: the last N bytes
        start, end = max(0, size - int(m.group(2))), size - 1
    if start >= size or end < start:
        return 416, b"", [("content-range", f"bytes */{size}"),
                          ("accept-ranges", "bytes")]
    extra.append(("content-range", f"bytes {start}-{end}/{size}"))
    return 206, body[start:end + 1], extra
