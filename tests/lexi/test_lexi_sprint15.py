"""Lexi Sprint 1.5: animated speaking clips, Lexi voice, floating
widget, one logical Lexi (LEX-040..043, spec 4.6/9.5-9.7/10.3-10.4).

Automated: session get-or-create, surface registry/heartbeat, voice
lease (no double-speak), location contract, polling sequence, owner
isolation, mid-confirmation app switch, clip manifest/sizes/hashes,
widget serving + include per app, deploy/installer/release coverage,
panel/widget printed-mode and clip-selection contracts.

Manual (David, after deploy): real clip playback/lip-sync quality,
drag feel + window-boundary clamp on desktop/phone, cross-app and
phone+desktop no-double-speak with real windows, HR Portal employee
sign-in (widget needs an AI-Prowler sign-in token in that browser).
"""
import hashlib
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import session as lexi_session  # noqa: E402
from lexi import panel as web  # noqa: E402
from lexi.contracts import NavigationIntent  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}
CREW = {"id": "crew1", "name": "Crew One", "role": "field_crew", "mode": "server"}
OTHER = {"id": "crew2", "name": "Crew Two", "role": "staff", "mode": "server"}
APPS = {"jobs": "jobs/index.html", "crm": "crm/index.html",
        "desk": "desk/index.html", "estimator": "estimator/ui/web/index.html",
        "hr_admin": "hr_admin/index.html", "hr_portal": "hr_portal/index.html",
        "remote": "remote/index.html"}
CLIPS = {"greeting": "lexi-greeting.mp4",
         "morning_briefing": "lexi-morning-briefing.mp4",
         "onboarding_opener": "lexi-onboarding-opener.mp4",
         "done": "lexi-done-sent.mp4",
         "held": "lexi-held-nothing-sent.mp4",
         "offline": "lexi-offline-line.mp4"}


def _store(tmp_path):
    return SettingsStore(tmp_path / "lexi_settings.json")


def _sess(tmp_path, identity=OWNER, mode="both"):
    store = _store(tmp_path)
    store.update(identity["id"], "browser", {"mode": mode})
    return lexi_session.get_or_create_session(identity, "browser", store), store


# ---- one logical Lexi: get-or-create (LEX-040) ----
def test_get_or_create_never_forks(tmp_path):
    store = _store(tmp_path)
    a = lexi_session.get_or_create_session(OWNER, "browser", store)
    b = lexi_session.get_or_create_session(OWNER, "phone", store)
    c = lexi_session.create_session(OWNER, "desktop", store)  # Sprint 1 name
    assert a is b is c and a.session_id == b.session_id
    other = lexi_session.get_or_create_session(OTHER, "browser", store)
    assert other.session_id != a.session_id      # per-user isolation


def test_status_and_session_attach_to_same_lexi(tmp_path):
    store = _store(tmp_path)
    _, one = web.api_response("/lexi-api/session", "POST", b"{}", OWNER,
                              store=store)
    _, two = web.api_response("/lexi-api/status", "POST", b"{}", OWNER,
                              store=store)
    assert one["session_id"] == two["session_id"]


def test_cross_app_context_and_mode_follow(tmp_path):
    sess, store = _sess(tmp_path)
    jobs = sess.register_surface("widget", "jobs", "browser",
                                 {"app": "jobs", "screen": "Jobs list"},
                                 client_surface_id="w1", focused=True)
    sess.message("help", jobs["surface_id"])
    est = sess.register_surface(
        "widget", "estimator", "browser",
        {"app": "estimator", "screen": "Estimate",
         "record": {"type": "estimate", "id": "18", "label": "Estimate 18"}},
        client_surface_id="w2", focused=True)
    snap = sess.snapshot(est["surface_id"])
    assert snap["mode"] == "both"
    assert any(t["text"] == "help" for t in snap["turns"])
    text = " ".join(e.get("text", "") for e in
                    sess.message("where are you?", est["surface_id"]))
    assert "Estimator" in text and "Estimate 18" in text
    # mode change on one surface is the one Lexi's mode everywhere
    status, obj = web.api_response(
        "/lexi-api/settings", "POST",
        json.dumps({"device_class": "phone", "surface_id": est["surface_id"],
                    "patch": {"mode": "printed"}}).encode(), OWNER, store=store)
    assert status == 200 and obj["settings"]["mode"] == "printed"
    assert sess.snapshot(jobs["surface_id"])["mode"] == "printed"


# ---- surface registry / heartbeat / voice lease (LEX-043) ----
def test_registry_idempotent_and_heartbeat_never_steals(tmp_path):
    sess, _ = _sess(tmp_path)
    a = sess.register_surface("widget", "jobs", "browser", {"app": "jobs"},
                              client_surface_id="w1", focused=True, now=1000)
    again = sess.register_surface("widget", "jobs", "browser", {"app": "jobs"},
                                  client_surface_id="w1", focused=True, now=1005)
    assert a["surface_id"] == again["surface_id"]
    assert len(sess.surfaces) == 1               # reload does not duplicate
    b = sess.register_surface("panel", "lexi_panel", "browser",
                              {"app": "lexi_panel"}, client_surface_id="p1",
                              visible=True, focused=False, now=1010)
    # 2026-12-19 silent greeting: a freshly opened panel claims
    # voice even if hasFocus() raced false, so a stale widget
    # cannot silently hold the lease.
    assert sess.voice_holder(now=1010) == b["surface_id"]
    sess.heartbeat(a["surface_id"], visible=True, focused=True, now=1015)
    assert sess.voice_holder(now=1015) == b["surface_id"]  # heartbeat != steal
    assert not sess.can_speak(a["surface_id"], now=1015)
    sess.heartbeat(a["surface_id"], visible=True, focused=True,
                   focus_changed=True, now=1020)
    assert sess.voice_holder(now=1020) == a["surface_id"]  # focus moves voice
    sess.message("hi", a["surface_id"])          # interaction moves it back
    assert sess.voice_holder() == a["surface_id"]


def test_stale_surface_dropped_and_lease_not_restarted(tmp_path):
    sess, _ = _sess(tmp_path)
    a = sess.register_surface("widget", "jobs", "browser", {"app": "jobs"},
                              client_surface_id="w1", focused=True, now=1000)
    sess.register_surface("widget", "crm", "browser", {"app": "crm"},
                          client_surface_id="w2", visible=False, now=1000)
    sess._prune_surfaces(now=1000 + lexi_session.SURFACE_STALE_SEC + 1)
    assert sess.surfaces == {} and sess.voice_holder(now=2000) is None
    assert a["surface_id"] not in sess.surfaces


# ---- location contract (LEX-041) ----
def test_location_sanitized_and_honest(tmp_path):
    sess, _ = _sess(tmp_path)
    w = sess.register_surface(
        "widget", "jobs", "browser",
        {"app": "jobs", "screen": "Calendar", "page_text": "secret stuff",
         "record": {"type": "job", "id": "J-1", "label": "token=abc123"}},
        client_surface_id="w1", focused=True)
    loc = sess.snapshot(w["surface_id"])["location"]
    assert loc["app"] == "jobs" and "page_text" not in loc
    assert loc["record"]["label"] == ""          # secret-looking label dropped
    text = " ".join(e.get("text", "") for e in sess.message("where are you?"))
    assert "Jobs" in text and "Calendar" in text
    # unknown app is not invented
    assert lexi_session.sanitize_location({"app": "bank"})["app"] == ""
    assert "don't have" in lexi_session.describe_location(None)


def test_this_record_resolution(tmp_path):
    sess, _ = _sess(tmp_path)
    sess.register_surface(
        "widget", "estimator", "browser",
        {"app": "estimator",
         "record": {"type": "estimate", "id": "18", "label": "Estimate 18"}},
        client_surface_id="w1", focused=True)
    text = " ".join(e.get("text", "") for e in
                    sess.message("what about this estimate?"))
    assert "Estimate 18" in text
    text = " ".join(e.get("text", "") for e in
                    sess.message("what about this customer?"))
    assert "won't guess" in text


# ---- sequenced polling ----
def test_polling_sequence(tmp_path):
    sess, store = _sess(tmp_path)
    w = sess.register_surface("widget", "jobs", "browser", {"app": "jobs"},
                              client_surface_id="w1", focused=True)
    sess.message("hi", w["surface_id"])
    out = sess.events_since(0)
    seqs = [e["seq"] for e in out["events"]]
    assert seqs == sorted(seqs) and len(seqs) == len(set(seqs))
    assert sess.events_since(out["seq"])["events"] == []
    status, obj = web.api_response(
        "/lexi-api/events", "GET", b"", OWNER, store=store,
        query=f"since=0&surface_id={w['surface_id']}")
    assert status == 200 and obj["events"] and obj["snapshot"]["can_speak"]


# ---- owner isolation ----
def test_owner_isolation_surfaces_poll_approve(tmp_path):
    store = _store(tmp_path)
    store.update("owner", "browser", {"mode": "both"})
    store.update("crew2", "browser", {"mode": "both"})
    mine = lexi_session.get_or_create_session(OWNER, "browser", store)
    w = mine.register_surface("widget", "jobs", "browser", {"app": "jobs"},
                              client_surface_id="w1", focused=True)
    # another user cannot poll/heartbeat/message with my surface id
    for path, body in [
            ("/lexi-api/events", {"surface_id": w["surface_id"], "since": 0}),
            ("/lexi-api/surface", {"action": "heartbeat",
                                   "surface_id": w["surface_id"]}),
            ("/lexi-api/message", {"surface_id": w["surface_id"], "text": "hi"}),
            ("/lexi-api/approve", {"surface_id": w["surface_id"],
                                   "approval_token": "x"})]:
        status, _ = web.api_response(path, "POST", json.dumps(body).encode(),
                                     OTHER, store=store)
        assert status == 403, path
    assert lexi_session.get_session(mine.session_id, "crew2") is None
    for path in ("/lexi-api/events", "/lexi-api/surface", "/lexi-api/approve",
                 "/lexi-api/decline", "/lexi-api/end"):
        status, _ = web.api_response(path, "POST", b"{}", None, store=store)
        assert status == 401, path


# ---- mid-confirmation app switch; bare yes; done/held clips ----
def test_mid_confirmation_switch_identical_card(tmp_path):
    sess, _ = _sess(tmp_path)
    jobs = sess.register_surface("widget", "jobs", "browser", {"app": "jobs"},
                                 client_surface_id="w1", focused=True)
    card = sess.create_pending(tool="send_email",
                               summary="Email Sam: exact text here",
                               payload={"to": "sam@example.com"})
    est = sess.register_surface("widget", "estimator", "browser",
                                {"app": "estimator"}, client_surface_id="w2",
                                focused=True)
    card2 = sess.snapshot(est["surface_id"])["pending_card"]
    assert card2["action_id"] == card["action_id"]
    assert card2["approval_token"] == card["approval_token"]
    assert card2["expires_at"] == card["expires_at"]
    assert card2["summary"] == card["summary"]
    # bare yes never approves
    events = sess.message("yes", est["surface_id"])
    assert sess.pending is not None
    assert "bare" in " ".join(e.get("text", "") for e in events)
    # decline on the new surface: held clip line, nothing sent
    result = sess.resolve_pending(surface_id=est["surface_id"],
                                  action_id=card["action_id"],
                                  token=card["approval_token"],
                                  method="decline")
    assert result["ok"] and result["outcome"] == "held"
    clips = [e.get("clip") for e in result["events"] if e["type"] == "transcript"]
    assert clips == ["held"]
    assert sess.pending_card() is None
    # approve path: done clip; wrong token first
    card = sess.create_pending(tool="send_email", summary="Email Sam: hi")
    bad = sess.resolve_pending(surface_id=jobs["surface_id"],
                               action_id=card["action_id"], token="wrong",
                               method="tap")
    assert not bad["ok"] and sess.pending is not None
    ok = sess.resolve_pending(surface_id=jobs["surface_id"],
                              action_id=card["action_id"],
                              token=card["approval_token"], method="tap")
    assert ok["ok"]
    assert [e.get("clip") for e in ok["events"]
            if e["type"] == "transcript"] == ["done"]


def test_lock_expires_pending_and_clears_location(tmp_path):
    sess, store = _sess(tmp_path)
    sess.register_surface("widget", "jobs", "browser", {"app": "jobs"},
                          client_surface_id="w1", focused=True)
    sess.create_pending(tool="send_email", summary="Email Sam: hi")
    status, obj = web.api_response("/lexi-api/end", "POST", b"{}", OWNER,
                                  store=store)
    assert status == 200 and obj["ended"]
    assert sess.pending is None and sess.location["app"] == ""
    assert sess.surfaces == {}


def test_navigation_intent_origin_destination():
    intent = NavigationIntent.create(
        user_id="owner", target_id="setup.jobs", session_id="s1",
        origin_surface_id="widget:jobs:w1", origin_app="jobs",
        origin_route="/jobs/", destination_app="estimator",
        destination_route="/estimator/")
    assert intent.session_id == "s1" and intent.origin_app == "jobs"
    assert intent.destination_app == "estimator"
    assert intent.valid_for("owner") and not intent.valid_for("crew2")


# ---- canned clips: manifest, sizes, hashes, selection ----
def test_clip_manifest_shipped_and_confirmation_held():
    manifest = json.loads((REPO / "lexi/media_manifest.json").read_text())
    by_id = {c["id"]: c for c in manifest["clips"]}
    assert by_id["confirmation"]["shippable"] is False
    assert not (REPO / "lexi/web/media/lexi-confirmation-prompt.mp4").exists()
    total = 0
    for clip_id, fname in CLIPS.items():
        entry = by_id[clip_id]
        assert entry["shippable"] is True
        assert entry["shipped_file"] == f"media/{fname}"
        assert entry["shipped_dimensions"] == "540x960"
        path = REPO / "lexi/web/media" / fname
        assert path.is_file()
        data = path.read_bytes()
        assert len(data) == entry["shipped_bytes"] < entry["master_bytes"]
        assert hashlib.sha256(data).hexdigest() == entry["shipped_sha256"]
        assert abs(entry["shipped_duration_sec"] -
                   entry["duration_sec"]) < 0.25   # timing preserved
        assert entry["shipped_frames"] == entry["master_frames"]
        total += len(data)
    assert manifest["shipped_speaking_clips_total_bytes"] == total
    assert total < 7_000_000                       # ~5.5 MB, not 78 MB masters
    assert manifest["shipped_library_total_bytes"] < 11_000_000


def test_canned_line_selection_and_dynamic_honesty(tmp_path):
    sess, _ = _sess(tmp_path)
    cases = {"hi": "greeting", "onboard me": "onboarding_opener",
             "morning briefing": "morning_briefing"}
    for text, clip in cases.items():
        events = sess.message(text)
        got = [e.get("clip") for e in events if e["type"] == "transcript"]
        assert clip in got, text
        line = [e["text"] for e in events
                if e["type"] == "transcript" and e.get("clip") == clip][0]
        assert line == lexi_session.CANNED[clip]   # exact clip transcript
    events = sess.message("help")
    assert all(e.get("clip") is None for e in events
               if e["type"] == "transcript")       # dynamic: no fake clip
    assert "confirmation" not in lexi_session.CLIP_FILES


def test_clip_and_widget_static_serving():
    for fname in CLIPS.values():
        status, body, ctype, _ = web.static_response(f"media/{fname}")
        assert status == 200 and len(body) > 100_000, fname
    status, body, ctype, _ = web.static_response("widget.js")
    assert status == 200 and b"LexiWidget" in body
    status, *_ = web.static_response("media/lexi-confirmation-prompt.mp4")
    assert status == 404


# ---- floating widget: include per app + contract ----
def test_widget_include_per_app():
    for app, rel in APPS.items():
        html = (REPO / rel).read_text(encoding="utf-8", errors="replace")
        assert html.count(f'data-lexi-app="{app}"') == 1, app
        assert '/lexi/widget.js' in html, app
        # include sits before the final </body>, outside app screens
        assert html.rindex("data-lexi-app") < html.lower().rindex("</body>")


def test_widget_contract():
    js = (REPO / "lexi/web/widget.js").read_text(encoding="utf-8")
    for needle in ("reportLocation", "client_surface_id", "/lexi-api/events",
                   "/lexi-api/surface", "canSpeak", "clampPos",
                   "lexi_widget_pos_", "pointerdown", "resize",
                   "confirmation_card", "approval_token", "pickVoice",
                   "speech_pitch", "/lexi/stage.js", "Printed mode never",
                   "ap_auth", "crm_auth", "desk_token", "ap_remote",
                   "hr_admin_token", "lexi_auth"):
        assert needle in js, needle
    assert "lexi-confirmation" not in js
    # printed mode guards speech and mic
    assert "voiceMode()" in js and js.count("getUserMedia({ audio") == 1
    # no DOM scraping for location
    assert "innerText" not in js and "textContent" in js  # writes only


def test_panel_clip_and_voice_contract():
    html = (REPO / "lexi/web/index.html").read_text(encoding="utf-8")
    stage = (REPO / "lexi/web/stage.js").read_text(encoding="utf-8")
    for fname in CLIPS.values():  # Sprint 1.6: clips live in stage.js
        assert fname in stage, fname
    assert "/lexi/stage.js" in html
    assert "lexi-confirmation" not in html and "lexi-confirmation" not in stage
    for needle in ("pickVoice", "setVoice", "setRate", "setPitch",
                   "pollEvents", "heartbeat", "canSpeak", "resolveCard",
                   "viseme rig", "one logical"):
        assert needle in html, needle
    assert html.count("<div") == html.count("</div>")
    assert 'settings.mode === "printed"' in html


# ---- deploy / installer / release coverage ----
def test_deploy_installer_release_cover_clips_and_widget():
    for rel in ("update_install.bat", "update_install_server.bat",
                "update_install_shared_dir.bat"):
        text = (REPO / rel).read_text(encoding="utf-8", errors="replace")
        assert re.search(r"robocopy.*lexi|lexi.*robocopy", text, re.I | re.S), rel
    # app shells are covered by existing copy lists / whole-folder copies
    personal = (REPO / "update_install.bat").read_text(errors="replace")
    server = (REPO / "update_install_server.bat").read_text(errors="replace")
    shared = (REPO / "update_install_shared_dir.bat").read_text(errors="replace")
    for text in (personal, server):
        for var in ("JOBS_FILES=index.html", "REMOTE_FILES=index.html",
                    "DESK_FILES=index.html"):
            assert var in text, var
        assert "robocopy" in text and "crm" in text and "estimator" in text
    assert "HR_ADMIN_FILES=index.html" in server
    assert "HR_PORTAL_FILES=index.html" in server
    assert 'call :sync "hr_admin"' in shared
    assert 'call :sync "hr_portal"' in shared
    release = (REPO / "scripts/release.py").read_text(errors="replace")
    iss = (REPO / "AI-Prowler-Setup.iss").read_text(errors="replace")
    shipped = [str(p.relative_to(REPO)).replace("\\", "/")
               for p in sorted((REPO / "lexi").rglob("*"))
               if p.is_file() and "__pycache__" not in str(p)]
    assert [s for s in shipped if s not in release] == []
    assert [s for s in shipped if s.replace("/", "\\") not in iss] == []
    guide = (REPO / "COMPLETE_USER_GUIDE.md").read_text(errors="replace")
    assert "Floating Lexi" in guide and "same one Lexi" in guide


def test_voice_settings_validation(tmp_path):
    store = _store(tmp_path)
    out = store.update("owner", "browser",
                       {"voice_name": "Microsoft Aria", "speech_pitch": 9,
                        "widget_collapsed": True})
    assert out["voice_name"] == "Microsoft Aria"
    assert out["speech_pitch"] == 2.0            # clamped
    assert out["widget_collapsed"] is True
    try:
        store.update("owner", "browser", {"voice_preset": "robot"})
        raise AssertionError("bad preset accepted")
    except ValueError:
        pass
