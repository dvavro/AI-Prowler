"""Lexi Sprint 6: hardening/release. Mocked/sandbox only."""
import asyncio
import hashlib
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import panel as web  # noqa: E402
from lexi import policy  # noqa: E402
from lexi import session as lexi_session  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
OWNER = {"id": "owner6", "name": "Owner", "role": "owner",
         "mode": "personal"}


def _store(tmp_path):
    return SettingsStore(tmp_path / "lexi_settings.json")


def test_no_unclassified_tools_and_sensitive_classification():
    assert policy.validate_registry() == []
    by = policy.tools_by_name()
    assert not [t for t in by.values()
                if t["voice_class"] == "unclassified"]
    # sends/deletes tap-required; credential/settings never through Lexi
    for name in ("send_sms", "send_whatsapp", "delete_sms_consent",
                 "hr_send_notification", "hr_initiate_termination"):
        assert by[name]["effect"] == "destructive", name
        assert by[name]["confirmation"] == "tap_required", name
        assert by[name]["hints"]["read_only"] is False, name
    for name in ("twilio_setup", "hr_set_backup_settings"):
        assert by[name]["lexi_offered"] == {"printed": False,
                                            "voice": False}, name
    # outsider inbox/thread text fenced, screen-only, not spoken
    for name in ("check_sms_inbox", "get_sms_thread",
                 "check_whatsapp_replies"):
        assert by[name]["outsider_text"] and \
            by[name]["fencing"] == "fence_outsider_text", name
        assert by[name]["lexi_offered"]["voice"] is False, name
        assert by[name]["do_not_speak_by_default"] is True, name
    # HR employee records never spoken, manager+
    assert by["hr_get_employee"]["do_not_speak_by_default"] is True
    assert by["hr_get_employee"]["role_min"] == "manager"
    # by voice too since 2026-12-25, but shown on the screen, never read out
    assert policy.is_offered("hr_get_employee", mode="voice", role="owner", phase=4)
    assert "hr_get_employee" in policy.SCREEN_ONLY
    assert not policy.is_offered("send_sms", mode="voice",
                                 role="staff", phase=4)
    assert policy.is_offered("send_sms", mode="voice",
                             role="manager", phase=4)


def test_off_switch_gates_action_apis_and_propagates(tmp_path):
    store = _store(tmp_path)
    lexi_session.reset_sessions_for_tests()
    web.reset_rate_limits_for_tests()
    store.update("owner6", "desktop", {"enabled": False})
    # Home-card off (desktop) reaches browser/phone settings too
    assert store.get("owner6", "browser")["enabled"] is False
    assert store.get("owner6", "phone")["enabled"] is False
    for path in ("/lexi-api/message", "/lexi-api/setup",
                 "/lexi-api/summary", "/lexi-api/action",
                 "/lexi-api/task", "/lexi-api/approve",
                 "/lexi-api/decline", "/lexi-api/transcribe"):
        status, obj = web.api_response(
            path, "POST", b'{"text":"hi","device_class":"browser"}',
            OWNER, store=store)
        assert status == 403 and obj["error"] == "lexi_off", path
    # settings/session stay reachable so Lexi can be turned back on
    status, obj = web.api_response(
        "/lexi-api/settings", "POST",
        json.dumps({"device_class": "browser",
                    "patch": {"enabled": True}}).encode(),
        OWNER, store=store)
    assert status == 200 and obj["settings"]["enabled"] is True
    assert store.get("owner6", "desktop")["enabled"] is True


def test_rate_limit_and_message_cap(tmp_path):
    store = _store(tmp_path)
    lexi_session.reset_sessions_for_tests()
    web.reset_rate_limits_for_tests()
    now = 1_000_000.0
    for _ in range(web._RATE_LIMITS["/lexi-api/message"]):
        assert web._rate_ok("u", "/lexi-api/message", now=now)
    assert not web._rate_ok("u", "/lexi-api/message", now=now)
    assert web._rate_ok("u", "/lexi-api/message",
                        now=now + web._RATE_WINDOW_SEC + 1)
    assert web._rate_ok("u", "/lexi-api/events", now=now)  # polling exempt
    web.reset_rate_limits_for_tests()
    status, obj = web.api_response(
        "/lexi-api/message", "POST",
        json.dumps({"text": "x" * (web.MAX_MESSAGE_CHARS + 1)}).encode(),
        OWNER, store=store)
    assert status == 413 and obj["error"] == "message_too_long"


def test_unauthenticated_every_api_route(tmp_path):
    store = _store(tmp_path)
    for path in ("/lexi-api/session", "/lexi-api/status",
                 "/lexi-api/surface", "/lexi-api/events",
                 "/lexi-api/settings", "/lexi-api/message",
                 "/lexi-api/setup", "/lexi-api/summary",
                 "/lexi-api/action", "/lexi-api/task",
                 "/lexi-api/approve", "/lexi-api/decline",
                 "/lexi-api/end", "/lexi-api/transcribe",
                 "/lexi-api/audit"):
        status, obj = web.api_response(path, "POST", b"{}", None,
                                       store=store)
        assert status == 401, path


def test_security_headers_and_plain_500():
    sent = []

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    async def send(msg):
        sent.append(msg)

    asyncio.run(web.asgi({"path": "/lexi/", "method": "GET",
                          "headers": [], "query_string": b""},
                         receive, send, None))
    headers = {k.decode(): v.decode()
               for k, v in sent[0]["headers"]}
    assert headers["x-content-type-options"] == "nosniff"
    assert headers["x-frame-options"] == "DENY"
    assert headers["referrer-policy"] == "no-referrer"
    assert "frame-ancestors 'none'" in headers["content-security-policy"]
    assert "microphone=(self)" in headers["permissions-policy"]
    # forced internal error -> plain 500, no exception text
    sent.clear()
    orig = web.api_response

    def boom(*a, **k):
        raise RuntimeError("secret-detail-xyz")

    web.api_response = boom
    try:
        asyncio.run(web.asgi({"path": "/lexi-api/message",
                              "method": "POST", "headers": [],
                              "query_string": b""},
                             receive, send, OWNER))
    finally:
        web.api_response = orig
    assert sent[0]["status"] == 500
    assert b"secret-detail-xyz" not in sent[1]["body"]
    assert b"Nothing was" in sent[1]["body"]


def test_media_manifest_hashes_current():
    man = json.loads((REPO / "lexi" / "media_manifest.json")
                     .read_text(encoding="utf-8"))
    for clip in man["clips"]:
        if clip.get("shippable") and clip.get("shipped_file"):
            p = REPO / "lexi" / "web" / clip["shipped_file"]
            assert p.is_file(), clip["id"]
            assert clip["shipped_bytes"] == p.stat().st_size, clip["id"]
            assert clip["shipped_sha256"] == hashlib.sha256(
                p.read_bytes()).hexdigest(), clip["id"]
        if not clip.get("shippable"):
            assert "confirmation" in clip["id"]
    for entry in man["rig_assets"].values():
        p = REPO / "lexi" / entry["file"] if entry["file"].startswith(
            "web/") else REPO / "lexi" / "web" / entry["file"]
        assert entry["bytes"] == p.stat().st_size, entry["file"]
        assert entry["sha256"] == hashlib.sha256(
            p.read_bytes()).hexdigest(), entry["file"]
    total = sum(p.stat().st_size for p in
                (REPO / "lexi" / "web" / "media").iterdir())
    assert man["shipped_library_total_bytes"] == total


def test_installer_release_deploy_cover_every_lexi_file():
    actual = [str(p.relative_to(REPO)).replace("\\", "/")
              for p in (REPO / "lexi").rglob("*")
              if p.is_file() and "__pycache__" not in p.parts]
    iss = (REPO / "AI-Prowler-Setup.iss").read_text(
        encoding="utf-8", errors="replace").replace("\\", "/")
    rel = (REPO / "scripts" / "release.py").read_text(
        encoding="utf-8", errors="replace")
    for f in actual:
        assert f in iss, f"installer missing {f}"
        assert f in rel, f"release missing {f}"
    for bat in ("update_install.bat", "update_install_shared_dir.bat",
                "update_install_server.bat"):
        text = (REPO / bat).read_text(encoding="utf-8",
                                      errors="replace").lower()
        assert "lexi" in text and "robocopy" in text, bat


def test_accessibility_and_off_widget_markers():
    index = (REPO / "lexi" / "web" / "index.html").read_text(
        encoding="utf-8")
    widget = (REPO / "lexi" / "web" / "widget.js").read_text(
        encoding="utf-8")
    for text in (index, widget):
        assert ":focus-visible" in text
        assert "aria-live" in text
        assert "prefers-reduced-motion" in text or \
            "reduced_motion" in text
    assert "min-height:44px" in widget
    assert "min-height:40px" not in widget
    assert "s.enabled === false" in widget  # bubble hides when off


def test_guide_phases_troubleshooting_privacy():
    guide = (REPO / "COMPLETE_USER_GUIDE.md").read_text(
        encoding="utf-8", errors="replace")
    section = guide[guide.index("## Lexi"):]
    for phrase in ("help me set up", "what's pending",
                   "exact confirmation card", "open job 42",
                   "Troubleshooting", "Privacy", "switched off",
                   "bare \"yes\""):
        assert phrase.lower() in section.lower(), phrase
    assert "arrives in a later phase" not in section
