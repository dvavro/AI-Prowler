"""Lexi Sprint 1: session service, web/API auth (personal + server
identities), panel contract, deploy lists. ASGI-level E2E with mocked
identity — no live server, no provider spend. Browser/manual checks are
in the spec's manual script (18.12)."""
import asyncio
import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import session as lexi_session  # noqa: E402
from lexi import panel as web  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

REPO = Path(__file__).resolve().parents[2]
OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}
CREW = {"id": "crew1", "name": "Crew One", "role": "field_crew", "mode": "server"}


def _store(tmp_path):
    return SettingsStore(tmp_path / "lexi_settings.json")


# ---- session / deterministic behavior ----
def test_first_start_asks_mode_no_preselect(tmp_path):
    sess = lexi_session.create_session(OWNER, "desktop", _store(tmp_path))
    caps = sess.capabilities()
    assert caps["needs_mode_choice"] is True
    assert caps["settings"]["mode"] is None
    events = sess.message("hello")
    cards = [e["card"] for e in events if e["type"] == "card"]
    assert cards and cards[0]["type"] == "mode_choice"
    assert cards[0]["highlight"] == "both"   # highlighted, not selected


def test_setup_status_deterministic_and_no_invented_summary(tmp_path, monkeypatch):
    store = _store(tmp_path)
    store.update("owner", "desktop", {"mode": "printed"})
    sess = lexi_session.create_session(OWNER, "desktop", store)
    from lexi.setup_engine import SetupEngine
    from types import SimpleNamespace
    mods = [SimpleNamespace(id="index", title="Index", minutes=3, why="w",
                            tab="Index Docs", info_only=False,
                            detect=lambda: True),
            SimpleNamespace(id="jobs", title="Jobs app", minutes=3, why="w",
                            tab="Small Business", info_only=False,
                            detect=lambda: False)]
    class _Prog:
        picked = True
        states = {}
        def plan(self): return mods
        def state(self, m): return "done" if m.id == "index" else "not_started"
        def light(self, m): return "green" if m.id == "index" else "red"
        def counts(self): return (1, 2)
        def all_finished(self): return False
        def overall_light(self): return "yellow"
        def set_state(self, mid, state): self.states[mid] = state
    sess.setup_engine = SetupEngine(progress_loader=lambda: _Prog(),
                                    flow_path=tmp_path / "flow.json")
    from lexi import key_help
    monkeypatch.setattr(key_help, "which", lambda cfg=None: "claude")      # without an AI key that step comes first (test_lexi_no_key.py)
    events = sess.message("help me set up")
    text = " ".join(e.get("text", "") for e in events)
    assert "Jobs app" in text and "Step 2 of 2" in text
    assert any(e.get("card", {}).get("type") == "setup_step"
               for e in events if e["type"] == "card")
    # Sprint 3: summaries are real now, but this sandbox points every
    # source at a missing file, so Lexi must say she couldn't check
    # rather than invent counts (never reads David's real data here).
    from lexi.summaries import SummaryEngine
    missing = {k: str(tmp_path / f"missing_{k}")
               for k in ("jobs_db", "tickets_db", "estimator_db",
                         "hr_db")}
    sess.summary_engine = SummaryEngine(
        paths=missing,
        setup_status_fn=lambda uid: sess.setup_engine.status(uid),
        state_path=tmp_path / "briefing_state.json")
    events = sess.message("what needs me today?")
    text = " ".join(e.get("text", "") for e in events)
    assert "couldn't check" in text
    cards = [e["card"] for e in events if e.get("card")]
    assert cards and cards[0]["type"] == "summary"
    assert cards[0]["partial"] is True


def test_no_key_deterministic_behavior(tmp_path, monkeypatch):
    store = _store(tmp_path)
    store.update("owner", "browser", {"mode": "printed"})
    monkeypatch.setattr(lexi_session, "provider_status", lambda: {
        "claude": False, "grok": False, "muse": False, "selected": "claude",
        "ready": False, "note": "Deterministic setup help works without a key."})
    sess = lexi_session.create_session(OWNER, "browser", store)
    text = " ".join(e.get("text", "") for e in sess.message("tell me a story"))
    assert "no AI key is saved yet" in text


def test_lexi_off_still_answers_honestly(tmp_path):
    store = _store(tmp_path)
    store.update("owner", "browser", {"mode": "printed", "enabled": False})
    sess = lexi_session.create_session(OWNER, "browser", store)
    text = " ".join(e.get("text", "") for e in sess.message("hi"))
    assert "switched off" in text and "Claude/Grok/Muse" in text


# ---- web/API auth: personal + server identities ----
def test_api_requires_identity():
    for path in ("/lexi-api/session", "/lexi-api/message",
                 "/lexi-api/settings", "/lexi-api/transcribe", "/lexi-api/audit"):
        status, obj = web.api_response(path, "POST", b"{}", None)
        assert status == 401 and obj["ok"] is False, path


def test_api_session_message_settings_flow(tmp_path):
    store = _store(tmp_path)
    status, obj = web.api_response(
        "/lexi-api/session", "POST", b'{"device_class":"phone"}', CREW, store=store)
    assert status == 200 and obj["user"]["role"] == "field_crew"
    assert obj["mode_of_install"] == "server"
    status, obj = web.api_response(
        "/lexi-api/settings", "POST",
        json.dumps({"device_class": "phone", "patch": {"mode": "printed"}}).encode(),
        CREW, store=store)
    assert status == 200 and obj["settings"]["mode"] == "printed"
    # another user's session id cannot be used
    status, obj = web.api_response(
        "/lexi-api/message", "POST",
        json.dumps({"session_id": "bogus", "text": "hi"}).encode(), CREW, store=store)
    assert status == 409


def test_static_shell_and_allowlist():
    status, body, ctype, _ = web.static_response("index.html")
    assert status == 200 and b"Lexi" in body
    status, body, ctype, extra = web.static_response("sw.js")
    assert status == 200 and b"const CACHE = 'lexi-" in body
    assert ("service-worker-allowed", "/lexi/") in extra
    for rel in ("../policy.py", "policy_data.json", "panel.py", "..%2fsecret"):
        status, *_ = web.static_response(rel)
        assert status == 404, rel
    manifest = json.loads((REPO / "lexi/web/manifest.json").read_text())
    assert manifest["start_url"] == "/lexi/" and manifest["display"] == "standalone"
    for icon in manifest["icons"]:
        assert (REPO / "lexi/web" / Path(icon["src"]).name).is_file()


def test_asgi_personal_and_server_dispatch(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "SettingsStore", lambda: _store(tmp_path))

    async def call(path, identity, body=b"{}"):
        sent = []
        scope = {"type": "http", "path": path, "method": "POST", "headers": []}
        messages = [{"type": "http.request", "body": body, "more_body": False}]

        async def receive():
            return messages.pop(0)

        async def send(msg):
            sent.append(msg)
        await web.asgi(scope, receive, send, identity)
        return sent[0]["status"], sent[1]["body"]

    status, _ = asyncio.run(call("/lexi-api/session", None))
    assert status == 401                       # unauthenticated rejected
    status, body = asyncio.run(call("/lexi-api/session", OWNER))
    assert status == 200 and json.loads(body)["mode_of_install"] == "personal"
    status, body = asyncio.run(call("/lexi-api/session", CREW))
    assert status == 200 and json.loads(body)["mode_of_install"] == "server"


# ---- panel contract (printed-mode honesty etc.) ----
def test_panel_contract():
    html = (REPO / "lexi/web/index.html").read_text(encoding="utf-8")
    for needle in ('id="transcript"', 'id="caption"', 'id="talkBtn"',
                   'id="micIndicator"', 'data-mode="printed"',
                   'data-mode="voice"', 'data-mode="both"',
                   "Text + Voice", "push-to-talk", "Add to Home Screen",
                   "/lexi/manifest.json", "serviceWorker"):
        assert needle in html, needle
    # printed mode never speaks / never records: guards present in both paths
    assert 'settings.mode === "printed"' in html
    assert html.count("getUserMedia({audio") == 1     # only inside toggleTalk
    assert "Microphone is ON" in html
    # no silent preselect: mode buttons start unpressed in markup
    for line in html.splitlines():
        if 'modeBtn' in line and '<button' in line:
            assert 'aria-pressed' not in line
    # div balance
    assert html.count("<div") == html.count("</div>")
    assert html.count("<section") == html.count("</section>")


def test_home_card_and_routing_hooks_present():
    gui = (REPO / "rag_gui.py").read_text(encoding="utf-8", errors="replace")
    assert "build_lexi_card" in gui
    mcp = (REPO / "ai_prowler_mcp.py").read_text(encoding="utf-8", errors="replace")
    assert mcp.count("_lexi_dispatch") >= 3    # helper + both routers
    assert '"/lexi-login"' in mcp


def test_deploy_lists_cover_lexi():
    for rel in ("update_install.bat", "update_install_server.bat",
                "update_install_shared_dir.bat"):
        text = (REPO / rel).read_text(encoding="utf-8", errors="replace")
        assert "lexi" in text.lower(), rel
    release = (REPO / "scripts/release.py").read_text(encoding="utf-8", errors="replace")
    iss = (REPO / "AI-Prowler-Setup.iss").read_text(encoding="utf-8", errors="replace")
    for name in ("lexi/policy.py", "lexi/web/index.html", "lexi/policy_data.json"):
        assert name in release, name
    for name in (r"lexi\policy.py", r"lexi\web\index.html", r"lexi\policy_data.json"):
        assert name in iss, name
    # every shipped lexi file is listed in release.py
    shipped = []
    for p in sorted((REPO / "lexi").rglob("*")):
        if p.is_file() and "__pycache__" not in str(p):
            shipped.append(str(p.relative_to(REPO)).replace("\\", "/"))
    missing = [s for s in shipped if s not in release]
    assert missing == [], missing
