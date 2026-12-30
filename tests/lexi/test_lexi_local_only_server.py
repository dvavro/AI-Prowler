"""The real program, started the way the AI-Prowler window starts it for someone with no token, no subscription and no internet
(2026-12-25). Everything is in a temporary home folder; the internet is cut off by a dead proxy."""
import http.client
import json
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
pytestmark = pytest.mark.skipif(not (ROOT / "ai_prowler_mcp.py").is_file(), reason="needs the whole program")


def _start(home, port, *more):
    env = {k: v for k, v in os.environ.items() if not k.startswith(("LEXI_", "AIPROWLER"))}
    dead = "http://127.0.0.1:9"
    env.update(USERPROFILE=str(home), HOME=str(home), HTTP_PROXY=dead, HTTPS_PROXY=dead, ALL_PROXY=dead, NO_PROXY="127.0.0.1,localhost",
               PYTHONIOENCODING="utf-8", LEXI_VOICE_PACK_CONFIG=str(home / "none.json"), LEXI_FACE_PACK_CONFIG=str(home / "none2.json"),
               ESTIMATOR_WEB="0")
    log = open(home / "server.log", "w", encoding="utf-8")
    return subprocess.Popen([sys.executable, "-u", str(ROOT / "ai_prowler_mcp.py"), "--transport", "http", "--port", str(port), "--local-only", *more],
                            cwd=home, env=env, stdin=subprocess.PIPE, stdout=log, stderr=subprocess.STDOUT)


def _home(tmp_path, **cfg):
    home = tmp_path / "home"
    (home / ".ai-prowler").mkdir(parents=True)
    (home / ".ai-prowler" / "config.json").write_text(json.dumps({"edition": "home", "mode": "personal", **cfg}))
    return home


@pytest.fixture()
def port():
    import socket
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def call(port, path, body=None, method=None, **headers):
    c = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        c.request(method or ("POST" if body is not None else "GET"), path, json.dumps(body) if body is not None else None,
                  {"Content-Type": "application/json", **{k.replace("_", "-"): v for k, v in headers.items()}})
        r = c.getresponse()
        return r.status, r.read()
    finally:
        c.close()


def test_lexi_without_token_subscription_or_internet(tmp_path, port, monkeypatch):
    # an ended subscription blocks the phones' server; it must not take Lexi off the PC
    home = _home(tmp_path, license_key="ENDED-KEY")
    keep = home / ".ai-prowler" / "oauth_tokens.json"
    keep.write_text('{"mine": "stays"}')
    p = _start(home, port)
    try:
        end, up = time.time() + 120, False
        while time.time() < end and p.poll() is None and not up:
            try:
                up = json.loads(call(port, "/lexi-local")[1]).get("lexi_local") == 1
            except (OSError, ValueError):
                time.sleep(0.5)
        assert up, (home / "server.log").read_text(encoding="utf-8", errors="replace")[-3000:]
        assert call(port, "/lexi/")[0] == 200
        # a code from the window, once; then she answers
        monkeypatch.setenv("LEXI_LOCAL_CODES", str(home / ".ai-prowler" / "lexi_local.json"))
        from lexi import local_sign_in
        code = local_sign_in.make_code()
        st, b = call(port, "/lexi-local", {"code": code})
        key = json.loads(b)["key"]
        assert st == 200 and call(port, "/lexi-local", {"code": code})[0] == 401
        me = {"Authorization": "Bearer " + key}
        st, b = call(port, "/lexi-api/session", {"device_class": "browser"}, **me)
        assert st == 200 and json.loads(b)["user"]["role"] == "owner"
        call(port, "/lexi-api/settings", {"device_class": "browser", "patch": {"mode": "printed"}}, **me)
        st, b = call(port, "/lexi-api/message", {"device_class": "browser", "text": "What do I do next?",
                                                 "location": {"app": "desktop_gui", "screen": "settings"}}, **me)
        assert st == 200 and json.loads(b)["events"]
        # and nothing else gets in
        assert call(port, "/lexi-api/session", {})[0] == 401
        assert call(port, "/pwa-api", {"tool": "read_job_spreadsheet"}, **me)[0] == 401          # her key opens her, nothing more
        for path in ("/lexi/", "/lexi-local", "/jobs/", "/health", "/mcp", "/pwa-token"):
            assert call(port, path, CF_Connecting_IP="1.2.3.4")[0] == 403, path                 # through a tunnel
            assert call(port, path, Host="evil.example")[0] == 403, path
        assert call(port, "/lexi-api/session", {}, X_Forwarded_For="1.2.3.4", **me)[0] == 403
        # the window closes: she ends by herself, and the phones' and Claude's sign-ins are as they were
        p.stdin.close()
        assert p.wait(20) == 0
        assert keep.read_text() == '{"mine": "stays"}'
    finally:
        if p.poll() is None:
            p.kill()


def test_a_company_server_has_no_way_in_without_signing_in(tmp_path, port):
    home = _home(tmp_path, edition="business", mode="server")
    p = _start(home, port)
    try:
        assert p.wait(120) == 2
    finally:
        if p.poll() is None:
            p.kill()
