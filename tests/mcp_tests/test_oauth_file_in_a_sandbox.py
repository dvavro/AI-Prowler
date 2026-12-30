"""A test's own AI-Prowler never touches the owner's saved sign-ins (2026-12-28).

Claude asked for the connector's password again after every update: the browser tests start a whole AI-Prowler with a password of their own. It kept its
data in a throwaway folder (AIPROWLER_TEST_STATE_DIR), but opened the real ~/.ai-prowler/oauth_tokens.json, took it for one from before a password
change, and emptied it. The running program still had the sign-in in memory, so it only showed at the next restart. Here the "real" home is a throwaway too."""
import json
import os
import socket
import subprocess
import sys
import time
import urllib.request
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))

from oauth_store import OAuthStore, token_hash  # noqa: E402


class Log:
    def __init__(self):
        self.said = []

    def warning(self, msg, *a):
        self.said.append(msg % a)


@pytest.mark.parametrize("mode", ["personal", "server"])
def test_a_sandbox_leaves_the_real_sign_ins_alone(tmp_path, mode):
    home, state = tmp_path / "home", tmp_path / "state"
    real = home / ".ai-prowler"
    real.mkdir(parents=True)
    state.mkdir()
    for name in ("oauth_tokens.json", "oauth_tokens_server.json"):
        OAuthStore(real / name, binding=token_hash("the owner's password") if "server" not in name else "").issue("claude")
    before = {p.name: p.read_bytes() for p in real.glob("oauth_*.json")}
    (state / "config.json").write_text(json.dumps({"edition": "business" if mode == "server" else "home", "mode": mode, "test_mode": True,
                                                   "license_key": "SANDBOX"}), encoding="utf-8")
    if mode == "server":
        (state / "users.json").write_text(json.dumps({"company_id": "t", "users": {"tok-olive": {"name": "Olive", "role": "owner", "scopes": [], "status": "active"}}}),
                                          encoding="utf-8")
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    hf = os.environ.get("HF_HOME") or str(Path.home() / ".cache" / "huggingface")
    env = dict(os.environ, AIPROWLER_TEST_STATE_DIR=str(state), USERPROFILE=str(home), HOME=str(home), HF_HOME=hf, PYTHONIOENCODING="utf-8", ESTIMATOR_WEB="0")
    log = open(tmp_path / "server.log", "w", encoding="utf-8")
    p = subprocess.Popen([sys.executable, str(ROOT / "ai_prowler_mcp.py"), "--transport", "http", "--port", str(port), "--public-base", f"http://127.0.0.1:{port}",
                          "--token", "another password"], cwd=str(ROOT), env=env, stdin=subprocess.DEVNULL, stdout=log, stderr=subprocess.STDOUT)
    base, up, end = f"http://127.0.0.1:{port}", False, time.time() + 90
    try:
        while time.time() < end and p.poll() is None and not up:
            try:
                up = urllib.request.urlopen(base + "/health", timeout=3).status == 200
            except OSError:
                time.sleep(0.5)
        assert up, (tmp_path / "server.log").read_text(encoding="utf-8", errors="replace")[-1500:]
        q = urllib.request.Request(base + "/register", b'{"client_name": "Claude"}', {"Content-Type": "application/json"})
        assert urllib.request.urlopen(q, timeout=10).status == 201                     # it does save: in its own folder
    finally:
        p.kill()
        p.wait(10)
        log.close()
    assert {f.name: f.read_bytes() for f in real.glob("oauth_*.json")} == before
    assert (state / ("oauth_tokens_server.json" if mode == "server" else "oauth_tokens.json")).is_file()


def test_everybody_signed_out_is_in_the_log(tmp_path):
    """Emptying the file said nothing, so it took a day to notice why."""
    f = tmp_path / "oauth_tokens.json"
    tok = OAuthStore(f, binding="a").issue("claude")["access_token"]
    log = Log()
    assert tok in OAuthStore(f, binding="a", logger=log) and log.said == []            # a restart with the same password keeps it
    assert tok not in OAuthStore(f, binding="b", logger=log)
    assert len(log.said) == 1 and "1 sign-in" in log.said[0] and "password" in log.said[0]
    OAuthStore(f, binding="c", logger=log)                                             # nobody was signed in: nothing to say
    assert len(log.said) == 1
