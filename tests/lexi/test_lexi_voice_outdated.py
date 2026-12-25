"""An older Lexi voice program left running by an earlier AI-Prowler (found
2026-12-21 while checking the silent iPhone): it has no word timings and no
/shutdown, so the new AI-Prowler must replace it - and must never stop any
other program that happens to use the port."""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import voice_pack as vp  # noqa: E402

OLD = {"ok": True, "ready": True, "device": "cuda", "settings": {}}
# 2026-12-21b: word timings and /shutdown, but no pitch (David, 2026-12-22)
MID = {"ok": True, "ready": True, "device": "cuda", "aligner": True, "settings": {},
       "memory": {"gpu_mb": 3985, "ram_mb": 3400}}
NEW = dict(MID, pitch=True)


def test_outdated_detection():
    assert vp.is_outdated(OLD)
    assert vp.is_outdated(MID)                           # can't change her pitch: replace
    assert not vp.is_outdated(NEW)
    assert not vp.is_outdated({})                         # not running
    assert not vp.has_shutdown(OLD) and vp.has_shutdown(MID) and vp.has_shutdown(NEW)


def test_stop_asks_a_pitchless_program_to_exit_politely(monkeypatch):
    pack = vp.VoicePack()
    monkeypatch.setattr(pack, "health", lambda fresh=False: MID)
    calls = []
    monkeypatch.setattr(vp, "retire_outdated_server", lambda port: calls.append("retire") or True)
    monkeypatch.setattr(vp, "_http", lambda *a, **k: calls.append("shutdown"))
    pack.stop()
    assert calls == ["shutdown"]


def test_retire_only_stops_the_voice_program(monkeypatch):
    killed = []
    monkeypatch.setattr(vp, "_port_owner_pid", lambda port: 4242 if not killed else 0)
    monkeypatch.setattr(vp.subprocess, "run", lambda cmd, **k: killed.append(cmd))
    monkeypatch.setattr(vp.os, "kill", lambda pid, sig: killed.append(["kill", pid]))
    monkeypatch.setattr(vp, "_command_line", lambda pid: "C:/x/python.exe -u some_other_app.py")
    assert vp.retire_outdated_server(8767) is False and killed == []
    monkeypatch.setattr(vp, "_command_line",
                        lambda pid: "C:/lexi_eval/voice_venv/python.exe -u C:/x/lexi/voice/voice_server.py --port 8767")
    assert vp.retire_outdated_server(8767) is True
    assert killed and "4242" in " ".join(map(str, killed[0]))


def test_retire_nothing_listening(monkeypatch):
    monkeypatch.setattr(vp, "_port_owner_pid", lambda port: 0)
    assert vp.retire_outdated_server(8767) is False


def test_ensure_started_replaces_old_program(monkeypatch):
    pack = vp.VoicePack()
    seq = [OLD, {}]
    monkeypatch.setattr(vp, "installed", lambda cfg=None: True)
    monkeypatch.setattr(vp, "load_config", lambda: {})
    monkeypatch.setattr(pack, "health", lambda fresh=False: seq.pop(0) if seq else {})
    retired = []
    monkeypatch.setattr(vp, "retire_outdated_server", lambda port: retired.append(port) or True)
    started = []

    class P:
        def poll(self):
            return None

    monkeypatch.setattr(vp, "python_path", lambda cfg: "python.exe")
    monkeypatch.setattr(vp.subprocess, "Popen", lambda *a, **k: started.append(a) or P())
    monkeypatch.setattr(vp.atexit, "register", lambda f: None)
    assert pack.ensure_started() is True
    assert retired == [pack.port()] and started             # old one stopped, new one started


def test_ensure_started_keeps_current_program(monkeypatch):
    pack = vp.VoicePack()
    monkeypatch.setattr(vp, "installed", lambda cfg=None: True)
    monkeypatch.setattr(vp, "load_config", lambda: {})
    monkeypatch.setattr(pack, "health", lambda fresh=False: NEW)
    monkeypatch.setattr(vp, "retire_outdated_server",
                        lambda port: (_ for _ in ()).throw(AssertionError("must not retire")))
    assert pack.ensure_started() is True


def test_stop_retires_old_program_instead_of_shutdown(monkeypatch):
    pack = vp.VoicePack()
    monkeypatch.setattr(pack, "health", lambda fresh=False: OLD)
    calls = []
    monkeypatch.setattr(vp, "retire_outdated_server", lambda port: calls.append("retire") or True)
    monkeypatch.setattr(vp, "_http", lambda *a, **k: calls.append("shutdown"))
    pack.stop()
    assert calls == ["retire"]
