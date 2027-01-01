"""Download Qwen4 with a button, and start and stop it (open_model_setup.py, 2026-12-31).

The owner: "where are the download buttons to download and install qwen/ ollama".
Nothing real is downloaded or started: small made-up files come from a pretend site on this PC, and a small Python program plays Qwen4.
Run: run_tests.bat tests\\unit\\test_open_model_setup.py
"""
import hashlib
import io
import json
import os
import sys
import threading
import time
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import desk_agent_providers as prov  # noqa: E402
import open_model as om  # noqa: E402
import open_model_setup as oms  # noqa: E402

pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows only")
GOOD = {"name": "RTX 5070 Ti", "mb": 12227, "driver": 577}            # a good PC, and too slow for Qwen4 since 2027-01-01
STRONG = {"name": "RTX 5090", "mb": 32607, "driver": 577}
PRETEND = '''
import json, sys, time
from http.server import BaseHTTPRequestHandler, HTTPServer
port, how, slow = int(sys.argv[1]), sys.argv[2], float(sys.argv[3])
if how == "dies":
    print("error: unknown argument --moe-cache-fit", flush=True); sys.exit(1)
up = time.time() + slow
class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def out(self, code, o):
        b = json.dumps(o).encode(); self.send_response(code); self.send_header("Content-Length", str(len(b))); self.end_headers(); self.wfile.write(b)
    def do_GET(self):
        if time.time() < up: return self.out(503, {"error": "Loading model"})
        self.out(200, {"data": [{"id": "Qwen4-35B-A3B"}]} if self.path == "/v1/models" else {"default_generation_settings": {"n_ctx": 32768}})
    def do_POST(self):
        q = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
        m = {"role": "assistant", "content": None, "tool_calls": [{"id": "1", "function": {"name": "get_ticket", "arguments": json.dumps({"ticket_id": "T-0042"})}}]} \\
            if q.get("tools") else {"role": "assistant", "content": json.dumps({"actions": [{"action": "note", "body": "hi"}], "summary": "ok"})}
        self.out(200, {"choices": [{"message": m, "finish_reason": "stop"}], "usage": {"prompt_tokens": 9, "completion_tokens": 9}})
HTTPServer(("127.0.0.1", port), H).serve_forever()
'''


class Site:
    """The pretend download site. cut: how many answers stop halfway."""

    def __init__(self, files):
        self.files, self.cut, self.asked, self.slow = files, 0, [], 0
        me = self

        class H(BaseHTTPRequestHandler):
            def log_message(self, *a): pass

            def do_GET(self):
                name = self.path.strip("/")
                me.asked.append((name, self.headers.get("Range")))
                b, rng = me.files[name], self.headers.get("Range")
                at = int(rng[6:-1]) if rng else 0
                self.send_response(206 if rng else 200)
                self.send_header("Content-Length", str(len(b) - at))
                self.end_headers()
                b = b[at:]
                if me.cut:
                    me.cut -= 1
                    self.wfile.write(b[:len(b) // 2]); self.wfile.flush(); self.connection.close()
                    return
                for i in range(0, len(b), 1 << 20):
                    time.sleep(me.slow)
                    try:
                        self.wfile.write(b[i:i + (1 << 20)])
                    except OSError:
                        return
        self.http = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.url = f"http://127.0.0.1:{self.http.server_port}/"
        threading.Thread(target=self.http.serve_forever, daemon=True).start()


def zipped(names):
    b = io.BytesIO()
    with zipfile.ZipFile(b, "w") as z:
        for n, t in names.items():
            z.writestr(n, t)
    return b.getvalue()


@pytest.fixture
def pc(tmp_path, monkeypatch):
    monkeypatch.setenv("AIPROWLER_OPEN_MODEL_DIR", str(tmp_path / "om"))
    monkeypatch.setattr(prov, "AGENT_KEY_DIR", tmp_path / "k")
    monkeypatch.setattr(oms, "card", lambda: dict(GOOD))
    monkeypatch.setattr(oms, "_seen", {"mb": 0})
    from lexi import face_pack, voice_pack
    monkeypatch.setattr(face_pack.PACK, "stop", lambda: None)            # never this PC's own Live Lexi
    monkeypatch.setattr(voice_pack.PACK, "stop", lambda: None)           # nor her voice
    files = {"llama.zip": zipped({"llama-server.exe": "x", "ggml.dll": "y"}), "cudart.zip": zipped({"cudart64_12.dll": "z"}),
             "q-00001-of-00002.gguf": os.urandom(3 << 20), "q-00002-of-00002.gguf": os.urandom(1000)}
    site = Site(files)
    row = {n: (site.url, len(b), hashlib.sha256(b).hexdigest()) for n, b in files.items()}
    monkeypatch.setattr(oms, "PROGRAMS", {"12.4": {n: row[n] for n in ("llama.zip", "cudart.zip")}, "13.5": {}})
    monkeypatch.setattr(oms, "MODEL_FILES", {n: row[n] for n in row if n.endswith("gguf")})
    real = oms.fetch
    monkeypatch.setattr(oms, "fetch", lambda *a, **k: real(*a, **{"wait": 0.1, "tries": 3, **k}))
    om._looked.clear()
    yield site
    site.http.shutdown(); site.http.server_close()
    om._looked.clear()


@pytest.fixture
def qwen(pc, tmp_path, monkeypatch):
    """Installed, with a small Python program in place of llama-server."""
    assert oms.install() == "done"
    me, prog = Path(oms._exe_of(os.getpid())), tmp_path / "pretend.py"
    prog.write_text(PRETEND, encoding="utf-8")
    how = {"fast": "ok", "plain": "ok", "slow": 0, "starts": []}
    monkeypatch.setattr(oms, "exe", lambda: me)

    launch = oms._launch
    monkeypatch.setattr(oms, "_launch", lambda plain: (how["starts"].append(plain), launch(plain)))

    def command(port, plain=False):
        return [str(me), str(prog), str(port), how["plain" if plain else "fast"], str(how["slow"])]
    monkeypatch.setattr(oms, "command", command)
    monkeypatch.setattr(oms, "remove", lambda: (True, "gone"))           # exe() is the real Python here
    yield how
    oms.stop()


def until(what, sec=20):
    end = time.time() + sec
    while time.time() < end:
        got = what()
        if got:
            return got
        time.sleep(0.1)
    raise AssertionError("it never happened")


# ---------------------------------------------------------------- which PC, which version

def test_an_older_driver_gets_the_version_it_can_run():  # OS-01 (this PC's 577 can't run 13.5)
    assert oms.program_for(GOOD) == "12.4" and oms.program_for({"driver": 580}) == "13.5" and oms.program_for({}) == "12.4"


@pytest.mark.parametrize("gpu,ram,free,says", [
    (STRONG, 63.7, 600, ""), ({}, 63.7, 600, "NVIDIA"), (GOOD, 63.7, 600, "this one has 12 GB"), ({**STRONG, "mb": 24564}, 63.7, 600, "32 GB"),
    (STRONG, 31.4, 600, "64 GB of memory"), (STRONG, 47.4, 600, "64 GB of memory"), (STRONG, 63.7, 20, "disk"), (STRONG, 61.0, -1, ""), (STRONG, 0, 600, ""),
    ({**STRONG, "mb": 97887}, 127.5, 600, ""), ({**STRONG, "driver": 550}, 63.7, 600, "too old"), ({**STRONG, "driver": 551}, 63.7, 600, "")])
def test_a_pc_that_cant_is_told_why(gpu, ram, free, says):  # OS-02
    ok, why = oms.judge(gpu, ram, free)
    assert ok is (not says) and says in why


def test_a_pc_that_can_is_told_what_it_has():  # OS-25
    assert oms.judge(STRONG, 63.7, 620)[1] == "This PC can run Qwen4: 32 GB graphics card, 64 GB memory, 620 GB free."
    assert "memory" not in oms.judge(STRONG, 0, 620)[1]


def test_everything_has_to_fit_on_the_card():  # OS-35 (the owner, 2027-01-01: "unless they have a super computer with lots of Vram")
    work = oms.MODEL_FILES["Qwen4-35B-A3B-UD-IQ4_XS-00001-of-00002.gguf"][1] / 2 ** 20
    assert work + 1500 + oms.MARGIN_MB + oms.VOICE_MB + oms.FACE_MB < oms.MIN_CARD_MB < STRONG["mb"] and oms.MIN_CARD_MB > 24564


def test_testing_on_a_smaller_pc(pc, monkeypatch):  # OS-36
    from lexi import face_pack
    monkeypatch.setattr(face_pack, "ram_gb", lambda: 31.4)
    monkeypatch.setattr(oms.shutil, "disk_usage", lambda p: type("D", (), {"free": 600 * 10 ** 9})())
    assert not oms.check_pc()[0] and not oms.strong_enough()[0] and not oms.start_download()[0]
    assert "API key instead" in oms.strong_enough()[1]
    om.save(anyway=True)
    assert oms.check_pc() == (True, "You can try Qwen4 on this PC, but it will be slow: 12 GB graphics card, 32 GB memory, 600 GB free.") and oms.strong_enough()[0]
    monkeypatch.setattr(oms.subprocess, "Popen", lambda *a, **k: type("P", (), {"pid": 1, "wait": lambda s: 0})())
    assert oms.start_download()[0]                                                       # it can be downloaded then
    for gpu, ram in (({**GOOD, "mb": 6144}, 31), (GOOD, 15)):
        assert "not even to try it" in oms.judge(gpu, ram, 600, True)[1] and not oms.judge(gpu, ram, 600, True)[0]
    assert not oms.judge({}, 31, 600, True)[0] and "be slow" not in oms.judge(STRONG, 63.7, 600, True)[1]


def test_the_real_list_is_complete():  # OS-03
    for v, files in oms.PROGRAMS.items():
        assert len(files) == 2 and all(v in n and oms.BUILD in u for n, (u, _s, _h) in files.items())
    everything = [*oms.PROGRAMS["12.4"].values(), *oms.PROGRAMS["13.5"].values(), *oms.MODEL_FILES.values()]
    assert all(u.startswith("https://") and len(h) == 64 and s > 10 ** 8 for u, s, h in everything)
    gb = sum(s for _u, s, _h in [*oms.PROGRAMS["12.4"].values(), *oms.MODEL_FILES.values()]) / 1e9
    assert gb <= oms.DOWNLOAD_GB < oms.FREE_GB


# ---------------------------------------------------------------- the download

def test_it_downloads_and_installs(pc):  # OS-04
    assert oms.install() == "done" and oms.installed()
    p = oms.progress()
    assert p["state"] == "done" and p["percent"] == 100
    assert sorted(f.name for f in oms.exe().parent.iterdir()) == ["cudart64_12.dll", "ggml.dll", "llama-server.exe"]
    assert not (oms.root() / "zips").exists() and oms.start_download()[0] is False


def test_a_broken_line_goes_on_where_it_was(pc):  # OS-05
    pc.cut = 2
    assert oms.install() == "done" and oms.installed()
    assert any(r and r != "bytes=0-" for _n, r in pc.asked)


def test_a_changed_file_is_never_kept(pc):  # OS-06
    pc.files["llama.zip"] = b"\0" * len(pc.files["llama.zip"])
    assert oms.install() == "failed" and not oms.installed() and not oms.exe().exists()
    assert "isn't the expected one" in oms.progress()["message"] and not list(oms.root().rglob("llama.zip*"))


def test_pause_and_go_on(pc):  # OS-07
    pc.slow = 0.4
    end = []
    t = threading.Thread(target=lambda: end.append(oms.install()))
    t.start()
    until(lambda: list(oms.root().rglob("*00001*.part")))
    oms.pause_download(); t.join(15)
    assert end == ["paused"] and oms.progress()["state"] == "paused" and not oms.installed()
    pc.slow, before = 0, len(pc.asked)
    assert oms.install() == "done" and "llama.zip" not in [n for n, _r in pc.asked[before:]]        # what was there stays


def test_an_interrupted_download_isnt_called_running(pc):  # OS-08
    oms._write(oms._progress_path(), {"state": "working", "pid": 4, "time": time.time() - 60})
    assert oms.progress()["state"] == "paused"


def test_nothing_is_written_outside_its_folder(tmp_path):  # OS-09
    z = tmp_path / "a.zip"
    z.write_bytes(zipped({"llama-server.exe": "x", "../../evil.dll": "e", "C:\\evil2.dll": "e"}))
    oms.unpack([z], tmp_path / "in" / "llama.cpp")
    assert not list(tmp_path.glob("evil*")) and not list((tmp_path / "in").glob("evil*"))


def test_the_download_runs_beside_the_window(pc):  # OS-10: its own process, really started, with nothing to fetch
    (oms.root()).mkdir(parents=True)
    oms.pause_download()
    r = oms.subprocess.run([sys.executable, str(ROOT / "open_model_setup.py"), "--nothing"], capture_output=True, timeout=60)
    assert r.returncode == 0 and not r.stderr


def test_remove_takes_only_what_it_made(pc):  # OS-11
    assert oms.install() == "done"
    (oms.root() / "mine.txt").write_text("keep")
    assert oms.remove()[0] and [f.name for f in oms.root().iterdir()] == ["mine.txt"]


# ---------------------------------------------------------------- starting and stopping

def test_it_answers_only_this_pc():  # OS-12
    c = oms.command(8080)
    assert c[c.index("--host") + 1] == "127.0.0.1" and c[c.index("--cors-origins") + 1] == "localhost" and "--no-ui" in c and "--offline" in c
    assert c[c.index("--reasoning") + 1] == "off"                                         # a question can ask for it (test_open_model.py)
    assert c[c.index("--cache-ram") + 1] == "1024"                                        # the default keeps 8 GB
    assert "--moe-cache-fit" in c and "--moe-cache-fit" not in oms.command(8080, plain=True)


def test_it_keeps_what_it_has_read():  # OS-27 (2026-12-31: "Lexi is very slow": it read 8,000 tokens again for every question)
    c = oms.command(8080)
    assert int(c[c.index("--checkpoint-min-step") + 1]) <= 512 and "--checkpoint-min-step" not in oms.command(8080, plain=True)


@pytest.mark.parametrize("mb,voice,face,free", [(12227, True, True, 4724), (12227, False, True, 1024), (12227, "cpu", True, 1024), (24564, True, True, 8424), (24564, True, False, 4724),
                                                (8188, True, True, 1024)])
def test_it_leaves_room_for_lexi_on_the_card(monkeypatch, mb, voice, face, free):  # OS-28 (her voice ran out of memory beside it)
    from lexi import face_pack, voice_pack
    monkeypatch.setattr(oms, "card", lambda: {"mb": mb})
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: bool(voice))
    monkeypatch.setattr(voice_pack, "_server_args", lambda: ["--device", "cpu"] if voice == "cpu" else [])
    monkeypatch.setattr(face_pack, "installed", lambda cfg=None: face)
    monkeypatch.setattr(face_pack, "enabled", lambda cfg=None: True)
    assert oms.leave_free() == free
    c = oms.command(8080)
    assert c[c.index("--fit-target") + 1] == str(free)


def test_a_moment_without_an_answer_isnt_another_card(monkeypatch):  # OS-29
    monkeypatch.setattr(oms, "_seen", {"mb": 0})
    monkeypatch.setattr(oms, "card", lambda: {"mb": 12227})
    before = oms.command(8080)
    monkeypatch.setattr(oms, "card", lambda: {})
    assert oms.command(8080) == before


def test_after_an_update_it_starts_again_with_the_new_settings(qwen, monkeypatch):  # OS-30 (it went on with the morning's settings)
    oms.ensure()
    until(lambda: oms.ensure()[0] == "ready")
    old = oms.running()["pid"]
    qwen["slow"] = 0.2                                                                     # an update: the same program, started otherwise
    monkeypatch.setattr(oms, "_busy", lambda port: True)
    assert oms.ensure()[0] == "ready" and oms.running()["pid"] == old                      # never in the middle of an answer
    monkeypatch.setattr(oms, "_busy", lambda port: False)
    assert oms.ensure()[0] == "starting" and not oms._ours(old)
    until(lambda: oms.ensure()[0] == "ready")
    new = oms.running()["pid"]
    assert new != old and oms.ensure()[0] == "ready" and oms.running()["pid"] == new       # once


def test_one_from_before_this_is_started_again(qwen):  # OS-31
    oms.ensure()
    until(lambda: oms.ensure()[0] == "ready")
    d = oms._json(oms.root() / "server.json")
    d.pop("args")
    oms._write(oms.root() / "server.json", d)
    assert oms.ensure()[0] == "starting" and not oms._ours(d["pid"])


def test_a_card_that_doesnt_answer_restarts_nothing(qwen, monkeypatch):  # OS-33 (AI-Prowler just opened, and nothing about the card is known yet)
    oms.ensure()
    until(lambda: oms.ensure()[0] == "ready")
    pid = oms.running()["pid"]
    oms._write(oms.root() / "server.json", {**oms._json(oms.root() / "server.json"), "args": ["--other"]})
    monkeypatch.setattr(oms, "card", lambda: {})
    monkeypatch.setattr(oms, "_seen", {"mb": 0})
    assert oms.ensure()[0] == "ready" and oms.running()["pid"] == pid
    monkeypatch.setattr(oms, "card", lambda: dict(GOOD))
    assert oms.ensure()[0] == "starting" and not oms._ours(pid)


def test_live_lexi_leaves_the_card_when_it_starts(qwen, monkeypatch):  # OS-32 (the owner's choice: still photo with Qwen4)
    from lexi import face_pack
    left = []
    monkeypatch.setattr(face_pack.PACK, "stop", lambda: left.append(1))
    oms.ensure()
    assert left == []                                                                      # not switched on as AI-Prowler's own
    until(lambda: oms.ensure()[0] == "ready")
    oms.stop()
    om.save(on=True, model=oms.NAME, managed=True)
    oms.ensure()
    assert left == [1]


def test_start_wait_and_stop(qwen):  # OS-13
    qwen["slow"] = 1.5
    assert oms.ensure()[0] == "starting" and oms.ensure()[0] == "starting"
    state, _why, port = until(lambda: (g := oms.ensure())[0] == "ready" and g)
    assert port in oms.PORTS and len(qwen["starts"]) == 1                                  # asked often, started once
    pid = oms.running()["pid"]
    assert oms.stop() and not oms._ours(pid) and oms.running() == {} and not oms.stop()


def test_a_taken_address_is_left_alone(qwen, monkeypatch):  # OS-14
    s = oms.socket.socket()
    try:
        s.bind(("127.0.0.1", 0)); s.listen()
        taken = s.getsockname()[1]
        monkeypatch.setattr(oms, "PORTS", [taken, *range(8080, 8091)])
        oms.ensure()
        assert until(lambda: (g := oms.ensure())[0] == "ready" and g)[2] != taken
    finally:
        s.close()


def test_when_the_fast_way_fails_the_plain_way_is_tried(qwen):  # OS-15
    qwen["fast"] = "dies"
    oms.ensure()
    until(lambda: not oms.running())
    until(lambda: oms.ensure()[0] == "ready")
    assert qwen["starts"] == [False, True]


def test_when_nothing_works_it_says_why_and_rests(qwen):  # OS-16
    qwen["fast"] = qwen["plain"] = "dies"
    state, why, _p = until(lambda: (g := oms.ensure())[0] == "failed" and g)
    assert "unknown argument" in why and oms.ensure()[0] == "failed" and len(qwen["starts"]) == 2


def test_only_our_own_program_is_stopped(qwen):  # OS-17
    oms._write(oms.root() / "server.json", {"pid": 4, "port": 8080, "time": time.time()})
    assert oms.running() == {} and oms.stop() is False


def test_the_agents_start_it_when_its_on(qwen):  # OS-18
    from lexi import key_help
    qwen["slow"] = 1
    om.save(on=True, model=oms.NAME, managed=True)
    ok, why = om.ready()
    assert not ok and "is starting" in why and "is starting" in key_help.trouble(why, "open")["text"]
    om._looked.clear()
    until(lambda: (om._looked.clear(), om.ready()[0])[1])
    assert om.ask("s", "u")[0].startswith('{"actions"')


def test_your_own_ollama_is_never_started_or_stopped(qwen):  # OS-19
    om.save(on=True, model="qwen4", base_url="http://127.0.0.1:9/v1")
    assert not om.ready()[0] and qwen["starts"] == []


# ---------------------------------------------------------------- the buttons

@pytest.fixture
def box(pc, monkeypatch):
    monkeypatch.setattr(oms, "strong_enough", lambda: (True, "This PC can run Qwen4."))
    tk = pytest.importorskip("tkinter")
    import desk_gui_agent as dga
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no screen")
    root.withdraw()
    out = dga.build_agent_key_section(root, "solo")["local"]

    def wait(what, sec=30):
        end = time.time() + sec
        while time.time() < end:
            root.update()
            if what():
                return
            time.sleep(0.02)
        raise AssertionError(out["said"].get())
    out["wait"] = wait
    yield out
    root.destroy()


def test_the_button_asks_before_downloading(box, monkeypatch):  # OS-20
    from tkinter import messagebox
    asked, started = [], []
    monkeypatch.setattr(oms, "check_pc", lambda: (True, ""))
    monkeypatch.setattr(oms, "start_download", lambda: started.append(1) or (True, ""))
    monkeypatch.setattr(messagebox, "askyesno", lambda *a, **k: asked.append(a[1]) or len(asked) > 1)
    assert "Download Qwen4" in box["get"].cget("text") and "33 GB" in box["got_it"].get()
    box["get"].invoke()
    assert started == [] and "Hugging Face" in asked[0] and "llama.cpp" in asked[0] and str(oms.root()) in asked[0]
    box["get"].invoke()
    assert started == [1]


@pytest.mark.parametrize("gpu,mark,says", [(STRONG, "✔", "can run Qwen4: 32 GB"), (GOOD, "✖", "too slow on this PC"), ({}, "✖", "NVIDIA"), ({**STRONG, "driver": 500}, "✖", "too old")])
def test_the_answer_is_there_before_the_button_is_pressed(pc, monkeypatch, gpu, mark, says):  # OS-26
    from lexi import face_pack
    monkeypatch.setattr(oms, "card", lambda: dict(gpu))
    monkeypatch.setattr(face_pack, "ram_gb", lambda: 63.7)
    monkeypatch.setattr(oms.shutil, "disk_usage", lambda p: type("D", (), {"free": 600 * 10 ** 9})())
    tk = pytest.importorskip("tkinter")
    import desk_gui_agent as dga
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no screen")
    root.withdraw()
    try:
        out = dga.build_local_ai_box(tk.Frame(root), 0)
        until(lambda: out["state"]["pc"])
        out["look"](False)
        assert out["got_it"].get().startswith(mark) and says in out["got_it"].get()
    finally:
        root.destroy()


def test_the_button_shows_how_far_it_is(box):  # OS-21
    def at(state, **k):
        oms._write(oms._progress_path(), {"state": state, "time": time.time(), "pid": os.getpid(), **k})
        box["look"](False)
        return box["get"].cget("text"), box["got_it"].get()
    text, beside = at("working", step="Downloading Qwen4-35B-A3B", gb=8.2, total_gb=32.8, percent=25)
    assert text == "Pause" and "8.2 of 32.8 GB (25%)" in beside
    box["get"].invoke()
    assert (oms.root() / "pause").exists()
    assert at("paused")[0] == "Continue the download" and "The disk is full" in at("failed", message="The disk is full.")[1]


def test_a_pc_that_cant_is_told_at_the_button(box, monkeypatch):  # OS-22
    from tkinter import messagebox
    said = []
    monkeypatch.setattr(oms, "check_pc", lambda: (False, "needs an NVIDIA graphics card"))
    monkeypatch.setattr(messagebox, "showwarning", lambda *a, **k: said.append(a[1]))
    box["get"].invoke()
    assert said == ["needs an NVIDIA graphics card"]


@pytest.fixture(autouse=True)
def _no_messages(monkeypatch):
    """Switching it on opens a message about estimating (OM-49): never a real one here."""
    from tkinter import messagebox
    for kind in ("showinfo", "showwarning"):
        monkeypatch.setattr(messagebox, kind, lambda *a, **k: None)


def test_one_tick_starts_tests_and_switches_on(qwen, box):  # OS-23
    qwen["slow"] = 1
    box["look"](False)
    assert "on this PC" in box["got_it"].get() and box["remove"].winfo_manager() and not box["get"].winfo_manager()
    box["on"].set(True); box["switch"]()
    box["wait"](lambda: not box["state"]["busy"])
    s = om.settings()
    assert om.on() and s["managed"] and s["model"] == oms.NAME and s["context"] == 32768 and "switched on" in box["said"].get()
    assert "think" not in box and "think" not in s                                       # no box for it any more (2026-12-31)
    box["on"].set(False); box["switch"]()
    assert not om.on() and until(lambda: not oms.running())


def test_a_download_on_a_weak_pc_isnt_switched_on(qwen, box, monkeypatch):  # OS-37 (it was downloaded before the check was raised)
    monkeypatch.setattr(oms, "strong_enough", lambda: (False, "Qwen4 would be too slow on this PC."))
    box["on"].set(True); box["switch"]()
    assert not om.on() and not box["on"].get() and qwen["starts"] == [] and not box["state"]["busy"]           # said at once, nothing is loaded
    assert "too slow on this PC" in box["said"].get() and "Not switched on" in box["said"].get()
    assert "✖ Qwen4 would be too slow" in box["got_it"].get() and "gives back 33 GB" in box["got_it"].get() and box["remove"].winfo_manager()


def test_faster_answers_or_her_own_voice(qwen, box, monkeypatch):  # OS-34 (the owner, 2026-12-31: memory saving)
    from lexi import voice_pack
    left = []
    monkeypatch.setattr(voice_pack.PACK, "stop", lambda: left.append(1))
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: False)
    box["state"]["shown"] = None
    box["look"](False)
    assert not box["lexi_row"].winfo_manager()                                              # nothing to choose without her voice
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: True)
    box["state"]["shown"] = None
    box["look"](False)
    assert box["lexi_row"].winfo_manager() and box["fast"].get() is False
    box["on"].set(True); box["switch"]()
    box["wait"](lambda: not box["state"]["busy"])
    box["fast"].set(True); box["lexi_way"]()
    box["wait"](lambda: left == [1])
    assert om.settings()["fast_lexi"] and oms.fast_lexi() and oms.crowded("voice")
    box["fast"].set(False); box["lexi_way"]()
    assert not om.settings()["fast_lexi"] and not oms.fast_lexi() and until(lambda: left == [1])


def test_when_it_wont_start_it_isnt_switched_on(qwen, box):  # OS-24
    qwen["fast"] = qwen["plain"] = "dies"
    box["on"].set(True); box["switch"]()
    box["wait"](lambda: not box["state"]["busy"])
    assert not om.on() and not box["on"].get() and "unknown argument" in box["said"].get()
