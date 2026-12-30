"""Many people on one AI-Prowler Server (David, 2026-12-25: "If 50 people are using that server with
Lexi, does each user consume four gigabytes, or can Lexi be multiplexed and maintain their context?").

One voice program serves everybody; each person has only a small conversation of their own. Here 50
people use her at the same time over real connections: nobody sees another's words, nobody waits for
somebody else's question, and her voice is shared fairly. No model, no GPU, nothing real is touched."""
import asyncio
import http.client
import json
import socket
import subprocess
import sys
import threading
import time
import tracemalloc
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import actions, debug_log, face_pack, panel, setup_engine, voice_pack  # noqa: E402
from lexi import session as ls  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

N = 50
ROLES = ("owner", "manager", "field_crew")


def person(i):
    role = ROLES[0] if i == 0 else ROLES[1 + i % 2]
    acc = {"id": f"p{i}", "name": f"Person {i}", "role": role, "scopes": [f"scope{i}"]}
    return {"id": f"p{i}", "name": f"Person {i}", "role": role, "mode": "server", "company_id": "c", "account": acc}


@pytest.fixture(autouse=True)
def _sandbox(tmp_path, monkeypatch):
    for k, f in (("LEXI_SETTINGS_PATH", "settings.json"), ("LEXI_AUDIT_PATH", "audit.jsonl"),
                 ("LEXI_DEBUG_PATH", "debug.jsonl"), ("LEXI_SETUP_FLOW_PATH", "flow.json"),
                 ("LEXI_GUI_QUEUE_PATH", "gui.json")):
        monkeypatch.setenv(k, str(tmp_path / f))
    monkeypatch.setattr(ls.LexiSession, "prewarm_manual", lambda self, reason="": None)
    ls.reset_sessions_for_tests()
    panel.reset_rate_limits_for_tests()
    monkeypatch.setattr(voice_pack.PACK, "turns", voice_pack.Turns())
    voice_pack.PACK._health = {"t": 0.0, "value": {}}
    store = SettingsStore()
    for i in range(N):
        store.update(f"p{i}", "browser", {"mode": "both"})
    yield
    ls.reset_sessions_for_tests()


@pytest.fixture()
def server():
    """Lexi behind a real web server with one event loop, like AI-Prowler's own. The header says who."""
    uvicorn = pytest.importorskip("uvicorn")

    async def app(scope, receive, send):
        if scope["type"] != "http":
            return
        who = dict(scope["headers"]).get(b"x-person")
        await panel.asgi(scope, receive, send, person(int(who)) if who else None)

    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    srv = uvicorn.Server(uvicorn.Config(app, log_level="error", lifespan="off"))
    t = threading.Thread(target=lambda: srv.run(sockets=[s]), daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.01)

    def call(i, path, raw=False, **body):
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        try:
            c.request("POST", "/lexi-api/" + path, json.dumps({"device_class": "browser", **body}),
                      {"X-Person": str(i), "Content-Type": "application/json"})
            r = c.getresponse()
            data = r.read()
            return (r.status, data) if raw else (r.status, json.loads(data))
        finally:
            c.close()
    yield call
    srv.should_exit = True
    t.join(5)


def together(fn, people=range(N)):
    with ThreadPoolExecutor(N) as ex:
        return list(ex.map(fn, people))


def echo(monkeypatch, before=lambda self, text: None):
    """Her answer names who is asking and what they said earlier in THEIR conversation."""
    def impl(self, text, surface_id=None):
        self.turns.append({"role": "user", "text": text})
        self._emit("transcript", role="user", text=text)
        before(self, text)
        mine = [t["text"] for t in self.turns if t["role"] == "user"]
        return self._reply(f"{self.user_id} said {' then '.join(mine)}")
    monkeypatch.setattr(ls.LexiSession, "_message_impl", impl)


# ---- each person's own conversation ------------------------------------------------------
def test_fifty_people_at_once_keep_their_own_conversations(server, monkeypatch):
    echo(monkeypatch, lambda self, text: time.sleep(0.01))

    def talk(i):
        sid = server(i, "session", surface={"kind": "panel", "client_surface_id": f"w{i}"})[1]["surface_id"]
        for k in range(5):
            st, r = server(i, "message", text=f"code-{i}-{k}.", surface_id=sid, client_msg_id=f"m{k}")
            assert st == 200, r
        assert f"p{i} said " + " then ".join(f"code-{i}-{k}." for k in range(5)) in json.dumps(r)
        return json.dumps(server(i, "events", surface_id=sid, since=0)[1])
    seen = together(talk)
    for i, text in enumerate(seen):
        assert f"code-{i}-4." in text
        for j in range(N):
            assert j == i or (f"code-{j}-" not in text and f"p{j} said" not in text), (i, j)
    assert len(ls._sessions) == N and len({s.session_id for s in ls._sessions.values()}) == N


def test_the_real_her_with_fifty_people(server):
    """No stand-in: her own answers, with each person's name and role on the page."""
    def talk(i):
        st, caps = server(i, "session")
        assert (caps["user"]["name"], caps["user"]["role"]) == (f"Person {i}", person(i)["role"])
        st, r = server(i, "message", text=f"What can you do? My word is zebra{i}q")
        assert st == 200 and r["ok"]
        return json.dumps(server(i, "events", since=0)[1])
    for i, text in enumerate(together(talk)):
        assert f"zebra{i}q" in text
        assert not [j for j in range(N) if j != i and f"zebra{j}q" in text]


def test_one_person_cannot_read_anothers_window(server):
    sid = server(1, "session", surface={"kind": "panel", "client_surface_id": "mine"})[1]["surface_id"]
    st, r = server(2, "events", surface_id=sid, since=0)
    assert st in (403, 404, 409) or not r.get("ok"), r


def test_a_tool_runs_as_the_person_who_asked(monkeypatch):
    """50 tools at once: every one gets its own person's role and scopes."""
    def whoami(ctx=None):
        u = ctx.request_context.request.state.user
        time.sleep(0.01)
        return f"{u['id']} {u['role']} {u['scopes'][0]}"
    entry = {"name": "whoami", "_fn": whoami, "_context_kwarg": "ctx", "_is_async": False}
    monkeypatch.setattr(actions, "cached_catalog", lambda *a, **k: {"tools": {"whoami": entry}})
    got = together(lambda i: actions.DirectExecutor(person(i)).call_tool("whoami", {}))
    assert got == [f"p{i} {person(i)['role']} scope{i}" for i in range(N)]


# ---- nobody waits for somebody else ------------------------------------------------------
def test_a_long_question_holds_up_nobody_else(server, monkeypatch):
    """It used to: every question ran on the server's one event loop, so all of AI-Prowler stood still."""
    working, finish = threading.Event(), threading.Event()

    def before(self, text):
        if text == "long":
            working.set()
            finish.wait(30)
    echo(monkeypatch, before)
    with ThreadPoolExecutor(1) as ex:
        slow = ex.submit(server, 0, "message", text="long")
        try:
            assert working.wait(10)
            t = time.time()
            assert all(st == 200 for st, _ in together(lambda i: server(i, "message", text="short"), range(1, N)))
            assert server(0, "events", since=0)[1]["events"]          # her own page still hears from her
            assert time.time() - t < 10 and not slow.done()
        finally:
            finish.set()
        assert slow.result()[0] == 200


def test_closing_ai_prowler_never_waits_for_a_question():
    """A real program that ends while she is still answering is gone at once."""
    code = ("import threading, time; from lexi import panel; go = threading.Event();"
            "panel.TURNS.submit(lambda: (go.set(), time.sleep(60))); go.wait(10)")
    t = time.time()
    subprocess.run([sys.executable, "-c", code], cwd=Path(__file__).resolve().parents[2], timeout=50, check=True)
    assert time.time() - t < 30


def test_the_worker_pool_keeps_to_its_size_and_passes_errors_on():
    now, most, lock = [0], [0], threading.Lock()

    def job():
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
        time.sleep(0.01)
        with lock:
            now[0] -= 1
    p = panel.Pool(4, "t")
    [f.result(10) for f in [p.submit(job) for _ in range(40)]]
    assert most[0] == 4 == p.threads
    with pytest.raises(ZeroDivisionError):
        p.submit(lambda: 1 / 0).result(10)
    assert p.submit(lambda: 7).result(10) == 7 and p.threads == 4


def test_even_with_every_question_slow_her_pages_stay_alive(server, monkeypatch):
    finish = threading.Event()
    echo(monkeypatch, lambda self, text: finish.wait(30))
    with ThreadPoolExecutor(N) as ex:
        asked = [ex.submit(server, i, "message", text="long") for i in range(N)]
        try:
            time.sleep(0.5)
            t = time.time()
            assert server(3, "events", since=0)[0] == 200 and time.time() - t < 3
        finally:
            finish.set()
        assert all(a.result()[0] == 200 for a in asked)


def test_one_persons_own_questions_stay_in_order(server, monkeypatch):
    """Phone and computer at once: one Lexi, one conversation, one question after the other."""
    now, most, lock = [0], [0], threading.Lock()

    def before(self, text):
        with lock:
            now[0] += 1
            most[0] = max(most[0], now[0])
        time.sleep(0.03)
        with lock:
            now[0] -= 1
    echo(monkeypatch, before)
    together(lambda k: server(7, "message", text=f"q{k}", device_class="phone" if k % 2 else "browser"), range(10))
    s = ls.get_or_create_session(person(7), "browser", SettingsStore())
    assert most[0] == 1
    assert [t["role"] for t in s.turns] == ["user", "lexi"] * 10


def test_another_window_does_not_change_the_answer_being_made(server, monkeypatch):
    working, finish, devices = threading.Event(), threading.Event(), []

    def before(self, text):
        working.set()
        finish.wait(10)
        devices.append(self.device_class)
    echo(monkeypatch, before)
    with ThreadPoolExecutor(1) as ex:
        a = ex.submit(server, 0, "message", text="x")
        assert working.wait(10)
        server(0, "events", since=0, device_class="phone")
        finish.set()
        a.result()
    assert devices == ["browser"]


# ---- memory ------------------------------------------------------------------------------
def test_a_person_costs_kilobytes_not_gigabytes():
    """50 people, each with the longest conversation she keeps."""
    store = SettingsStore()
    sess = [ls.get_or_create_session(person(i), "browser", store) for i in range(N)]
    tracemalloc.start()
    try:
        for i, s in enumerate(sess):
            for k in range(300):
                s.turns.append({"role": "user", "text": f"{i}/{k} " + "a question of ordinary length " * 4})
                del s.turns[:-ls.MAX_TURNS]
                s._reply(f"{i}/{k} " + "an answer of ordinary length, a few sentences long. " * 8)
        used = tracemalloc.get_traced_memory()[0]
    finally:
        tracemalloc.stop()
    each = used / N / 1e6
    print(f"each person: {each:.2f} MB; all {N}: {used / 1e6:.0f} MB")
    assert each < 3
    assert all(len(s.turns) <= ls.MAX_TURNS and len(s.events) <= ls.MAX_EVENTS for s in sess)


def test_fifty_people_opening_her_start_one_voice_program(tmp_path, monkeypatch):
    _voice(monkeypatch, ready=False)
    started = []

    class P:
        def __init__(self, *a, **k):
            started.append(a)
            time.sleep(0.05)

        def poll(self):
            return None
    monkeypatch.setattr(voice_pack.subprocess, "Popen", P)
    monkeypatch.setattr(voice_pack.atexit, "register", lambda *a: None)
    monkeypatch.setenv("LEXI_VOICE_CACHE", str(tmp_path / "vc"))
    monkeypatch.setattr(voice_pack, "log_path", lambda: tmp_path / "v.log")
    pack = voice_pack.VoicePack()
    assert all(together(lambda i: pack.ensure_started()))
    assert len(started) == 1


def test_her_voice_stays_loaded_until_the_last_listener_leaves():
    store = SettingsStore()
    for i in range(3):
        ls.get_or_create_session(person(i), "browser", store)
    ls.end_session("p0", store)
    ls.end_session("p1", store)
    assert ls.anyone_wants(panel.voice_wanted)
    ls.end_session("p2", store)
    assert not ls.anyone_wants(panel.voice_wanted)


# ---- one voice, shared -------------------------------------------------------------------
def _voice(monkeypatch, make=lambda text: None, ready=True):
    """A pretend voice program that, like the real one, is asked for one line at a time."""
    asked, now, most, lock = [], [0], [0], threading.Lock()

    def http_(url, data=None, timeout=0):
        if data is None:
            return 200, {}, json.dumps({"ok": ready, "ready": ready, "pitch": True, "words": True}).encode()
        text = json.loads(data)["text"]
        with lock:
            asked.append(text)
            now[0] += 1
            most[0] = max(most[0], now[0])
        make(text)
        with lock:
            now[0] -= 1
        return 200, {"X-Lexi-Duration": "1", "X-Lexi-Words": "[]"}, b"RIFF" + text.encode()
    monkeypatch.setattr(voice_pack, "_http", http_)
    monkeypatch.setattr(voice_pack, "installed", lambda cfg=None: True)
    monkeypatch.setattr(voice_pack, "is_outdated", lambda h: False)
    return asked, most


def test_the_same_line_for_everyone_is_made_once(server, monkeypatch):
    asked, _ = _voice(monkeypatch, lambda t: time.sleep(0.2))
    got = together(lambda i: server(i, "tts", raw=True, text="Good morning, everyone."))
    assert [g[0] for g in got] == [200] * N and len({g[1] for g in got}) == 1
    assert asked == ["Good morning, everyone."]


def test_everyone_hears_only_their_own_line(server, monkeypatch):
    asked, most = _voice(monkeypatch, lambda t: time.sleep(0.02))
    monkeypatch.setattr(voice_pack.PACK, "turns", voice_pack.Turns(usual_sec=0.02))
    got = together(lambda i: server(i, "tts", raw=True, text=f"Line for person {i}."))
    assert got == [(200, f"RIFFLine for person {i}.".encode()) for i in range(N)]
    assert most[0] == 1 and len(asked) == N


def test_too_many_listeners_get_the_device_voice_at_once(server, monkeypatch):
    """At the real speed (over 3 s a line) 50 different lines can't all be hers. Nobody sits in silence."""
    finish = threading.Event()
    _voice(monkeypatch, lambda t: finish.wait(20))

    def ask(i):
        t = time.time()
        st, b = server(i, "tts", raw=True, text=f"Different line {i}.")
        if st == 503:
            assert json.loads(b)["fallback"] is True
            assert time.time() - t < 5
        return st
    with ThreadPoolExecutor(N) as ex:
        waits = [ex.submit(ask, i) for i in range(N)]
        end = time.time() + 10
        while sum(w.done() for w in waits) < N - 4 and time.time() < end:
            time.sleep(0.05)
        refused = sum(w.done() for w in waits)
        t = time.time()
        assert server(9, "events", since=0)[0] == 200 and time.time() - t < 3   # and she can still type to them
        finish.set()
        got = [w.result() for w in waits]
    assert refused >= N - 4 and 1 <= got.count(200) <= 4 and set(got) == {200, 503}


def test_someone_alone_is_never_refused(monkeypatch):
    t = voice_pack.Turns(max_wait=0.05, usual_sec=9)
    with ThreadPoolExecutor(6) as ex:
        def line(k):
            with t.turn("me"):
                time.sleep(0.06)
            return k
        assert sorted(ex.map(line, range(6))) == list(range(6))


def test_people_take_turns():
    """A long answer does not push everybody else to the end."""
    t, order, go = voice_pack.Turns(max_wait=60, usual_sec=0.01), [], threading.Event()

    def line(user, k):
        with t.turn(user):
            if user == "first":
                go.wait(5)
            order.append(user)
    threads = []
    for u, k in [("first", 0)] + [("long", k) for k in range(4)] + [("short", 0)]:
        threads.append(threading.Thread(target=line, args=(u, k)))
        threads[-1].start()
        time.sleep(0.05)
    go.set()
    [x.join(10) for x in threads]
    assert order == ["first", "long", "short", "long", "long", "long"]
    assert not t.waiting and not t.order and t.active is None


def test_a_line_that_fails_lets_the_next_one_through(monkeypatch):
    calls = []

    def make(text):
        calls.append(text)
        if len(calls) == 1:
            raise OSError("gone")
    _voice(monkeypatch, make)
    with pytest.raises(voice_pack.VoicePackUnavailable):
        voice_pack.PACK.synthesize("One.")
    assert voice_pack.PACK.synthesize("One.")[0] == b"RIFFOne."


def test_waiting_for_her_voice_uses_none_of_the_servers_own_threads(monkeypatch):
    """Jobs, HR and the Service Desk use the server's shared threads: her queue must not fill them."""
    monkeypatch.setattr(voice_pack.PACK, "synthesize", lambda *a: (time.sleep(1), (b"RIFF", 1.0, []))[1])

    async def go():
        asyncio.get_running_loop().set_default_executor(ThreadPoolExecutor(2))
        lines = [asyncio.create_task(panel.tts_response(json.dumps({"text": "x"}).encode(), person(i))) for i in range(10)]
        await asyncio.sleep(0.2)
        t = time.time()
        await asyncio.to_thread(int)
        waited = time.time() - t
        assert all(r[0] == 200 for r in await asyncio.gather(*lines))
        return waited
    assert asyncio.run(go()) < 0.5


def test_live_lexi_draws_for_one_person_at_a_time():
    f = face_pack.FacePack()
    a = f._take("ann")
    b = f._take("ann")                                      # her own next sentence may queue
    with pytest.raises(face_pack.FacePackUnavailable):
        f._take("bob")
    frames = face_pack._Frames(iter([b"1"]), lambda: f._give_back(a))
    assert list(frames) == [b"1"]
    unread = face_pack._Frames((x for x in [b"1"]), lambda: f._give_back(b))
    unread.close()                                          # left before the first picture
    f._give_back(f._take("bob"))


# ---- what is kept on disk ----------------------------------------------------------------
def test_fifty_people_saving_settings_lose_nothing():
    def save(i):
        s = SettingsStore()
        for k in range(4):
            s.update(f"p{i}", "browser", {"volume": 0.5 + i / 100})
            assert s.get(f"p{i}", "browser")["mode"] == "both"        # never "no settings" for a moment
    together(save)
    assert [SettingsStore().get(f"p{i}", "browser")["volume"] for i in range(N)] == [0.5 + i / 100 for i in range(N)]


def test_a_settings_change_from_the_desktop_is_seen(tmp_path):
    s = SettingsStore()
    assert s.get("p1", "browser")["mode"] == "both"
    d = json.loads(s.path.read_text())
    d["users"]["p1"]["browser"]["mode"] = "printed"
    s.path.write_text(json.dumps(d))
    assert s.get("p1", "browser")["mode"] == "printed"


def test_fifty_people_in_setup_keep_their_own_place(tmp_path):
    e = setup_engine.SetupEngine(flow_path=tmp_path / "f.json")
    together(lambda i: e._save_flow(f"p{i}", {"current_id": f"step{i}"}))
    assert [e.flow(f"p{i}")["current_id"] for i in range(N)] == [f"step{i}" for i in range(N)]


def test_last_diagnostics_are_your_own():
    for i in (1, 2):
        tok = debug_log.USER.set(f"p{i}")
        debug_log.log_event("manual_done", f"req{i}", duration_ms=1000 + i, search_count=1)
        debug_log.USER.reset(tok)
    store = SettingsStore()
    said = [ls.get_or_create_session(person(i), "browser", store).snapshot()["diagnostics"]["summary"] for i in (1, 2, 3)]
    assert "1001 ms" in said[0] and "1002 ms" in said[1] and "No manual-search" in said[2]


def test_asking_for_news_does_not_read_the_log_again(monkeypatch):
    debug_log.log_event("manual_done", "r", duration_ms=5)
    reads = []
    real = debug_log.entries
    monkeypatch.setattr(debug_log, "entries", lambda *a, **k: (reads.append(1), real(*a, **k))[1])
    debug_log._last.clear()
    debug_log._parsed.update(path="", stamp=None, rows=[])
    store = SettingsStore()
    for i in range(N):
        s = ls.get_or_create_session(person(i), "browser", store)
        s.snapshot(), s.snapshot()
    assert len(reads) == 1
