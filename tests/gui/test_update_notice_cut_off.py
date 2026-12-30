"""The update notice when GitHub cuts the connection off (2026-12-30, the release of 10.0.0: Refresh Now kept showing 9.7.1 without a word)."""
import json
import socket
import urllib.error
import urllib.request

import pytest

NEW = {"latest_version": "99.0.0", "update_url": "https://example.com/r", "update_notes": "n", "notifications": []}
CUT = urllib.error.URLError(ConnectionResetError(10054, "An existing connection was forcibly closed by the remote host"))


class Answer:
    status = 200

    def __init__(self, what):
        self.b = json.dumps(what).encode()

    def read(self, *_a):
        return self.b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


@pytest.fixture
def net(gui, monkeypatch):
    """What each kind of connection does; calls: what was asked for, in order. No real network."""
    rg = gui.rag_gui if hasattr(gui, "rag_gui") else __import__("rag_gui")
    calls, does = [], {"six": CUT, "four": CUT}

    def way(kind):
        def f(req, timeout=None):
            calls.append(kind)
            what = does[kind]
            if isinstance(what, Exception):
                raise what
            return Answer(what)
        return f
    monkeypatch.setattr(urllib.request, "urlopen", way("six"))
    monkeypatch.setattr(rg, "_urlopen_ipv4", way("four"))
    monkeypatch.setattr(rg, "_gh_use_ipv4", False)
    real = rg._github_json
    monkeypatch.setattr(rg, "_github_json", lambda url: real(url, waits=(0, 0)))

    class Now:                                                    # the test's window has no main loop: a thread couldn't report back
        def __init__(self, target=None, args=(), kwargs=None, **_k):
            self.go = lambda: target(*args, **(kwargs or {}))

        def start(self):
            self.go()
    monkeypatch.setattr(rg.threading, "Thread", Now)
    return gui, rg, calls, does


def test_cut_off_the_other_way_is_tried_at_once_and_kept(net):
    _g, rg, calls, does = net
    does["four"] = NEW
    assert rg._github_json("https://x/y") == NEW and calls == ["six", "four"]
    assert rg._github_json("https://x/y") == NEW and calls == ["six", "four", "four"]


def test_a_real_answer_or_no_internet_is_not_tried_again(net):
    _g, rg, calls, does = net
    for e in (urllib.error.HTTPError("u", 404, "no", {}, None), urllib.error.URLError(socket.gaierror(11001, "no internet"))):
        calls.clear()
        does["six"] = e
        with pytest.raises(urllib.error.URLError):
            rg._github_json("https://x/y")
        assert calls == ["six"]


def test_a_network_without_ipv4_goes_back(net, monkeypatch):
    _g, rg, calls, does = net
    monkeypatch.setattr(rg, "_gh_use_ipv4", True)
    does.update(six=NEW, four=OSError("no IPv4 address"))
    assert rg._github_json("https://x/y") == NEW and calls == ["four", "six"] and rg._gh_use_ipv4 is False


def _status_window(gui):
    import tkinter as tk
    gui.app.show_notifications_status()
    win = [w for w in gui.root.winfo_children() if isinstance(w, tk.Toplevel) and w.title() == "Notifications Status"][-1]

    def walk(w):
        for c in w.winfo_children():
            yield c
            yield from walk(c)

    def words():
        return " | ".join([str(c.cget("text")) for c in walk(win) if c.winfo_class() in ("Label", "TLabel", "TButton")]
                          + [c.get("1.0", "end") for c in walk(win) if c.winfo_class() == "Text"])

    def button(text):
        return next(c for c in walk(win) if c.winfo_class() == "TButton" and text in str(c.cget("text")))
    return win, words, button


def test_refresh_now_says_when_it_failed_and_offers_the_update_when_it_came(net):
    gui, _rg, _calls, does = net
    win, words, button = _status_window(gui)
    button("Refresh Now").invoke()
    assert "Asking GitHub" in words()
    gui.wait_until(lambda: "couldn't be reached" in words())
    assert str(button("Refresh Now").cget("state")) == "normal" and gui.app._notif_retry_id
    does["four"] = NEW
    button("Refresh Now").invoke()
    gui.wait_until(lambda: "v99.0.0 is available" in words())
    assert "couldn't be reached" not in words() and button("Download Update")
    win.destroy()


def test_closing_the_window_while_it_asks_is_fine(net):
    gui, _rg, _calls, _does = net
    win, _w, button = _status_window(gui)
    button("Refresh Now").invoke()
    win.destroy()
    gui.pump(30)


def test_everything_the_updater_gets_from_github_goes_this_way():
    import inspect

    import rag_gui
    src = inspect.getsource(rag_gui.RAGGui._download_update) + inspect.getsource(rag_gui.RAGGui._refresh_welcome_ad)
    assert "urlopen(" not in src and src.count("_github_open(") == 3


def test_the_built_in_welcome_text_has_this_version_and_an_old_copy_cannot_hide_it(gui, monkeypatch, tmp_path):
    import rag_gui as rg
    app, local = gui.app, tmp_path / "welcome_config.json"
    monkeypatch.setattr(app, "_ad_cache_path", tmp_path / "none.json")
    monkeypatch.setattr(app, "_ad_local_path", local)
    d = app._ad_defaults
    assert rg.APP_VERSION in d["headline"] and rg.APP_VERSION in d["footer"] and "Lexi" in d["body"] and "v8.0.0" not in str(d)
    local.write_text(json.dumps({"headline": "Welcome to AI-Prowler v8.0.0", "body": "81 tools"}), encoding="utf-8")
    assert app._load_ad_content() == d
    local.write_text(json.dumps({"headline": "Our own note"}), encoding="utf-8")
    assert app._load_ad_content()["headline"] == "Our own note"
