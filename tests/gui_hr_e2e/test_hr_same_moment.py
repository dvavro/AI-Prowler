"""Three employees with the HR Portal open, clocking in and out at the same moment, over and over, on a real throwaway server (2026-12-27):
most of these answers used to be errors, because one person's reading got in the way of another's saving."""
import json
import threading
import urllib.error
import urllib.request

from conftest import USERS

WHO = ("anna", "ben", "cara")


def ask(base, method, path, head, body=None):
    r = urllib.request.Request(f"{base}/hr-api{path}", method=method, data=json.dumps(body or {}).encode() if method == "POST" else None,
                               headers=dict(head, **{"Content-Type": "application/json"}))
    try:
        with urllib.request.urlopen(r, timeout=60) as x:
            return x.status, json.loads(x.read())
    except urllib.error.HTTPError as e:
        return e.code, e.read()[:200].decode("utf-8", "replace")


def test_everybody_is_answered(hr_sandbox):
    head = {}
    for w in WHO:
        st, d = ask(hr_sandbox.base, "POST", "/auth/aiprowler", {}, {"name": USERS[w][0], "token": USERS[w][1]})
        assert st == 200, d
        head[w] = {"X-Employee-Session": json.dumps(d["session"])}
        if ask(hr_sandbox.base, "GET", "/timeclock/status", head[w])[1]["clocked_in"]:        # left by another test
            ask(hr_sandbox.base, "POST", "/timeclock/out", head[w])
    wrong = []

    def go(w, method, path):
        st, d = ask(hr_sandbox.base, method, path, head[w])
        if st not in (200, 201):
            wrong.append((w, path, st, str(d)[:150]))
    for _ in range(15):
        for way in ("in", "out"):
            now = [threading.Thread(target=go, args=(w, "POST", f"/timeclock/{way}")) for w in WHO]
            now += [threading.Thread(target=go, args=(w, "GET", p)) for w in WHO for p in ("/timeclock/mine", "/timeclock/status", "/messages/mine")]
            [x.start() for x in now]
            [x.join() for x in now]
    assert wrong == [], (len(wrong), wrong[:5])
