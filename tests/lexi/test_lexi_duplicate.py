"""Duplicate recording regression (2026-12-19): CRM pending recorded ~6x."""
import os
from lexi.session import LexiSession

ROOT = os.path.join(os.path.dirname(__file__), "..", "..")

def _sess(tmp_path, monkeypatch):
    monkeypatch.setenv("LEXI_SETTINGS_PATH", str(tmp_path / "s.json"))
    s = LexiSession({"id": "owner", "role": "owner"})
    s.mode = "both"
    return s

def test_same_client_msg_id_records_turn_once(tmp_path, monkeypatch):
    s = _sess(tmp_path, monkeypatch)
    e1 = s.message("CRM pending", client_msg_id="abc-1")
    e2 = s.message("CRM pending", client_msg_id="abc-1")
    assert e1 == e2
    users = [t for t in s.turns if t["role"] == "user"]
    assert len(users) == 1
    # different id = new turn
    s.message("CRM pending", client_msg_id="abc-2")
    assert len([t for t in s.turns if t["role"] == "user"]) == 2

def test_clients_dedupe_events_and_guard_poll():
    for rel in (r"lexi\web\widget.js", r"lexi\web\index.html"):
        t = open(os.path.join(ROOT, rel), encoding="utf-8").read()
        assert "seenSeq[ev.seq]" in t, rel
        assert "pollInFlight" in t, rel
        assert "client_msg_id" in t, rel
        assert "recordStarting" in t, rel
