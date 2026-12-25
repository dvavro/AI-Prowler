"""iPhone silent (David, 2026-12-21): the phone reports what happened to
Lexi's sound (played / blocked / browser voice silent) to POST
/lexi-api/client-log, which writes short code rows to the redacted Lexi
debug log so the PC can tell why a phone stayed quiet."""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import panel as web  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}


def _post(tmp_path, payload, identity=OWNER):
    body = json.dumps(payload).encode()
    return web.api_response("/lexi-api/client-log", "POST", body, identity,
                            "application/json",
                            SettingsStore(tmp_path / "lexi_settings.json"))


def _rows(log):
    if not log.exists():
        return []
    return [json.loads(l) for l in log.read_text(encoding="utf-8").splitlines()
            if '"client_audio"' in l]


def test_events_are_logged_as_short_codes(tmp_path, monkeypatch):
    log = tmp_path / "debug.jsonl"
    monkeypatch.setenv("LEXI_DEBUG_PATH", str(log))
    monkeypatch.setattr(web, "_rate_hits", {})
    status, obj = _post(tmp_path, {
        "device_class": "phone", "standalone": True,
        "ua": "Mozilla/5.0 (iPhone; CPU iPhone OS 18_2 like Mac OS X)",
        "primed": {"audio": True, "speech": False},
        "events": [{"kind": "voice_play_blocked", "detail": "NotAllowedError"},
                   {"kind": "browser_voice_silent", "detail": "no start in 3s"}]})
    assert status == 200 and obj["ok"]
    rows = _rows(log)
    assert [r["kind"] for r in rows] == ["voice_play_blocked", "browser_voice_silent"]
    r = rows[0]
    assert r["device"] == "phone" and r["standalone"] is True
    assert r["primed_audio"] is True and r["primed_speech"] is False
    assert "iPhone" in r["ua"]


def test_report_is_capped_and_cleaned(tmp_path, monkeypatch):
    log = tmp_path / "debug.jsonl"
    monkeypatch.setenv("LEXI_DEBUG_PATH", str(log))
    monkeypatch.setattr(web, "_rate_hits", {})
    evs = [{"kind": "Voice-Play<script>OK", "detail": "x" * 500}] * 50 + ["junk", 7]
    status, _ = _post(tmp_path, {"events": evs, "ua": "<b>evil</b>\n" * 100})
    assert status == 200
    rows = _rows(log)
    assert len(rows) == 20                       # at most 20 events per report
    assert rows[0]["kind"] == "oicelayscript"     # lowercase letters/underscore only
    assert len(rows[0]["detail"]) <= 80 and len(rows[0]["ua"]) <= 160
    assert "<" not in rows[0]["ua"] and "\n" not in rows[0]["ua"]


def test_bad_bodies_and_sign_in(tmp_path, monkeypatch):
    log = tmp_path / "debug.jsonl"
    monkeypatch.setenv("LEXI_DEBUG_PATH", str(log))
    monkeypatch.setattr(web, "_rate_hits", {})
    assert _post(tmp_path, {"events": "nope"})[0] == 200
    assert _post(tmp_path, {})[0] == 200
    assert _rows(log) == []
    assert _post(tmp_path, {"events": []}, identity=None)[0] == 401
    # a phone voice-assistant key cannot post here
    key_ident = dict(OWNER, assistant_key_id="k1")
    assert _post(tmp_path, {"events": [{"kind": "x"}]}, identity=key_ident)[0] == 401


def test_rate_limited(tmp_path, monkeypatch):
    monkeypatch.setenv("LEXI_DEBUG_PATH", str(tmp_path / "debug.jsonl"))
    monkeypatch.setattr(web, "_rate_hits", {})
    codes = [_post(tmp_path, {"events": []})[0] for _ in range(65)]
    assert codes[:60] == [200] * 60 and 429 in codes[60:]
