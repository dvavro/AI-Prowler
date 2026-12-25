"""One-tap "Add Ask Lexi to Siri" (David, 2026-12-21): one shared iCloud link to a
master "Ask Lexi" shortcut that holds no address or key. The owner can set it in
Lexi Settings; everyone's key replies carry it so iPhones can show the button.
(conftest points LEXI_SIRI_SHORTCUT_FILE at a temp file.)"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from lexi import panel as web  # noqa: E402
from lexi.settings import SettingsStore  # noqa: E402

OWNER = {"id": "owner", "name": "Owner", "role": "owner", "mode": "personal"}
CREW = {"id": "crew1", "name": "Crew One", "role": "field_crew", "mode": "server"}
LINK = "https://www.icloud.com/shortcuts/0123456789abcdef0123456789abcdef"


def _keys(tmp_path, body, identity=OWNER):
    return web.api_response("/lexi-api/assistant-keys", "POST", json.dumps(body).encode(),
                            identity, "application/json",
                            SettingsStore(tmp_path / "lexi_settings.json"))


def test_shipped_master_shortcut_link_is_a_valid_icloud_link():
    """David, 2026-12-22: the master "Ask Lexi" shortcut is shared and shipped. Read the
    value from the source (conftest blanks the module copy for the other tests)."""
    import re
    src = Path(web.__file__).read_text(encoding="utf-8")
    m = re.search(r'^SIRI_SHORTCUT_LINK = "([^"]*)"', src, re.M)
    assert m, "SIRI_SHORTCUT_LINK line not found"
    assert m.group(1) == "https://www.icloud.com/shortcuts/1b9ef7ed91dd4f24816406974bfcacc9"
    assert web._SIRI_LINK_RE.match(m.group(1))


def test_no_link_until_one_is_set(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "_rate_hits", {})
    status, r = _keys(tmp_path, {"action": "list"})
    assert status == 200 and r["siri_link"] == "" and r["can_set_siri_link"] is True


def test_owner_sets_link_and_every_reply_carries_it(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "_rate_hits", {})
    status, r = _keys(tmp_path, {"action": "set_siri_link", "url": "  " + LINK + " "})
    assert status == 200 and r["siri_link"] == LINK
    status, r = _keys(tmp_path, {"action": "create", "label": "iPhone Siri"}, CREW)
    assert status == 200 and r["siri_link"] == LINK and r["secret"].startswith("lxa_")
    assert r["can_set_siri_link"] is False                 # crew sees it, can't change it
    assert "|" not in r["secret"]                          # safe inside the setup code
    status, r = _keys(tmp_path, {"action": "set_siri_link", "url": ""})   # clear
    assert status == 200 and r["siri_link"] == ""


def test_only_icloud_shortcut_links_are_accepted(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "_rate_hits", {})
    for bad in ("http://www.icloud.com/shortcuts/0123456789abcdef",       # not https
                "https://evil.example/shortcuts/0123456789abcdef",
                "https://www.icloud.com/shortcuts/abc",                   # too short
                "https://www.icloud.com/shortcuts/0123456789abcdef?x=<b>",
                "javascript:alert(1)"):
        status, r = _keys(tmp_path, {"action": "set_siri_link", "url": bad})
        assert status == 400 and r["error"] == "bad_link", bad
    assert _keys(tmp_path, {"action": "list"})[1]["siri_link"] == ""


def test_crew_cannot_set_the_link(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "_rate_hits", {})
    status, r = _keys(tmp_path, {"action": "set_siri_link", "url": LINK}, CREW)
    assert status == 403 and r["error"] == "forbidden"
    assert _keys(tmp_path, {"action": "list"})[1]["siri_link"] == ""


def test_shipped_link_and_env_override(tmp_path, monkeypatch):
    monkeypatch.setattr(web, "_rate_hits", {})
    monkeypatch.setattr(web, "SIRI_SHORTCUT_LINK", LINK)
    assert web.siri_shortcut_link() == LINK                 # shipped default
    other = "https://www.icloud.com/shortcuts/ffffffffffffffffffffffffffffffff"
    web.set_siri_shortcut_link(other)
    assert web.siri_shortcut_link() == other                # owner's saved link wins
    monkeypatch.setattr(web, "SIRI_SHORTCUT_LINK", "https://evil.example/x")
    web.set_siri_shortcut_link("")
    assert web.siri_shortcut_link() == ""                   # a bad shipped value is ignored
