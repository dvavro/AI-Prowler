"""twilio_setup — the 🧙 Twilio setup wizard as a Claude / Muse / Grok tool (2026-12-03, David: "making the wizard's
steps available as Claude/Muse/Grok tools"). The steps themselves are tested in tests/unit/test_twilio_wizard.py
(chat_action); this checks the MCP wrapper: who may use it, where it's listed, and that it reaches the engine."""
from __future__ import annotations

import pytest

import desk_twilio_wizard as tw
import mcp_tool_catalog as cat


@pytest.fixture
def mcp_mod(mcp_module):
    return mcp_module


def _spy(monkeypatch):
    calls = []
    monkeypatch.setattr(tw, "chat_action", lambda action, **kw: calls.append((action, kw)) or f"ran {action}")
    return calls


def test_staff_and_crew_are_refused_on_a_server(mcp_mod, monkeypatch):
    calls = _spy(monkeypatch)
    for role in ("staff", "field_crew"):
        monkeypatch.setattr(mcp_mod, "_current_user", lambda ctx, r=role: {"id": "x", "role": r})
        out = mcp_mod.twilio_setup("buy_number", number="+18335551000", confirm=True, ctx=None)
        assert out.startswith("❌") and "owner and managers" in out
    assert not calls


def test_owner_manager_and_personal_installs_reach_the_wizard(mcp_mod, monkeypatch, tmp_path):
    calls = _spy(monkeypatch)
    monkeypatch.setattr(mcp_mod, "_desk_db_path", lambda: str(tmp_path / "desk.db"))
    for user in ({"id": "o", "role": "owner"}, {"id": "m", "role": "manager"}, None):
        monkeypatch.setattr(mcp_mod, "_current_user", lambda ctx, u=user: u)
        assert mcp_mod.twilio_setup("status", ctx=None) == "ran status"
    action, kw = calls[-1]
    assert action == "status" and kw["db"] == str(tmp_path / "desk.db") and kw["confirm"] is False


def test_a_failure_is_a_sentence_not_a_traceback(mcp_mod, monkeypatch, tmp_path):
    monkeypatch.setattr(mcp_mod, "_current_user", lambda ctx: None)
    monkeypatch.setattr(mcp_mod, "_desk_db_path", lambda: str(tmp_path / "desk.db"))

    def boom(*a, **k):
        raise RuntimeError("disk full")
    monkeypatch.setattr(tw, "chat_action", boom)
    assert mcp_mod.twilio_setup("check", ctx=None) == "⚠ Twilio setup couldn't finish that: disk full"


def test_it_is_catalogued_and_offered_in_both_modes(mcp_mod):
    row = next(r for r in cat._RAW if r[0] == "twilio_setup")
    assert row[1] == "sms_whatsapp" and row[4] == cat.BOTH and row[5] is False
    assert "twilio_setup" not in mcp_mod._TIER_A_SUPPRESSED          # servers need it too (owner / managers)


def test_the_spending_alert_route_is_public_and_signed(mcp_mod):
    import desk_voice_http as vh
    assert "/twilio-usage-alert" in mcp_mod._VOICE_PATHS and "/twilio-usage-alert" in vh.PATHS
