"""The CRM's on/off switch (2026-12-10, David: "add the CRM MCP tool enable support ... and in the home page
setup controls CRM needs to be included").

- mcp_tool_catalog has a "CRM (customers, sales, marketing)" group with every crm_ tool, so Settings → MCP
  Tool Configuration shows it and can switch it.
- tool_config_store: "crm" is a default-off group - off on a new install, on where CRM data already exists.
- setup_wizard: the Home page's Setup AI-Prowler has the CRM step and choice, on the same switch.
"""
import os
import sqlite3
import sys

import pytest

import mcp_tool_catalog as tc

CRM_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))), "crm")
if CRM_DIR not in sys.path:
    sys.path.append(CRM_DIR)


@pytest.fixture
def state(tmp_path, monkeypatch):
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))
    return tmp_path


def test_every_crm_tool_is_in_the_crm_group():
    import crm_mcp_tools
    names = {fn.__name__ for fn in crm_mcp_tools.TOOLS}
    assert len(names) == 56
    # + crm_agent (ai_prowler_mcp.py, CRM spec 9.15): the CRM agent's tool sits in the same group.
    assert set(tc.tools_in_category("crm")) == names | {"crm_agent"}
    for n in names:
        m = tc.TOOL_CATALOG[n]
        assert m.modes == frozenset({"personal", "server"}) and not m.locked and m.label != n and m.description
    cat = next(c for c in tc.CATEGORY_ORDER if c.key == "crm")
    assert cat.label == "CRM (customers, sales, marketing)" and not cat.locked
    assert tc.CATEGORY_ORDER[-1].key == "estimator"                  # the Estimator stays last


def test_crm_is_off_on_a_new_install_and_stays_on_where_it_is_used(state):
    import tool_config_store as tcs
    assert "crm" in tcs.DEFAULT_OFF_GROUPS
    assert tcs.group_enabled("personal", "crm") is False             # nothing there: off (and recorded)
    assert tcs.saved_group_choice("personal", "crm") is False
    tcs.set_group_enabled("personal", "crm", True)
    assert tcs.group_enabled("personal", "crm") is True
    assert tcs.group_enabled("server", "crm") is False               # each mode has its own switch


def test_an_install_with_crm_data_keeps_it_on(state):
    import tool_config_store as tcs
    db = state / "jobs_database" / "ai_prowler_jobs.db"
    db.parent.mkdir(parents=True)
    con = sqlite3.connect(db)
    con.execute("CREATE TABLE crm_leads (lead_id INTEGER PRIMARY KEY, name TEXT)")
    con.execute("INSERT INTO crm_leads (name) VALUES ('Pat')")
    con.commit()
    con.close()
    assert tcs._crm_in_use() is True
    assert tcs.group_enabled("personal", "crm") is True


def test_switching_the_crm_off_lists_its_tools_off(state):
    """Off in Settings = every crm_ tool in disabled_tools; the Setup Center's on lists them on again."""
    import tool_config_store as tcs
    tools = sorted(tc.tools_in_category("crm"))
    tcs.save_disabled_tools(tools, "personal")
    tcs.set_group_enabled("personal", "crm", True)                   # turned on from the Setup Center
    assert not set(tools) & set(tcs.load_tool_config()["personal"]["disabled_tools"])


def test_setup_center_has_the_crm(state, monkeypatch):
    import setup_wizard as sw
    assert sw.BY_ID["crm"].title == "CRM (customers, sales, marketing)"
    assert sw.BY_ID["crm"].tab == "🏢 Small Business" and sw.SECTIONS["crm"] == ("🤝 CRM — Mobile URL",)
    assert ("crm",) == next(m for s, _l, m in sw.SERVICES if s == "crm")
    assert [m.id for m in sw.modules_for(["crm"])] == ["crm"]
    monkeypatch.setattr(sw, "desk_mode", lambda: "personal")
    assert sw.crm_switched_on() is False and sw.detect_crm() is False
    ok, msg = sw.set_crm_switch(True)
    assert ok and "restart" in msg and sw.crm_switched_on() is True and sw.detect_crm() is True
    assert sw.crm_app_url("x.example.com") == "https://x.example.com/crm/"


def test_setup_center_list_follows_the_crm_switch(state, monkeypatch):
    import setup_wizard as sw
    monkeypatch.setattr(sw, "desk_mode", lambda: "personal")
    monkeypatch.setattr(sw, "SYNC_SWITCHES", True)
    p = sw.Progress(path=state / "setup_progress.json")              # never the real progress file
    p.choose(["files"])
    sw.set_crm_switch(True)                                           # turned on in Settings
    p.sync_switches()
    assert "crm" in p.services
    sw.set_crm_switch(False)
    p.sync_switches()
    assert "crm" not in p.services
