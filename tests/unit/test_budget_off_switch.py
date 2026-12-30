"""The off switch for AI-Prowler's own monthly budget (David, 2026-12-25: "Make sure there's an off switch for the monthly budget so that
the user can choose to use for example Claude budget monitoring"). Off: nothing here stops at a monthly amount, no budget alerts, the
spend is still shown. On (the default): everything as before.

Run: run_tests.bat tests\\unit\\test_budget_off_switch.py
"""
import datetime as dt
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import desk_agent as ag  # noqa: E402
import desk_agent_budget as ab  # noqa: E402
import desk_agent_crm_store as crm_store  # noqa: E402
import desk_agent_hr_store as hr_store  # noqa: E402
import desk_agent_providers as prov  # noqa: E402
import desk_agent_settings as das  # noqa: E402
import desk_agent_store as store  # noqa: E402
import desk_db  # noqa: E402
import desk_gui_agent as dga  # noqa: E402
import desk_voice_ai as voice  # noqa: E402
import task_queue_automation as tqa  # noqa: E402

REAL_SAVED = ab.saved_budget_on              # the shared conftest replaces it for every test
NOW = dt.datetime.now(dt.timezone.utc)


@pytest.fixture
def desk(tmp_path, monkeypatch):
    """A throwaway Service Desk whose $5 budget is already overspent by Lexi's $9."""
    from lexi import spending
    path = str(tmp_path / "tickets_database" / desk_db.DEFAULT_DB_FILENAME)
    monkeypatch.setattr(desk_db, "default_db_path", lambda *a, **k: path)
    for m in (store, hr_store, crm_store):
        monkeypatch.setattr(m, "path", lambda m=m: str(tmp_path / f"no_{m.__name__}.db"))
        monkeypatch.setattr(m, "sync_shared", lambda *a, **k: {})
    monkeypatch.setattr(ab, "saved_budget_on", REAL_SAVED)
    monkeypatch.setattr(prov, "_key", lambda p: "k")
    desk_db.init_db(path)
    desk_db.set_settings(path, {"agent_monthly_budget_usd": 5, "agent_enabled": True, "agent_shadow": False,
                                "agent_provider": "claude_api"}, edition="solo")
    spending.record({"id": "sam", "name": "Sam", "role": "field_crew"}, "claude_api", "claude-sonnet-5-5", {"input": 100}, 9.0)
    return path


def settings(path):
    return desk_db.get_settings(path)


def test_it_is_on_by_default_and_shared_with_every_agent():
    assert das.DEFAULTS["agent_budget_on"] is True and ab.budget_on({}) and ab.budget_on(None)
    for m in (store, hr_store, crm_store):
        assert "agent_budget_on" in m.SHARED_KEYS
    import desk_tools
    assert "agent_budget_on" in Path(desk_tools.__file__).read_text(encoding="utf-8")


def test_on_everything_stops_at_the_budget(desk):
    from lexi import spending
    s = settings(desk)
    assert "budget is used up" in ag.why_not_run(desk, s, edition="solo", now=NOW, force=True)
    assert tqa.budget_left()[0] < 0 and voice.over_budget(desk, s) and spending.why_not({"id": "x", "role": "staff"})
    assert ag.spend(desk, s)["budget_usd"] == 5 and ag.spend(desk, s)["budget_on"] is True


def test_off_nothing_stops_at_it_and_the_spend_is_still_shown(desk, monkeypatch):
    from lexi import spending
    assert dga.save_budget_switch(False, "solo")[0]
    s = settings(desk)
    assert "budget" not in ag.why_not_run(desk, s, edition="solo", now=NOW, force=True)
    assert tqa.budget_left() == (float("inf"), float("inf"))
    assert not voice.over_budget(desk, s) and spending.why_not({"id": "x", "role": "staff"}) == ""
    sp = ag.spend(desk, s)
    assert sp["budget_usd"] == 0 and sp["budget_on"] is False and sp["spent_usd"] == pytest.approx(9.0)
    text = ab.current("solo")["text"]
    assert "about $9.00" in text and "budget is off" in text and " of $" not in text
    assert "$inf" not in spending.words({"id": "dee", "role": "owner"}) and "$9.00" in spending.words({"id": "dee", "role": "owner"})
    sent = []
    monkeypatch.setattr(ab, "send_fn", lambda *a: sent.append(a) or [("email", "o")])
    assert ab.check_and_alert(s, edition="solo") == [] and not sent


def test_off_a_task_queue_run_keeps_its_own_ceiling(desk, monkeypatch):
    dga.save_budget_switch(False, "solo")
    monkeypatch.setattr(tqa, "has_key", lambda *a, **k: True)
    monkeypatch.setattr(tqa, "_bearer_token", lambda *a, **k: "t")
    assert "budget" not in tqa.why_not_ready({}, {})
    left, _ = tqa.budget_left()
    assert min(left, tqa.DEFAULT_CONFIG["max_cost_per_run_usd"]) == tqa.DEFAULT_CONFIG["max_cost_per_run_usd"]


def test_off_lexis_limit_per_person_stays(desk):
    from lexi import spending
    dga.save_budget_switch(False, "solo")
    spending.set_limit(2)
    assert "allowance" in spending.why_not({"id": "sam", "role": "field_crew", "mode": "server"})


def test_off_covers_the_estimator_and_on_again_stops_it(desk):
    from estimator.agents import roles
    con = sqlite3.connect(":memory:")
    con.row_factory = sqlite3.Row
    con.execute("CREATE TABLE agent_budgets (company_id TEXT, daily_cents INT, monthly_cents INT)")
    con.execute("CREATE TABLE agent_usage (company_id TEXT, cost_micros INT, input_tokens INT, output_tokens INT, at TEXT)")
    con.execute("INSERT INTO agent_usage VALUES ('c', 90000000, 1, 1, ?)", (NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),))
    assert roles.budget_left(con, "c", NOW)[0] is False
    dga.save_budget_switch(False, "solo")
    assert roles.budget_left(con, "c", NOW) == (True, "")
    dga.save_budget_switch(True, "solo")
    assert roles.budget_left(con, "c", NOW)[0] is False


def test_it_stays_on_when_it_cant_be_read(monkeypatch, tmp_path):
    monkeypatch.setattr(desk_db, "default_db_path", lambda *a, **k: str(tmp_path / "none.db"))
    assert REAL_SAVED() is True

    def broken(*a, **k):
        raise OSError("locked")
    monkeypatch.setattr(desk_db, "default_db_path", broken)
    assert REAL_SAVED() is True


def test_the_box_on_the_small_business_tab(desk, monkeypatch):
    tk = pytest.importorskip("tkinter")
    from tkinter import messagebox
    said = []
    monkeypatch.setattr(messagebox, "showinfo", lambda t, m, **k: said.append(m))
    try:
        root = tk.Tk()
    except tk.TclError:
        pytest.skip("no display")
    root.withdraw()
    try:
        b = dga.build_agent_key_section(tk.Frame(root), "solo")["budget"]
        assert b["on"].get() and not any(w.instate(["disabled"]) for w in b["boxes"])
        b["on"].set(False)
        b["switch"]()
        assert settings(desk)["agent_budget_on"] is False and all(w.instate(["disabled"]) for w in b["boxes"])
        assert "Spend limits" in said[-1] and "budget is off" in b["forecast"].get()
        desk_db.set_settings(desk, {"agent_budget_on": True}, edition="solo")       # switched on in the app
        b["refresh"]()
        assert b["on"].get() and not any(w.instate(["disabled"]) for w in b["boxes"]) and "of $5" in b["forecast"].get()
    finally:
        root.destroy()


def test_the_pages_dont_show_of_zero_dollars_when_its_off():
    for rel in ("desk/index.html", "crm/index.html", "hr_admin/index.html", "jobs/index.html"):
        assert "st.budget_on === false" in (ROOT / rel).read_text(encoding="utf-8"), rel
    assert 'data-agb="agent_budget_on"' in (ROOT / "desk/index.html").read_text(encoding="utf-8")


def test_opus_cached_reading_costs_what_claude_charges():
    """platform.claude.com/docs pricing, 2026-12-25: $0.20 per 1M (0.05x), not 0.1x; Sonnet 5.5 $0.10; Haiku 5.5 $0.01."""
    for model, usd in (("claude-opus-5-5", 0.20), ("claude-sonnet-5-5", 0.10), ("claude-haiku-5-5", 0.01)):
        n = 50_000
        assert prov.token_cost(model, 0, 0, n, 0, {}) == pytest.approx(usd * n / 1e6), model
    assert "Claude Dec 25, 2026" in prov.PRICES_CHECKED
