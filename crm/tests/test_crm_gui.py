"""Desktop CRM tab. Needs a screen (Tk); skipped where there is none."""
import pytest

import crm_db
import crm_gui
import crm_service

tk = pytest.importorskip("tkinter")
from tkinter import ttk  # noqa: E402


@pytest.fixture
def tab(db_path):
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"no display: {exc}")
    root.withdraw()

    class App:
        pass
    app = App()
    app.root = root
    app.notebook = ttk.Notebook(root)
    app.notebook.pack()
    t = crm_gui.build_crm_tab(app, db_path=db_path)
    assert t is not None and app.notebook.tab(0, "text") == crm_gui.TAB_TITLE
    t.run_async = False
    yield t
    root.destroy()


def rows(tree):
    return [tree.item(i, "values") for i in tree.get_children()]


def test_home_shows_today_and_attention(tab, db_path):
    crm_service.schedule_followup(db_path, "CUST-0001", "2020-01-01", kind="call_back", note="ask about gutters")
    crm_service.create_request(db_path, "CUST-0002", "Crew left gate open", priority="Urgent")
    tab.refresh_home()
    today = rows(tab.today_tree)
    assert any(r[0] == "Follow-up (overdue)" and "Maria Torres" in r[1] for r in today)
    assert any("Crew left gate open" in r[2] for r in today)
    assert "thing(s) to do today" in tab.home_summary.cget("text")


def test_followup_done_from_home(tab, db_path):
    f = crm_service.schedule_followup(db_path, "CUST-0001", "2020-01-01")
    tab.refresh_home()
    iid = f"f{f['followup_id']}|CUST-0001"
    tab.today_tree.selection_set(iid)
    tab._followup_status("done")
    assert iid not in tab.today_tree.get_children()    # (the job check-in rule may add others)


def test_customers_search_and_profile(tab, db_path):
    tab.search_var.set("torres")
    tab.refresh_customers()
    assert [r[0] for r in rows(tab.customer_tree)] == ["Maria Torres (CUST-0001)"]
    tab.open_customer("CUST-0001")
    assert "Maria Torres" in tab.profile_title.cget("text")
    assert "Paid to date $100.00" in tab.profile_numbers.cget("text")
    assert any("Quote QTE-0001" in r[1] for r in rows(tab.timeline_tree))


def test_profile_actions_use_forms(tab, db_path, monkeypatch):
    tab.open_customer("CUST-0001")
    answers = iter([
        {"summary": "Asked about spring cleaning", "direction": "They called us"},
        {"title": "Window streaks", "priority": "High", "request_type": "", "assigned_to": "sam"},
        {"crm_status": "Active", "tags": "VIP, residential", "preferred_contact": "sms", "best_time": "mornings",
         "notes": ""},
    ])
    monkeypatch.setattr(tab, "_form", lambda *a, **k: next(answers))
    tab._log("call")
    tab._new_request()
    tab._edit_profile()
    timeline = rows(tab.timeline_tree)
    assert any("CALL from customer: Asked about spring cleaning" in r[1] for r in timeline)
    assert any("Window streaks" in r[1] for r in timeline)
    assert "Tags: vip, residential" in tab.profile_info.cget("text")
    assert any(r[2] == "Window streaks" and r[5] == "sam" for r in rows(tab.request_tree))


def test_draft_is_shown_not_sent(tab, db_path, monkeypatch):
    tab.open_customer("CUST-0001")
    monkeypatch.setattr(tab, "_form", lambda *a, **k: {"template": "(write my own)", "text": "Hi {first_name}!",
                                                        "channel": "sms"})
    shown = []
    monkeypatch.setattr(tab, "_show_draft", shown.append)
    tab._draft()
    assert shown and shown[0]["body"].startswith("Hi Maria") and shown[0]["channel"] == "sms"


def test_request_status_buttons(tab, db_path):
    r = crm_service.create_request(db_path, "CUST-0001", "Leaky faucet")
    tab.refresh_requests()
    tab.request_tree.selection_set(f"r{r['request_id']}|CUST-0001")
    tab._request_change(status="Resolved")
    assert crm_service.get_request(db_path, r["request_id"])["status"] == "Resolved"
    assert rows(tab.request_tree) == []          # resolved requests leave the Open list


def test_reports_and_csv(tab, db_path, monkeypatch, tmp_path):
    crm_service.create_request(db_path, "CUST-0001", "Leaky faucet")
    tab.report_kind.set("Open requests")
    tab.run_report()
    assert tab.report_title.cget("text")
    import crm_insights
    monkeypatch.setattr(crm_insights, "reports_dir", lambda: tmp_path)
    tab.save_report()
    assert "Saved" in tab.status.get() and list(tmp_path.glob("*.csv"))


def test_settings_round_trip(tab, db_path):
    tab.load_settings()
    assert tab.setting_vars["Urgent"].get() == "1"
    tab.setting_vars["Urgent"].set("2")
    tab.save_targets()
    assert crm_service.get_response_targets(db_path)["Urgent"] == 2
    tab.setting_vars["winback_months"].set("abc")
    tab.save_health()
    assert "not a number" in tab.status.get()
    first = tab.rule_tree.get_children()[0]
    tab.rule_tree.selection_set(first)
    tab._rule_toggle()
    assert tab.rule_tree.set(first, "on") == "off"


def test_errors_show_in_status_line(tab):
    tab.open_customer("CUST-9999")
    assert tab.status.get().startswith("Could not do that")
