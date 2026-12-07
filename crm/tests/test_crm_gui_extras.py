"""Desktop Dates and setup window, and Seasonal reminders window. Needs Tk; skipped where there is none."""
import datetime
import sqlite3

import pytest

import crm_gui
import crm_gui_extras as gx
import crm_sales

tk = pytest.importorskip("tkinter")
from tkinter import ttk  # noqa: E402

TODAY = datetime.date.today()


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
    t.run_async = False
    yield t
    root.destroy()


def rows(tree):
    return [tree.item(i, "values") for i in tree.get_children()]


def answers(monkeypatch, tab, *forms):
    it = iter(forms)
    monkeypatch.setattr(tab, "_form", lambda *a, **k: next(it))


def test_dates_reminders_and_setup_checklist(tab, db_path, monkeypatch):
    g = tab.growth
    crm_sales.apply_setup(db_path, "software")
    did = crm_sales.add_deal(db_path, "Desert Bloom Cafe", customer_id="CUST-0001", value=99)["deal_id"]
    w = gx.deal_account(g, did)
    assert rows(w.rem) == [] and rows(w.onb) == []
    demo = (TODAY - datetime.timedelta(days=3)).isoformat()
    answers(monkeypatch, tab, {"demo_date": demo, "trial_start": "", "trial_end": "", "live_date": "",
                               "renewal_date": "", "plan": "Pro"}, {"title": "Set up text messages"})
    w.set_dates()
    assert rows(w.rem)[0][0].startswith("Check in after the demo")
    g.refresh_sales()
    todo = [t for t in g.todo.values() if t.get("task_id")]
    assert todo and todo[0]["deal_id"] == did
    w.rem.selection_set(w.rem.get_children()[0])
    w.task()
    assert rows(w.rem) == []
    w.start()
    assert len(rows(w.onb)) == 5
    w.onb.selection_set(w.onb.get_children()[0])
    w.tick()
    assert rows(w.onb)[0][1] == "✓ Done"
    w.add_step()
    assert rows(w.onb)[-1][0] == "Set up text messages"
    w.win.destroy()


def test_seasonal_window(tab, db_path, monkeypatch):
    g = tab.growth
    conn = sqlite3.connect(db_path)
    conn.execute("INSERT INTO jobs VALUES ('JOB-0203','CUST-0002',?,'Pressure washing','Completed',400)",
                 ((TODAY - datetime.timedelta(days=200)).isoformat(),))
    conn.commit()
    conn.close()
    w = gx.seasonal(g)
    month = ["January", "February", "March", "April", "May", "June", "July", "August", "September", "October",
             "November", "December"][TODAY.month - 1]
    answers(monkeypatch, tab, {"service_type": "Pressure washing", "month": month, "day": "1", "text": ""})
    w.new()
    assert rows(w.tree)[0][2] == "Ready now"
    w.tree.selection_set(w.tree.get_children()[0])
    assert [p["customer_id"] for p in w.who()] == ["CUST-0002"]
    w.make()
    assert rows(w.tree)[0][2].startswith("Next:")
    assert any("Pressure washing" in c["name"] for c in g.camps.values())
    w.tree.selection_set(w.tree.get_children()[0])
    w.on_off()
    assert rows(w.tree)[0][2] == "Turned off"
    w.win.destroy()


def test_products_window(tab, db_path, monkeypatch):
    g = tab.growth
    crm_sales.apply_setup(db_path, "software")
    w = gx.products(g)
    answers(monkeypatch, tab, {"name": "AI Prowler Pro", "price": "$99", "how": "Monthly"},
            {"name": "AI Prowler Pro", "price": "129", "how": "Yearly"})
    w.add()
    assert rows(w.tree) == [("AI Prowler Pro", "$99.00", "Monthly", "On")]
    w.tree.selection_set(w.tree.get_children()[0])
    w.change()
    assert rows(w.tree)[0][1:3] == ("$129.00", "Yearly")
    w.tree.selection_set(w.tree.get_children()[0])
    w.on_off()
    assert rows(w.tree)[0][3] == "Off"
    assert crm_sales.list_products(db_path) == []
    w.win.destroy()


def test_trials_window_and_save_all_messages(tab, db_path, monkeypatch, tmp_path):
    import crm_marketing as mk
    g = tab.growth
    w = gx.trials(g)
    answers(monkeypatch, tab, {"name": "Sam Patel", "email": "sam@x.com", "phone": "", "company": "",
                               "start": "", "plan": ""})
    w.add_one()
    assert "Added Sam Patel" in w.result.get()
    f = tmp_path / "signups.csv"
    f.write_text("Name,Email\nAna Ruiz,ana@x.com\nSam,sam@x.com\nBad,\n", encoding="utf-8")
    w.bring_in(str(f))
    assert w.result.get().startswith("1 new sign-up added, 1 already here, 1 row could not be used")
    assert "Row 4" in w.result.get()
    w.win.destroy()
    lst = mk.save_list(db_path, "Trials", "leads", filters={"source": "trial"})
    camp = mk.save_campaign(db_path, "Trial tips", list_id=lst["list_id"], text="Hi {first_name}", channel="email",
                            subject="Tips")
    mk.build_drafts(db_path, camp["campaign_id"])
    out = tmp_path / "messages.csv"
    gx.save_messages(g, camp["campaign_id"], path=str(out))
    text = out.read_text(encoding="utf-8-sig")
    assert text.startswith("Name,Send by,To,Subject,Message") and "ana@x.com" in text and "sam@x.com" in text
    gx.all_sent(g, camp["campaign_id"])
    assert {d["status"] for d in mk.list_drafts(db_path, camp["campaign_id"])} == {"sent"}
