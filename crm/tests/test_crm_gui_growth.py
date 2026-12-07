"""Desktop Sales and Marketing pages. Needs a screen (Tk); skipped where there is none."""
import pytest

import crm_db
import crm_gui
import crm_gui_growth
import crm_marketing as mk
import crm_sales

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
    assert t is not None and t.growth is not None
    t.run_async = False
    yield t
    root.destroy()


def rows(tree):
    return [tree.item(i, "values") for i in tree.get_children()]


def answers(monkeypatch, tab, *forms):
    it = iter(forms)
    monkeypatch.setattr(tab, "_form", lambda *a, **k: next(it))


def test_pages_are_there(tab):
    titles = [tab.pages.tab(i, "text") for i in range(len(tab.pages.tabs()))]
    assert titles[:4] == ["🏠 Home", "👤 Customers", "💰 Sales", "📣 Marketing"]


def test_setup_lead_deal_and_won(tab, db_path, monkeypatch):
    g = tab.growth
    g.refresh_sales()
    assert g._setup_shown
    g.choose_setup("software")
    assert not g._setup_shown
    answers(monkeypatch, tab, {"name": "Dana Smith", "phone": "480-555-0100", "email": "", "company": "",
                               "interest": "AI Prowler", "source": "website", "referrer": ""})
    g.new_lead()
    assert any(r[0] == "Dana Smith" and r[1] == "AI Prowler" for r in rows(g.lead_tree))
    lead_iid = [i for i, l in g.leads.items() if l["name"] == "Dana Smith"][0]
    g.lead_tree.selection_set(lead_iid)
    answers(monkeypatch, tab, {"title": "Pro plan", "value": "500", "product": "None", "next_step": "Book a demo",
                               "when": "tomorrow"})
    g.lead_deal()
    deal_iid = [i for i, d in g.deals.items() if d["title"] == "Pro plan"][0]
    assert g.deals[deal_iid]["value"] == 500 and g.deals[deal_iid]["next_step"] == "Book a demo"
    g.deal_tree.selection_set(deal_iid)
    g.deal_won()
    assert deal_iid not in g.deals
    assert [d["title"] for d in crm_sales.list_deals(db_path, status="won")] == ["Pro plan"]
    assert "Won this month $500.00 (1)" in g.sales_summary.cget("text")


def test_new_deal_for_customer_then_lost(tab, db_path, monkeypatch):
    g = tab.growth
    g.choose_setup("home_services")
    answers(monkeypatch, tab, {"who": "torres", "title": "Gutters", "value": "200", "next_step": "",
                               "when": "tomorrow"})
    g.new_deal()
    iid = [i for i, d in g.deals.items() if d["title"] == "Gutters"][0]
    assert g.deals[iid]["customer_id"] == "CUST-0001"
    g.deal_tree.selection_set(iid)
    answers(monkeypatch, tab, {"why": "Price"})
    g.deal_lost()
    assert iid not in g.deals
    assert crm_sales.list_deals(db_path, status="lost")[0]["lost_reason"] == "Price"


def test_find_customer(tab):
    g = tab.growth
    assert g.find_customer("cust-0002")[0] == "CUST-0002"
    assert g.find_customer("Torres") == ("CUST-0001", "Maria Torres")
    with pytest.raises(crm_db.CRMError):
        g.find_customer("nobody-like-this")


def test_lead_becomes_existing_customer(tab, db_path, monkeypatch):
    g = tab.growth
    monkeypatch.setattr(crm_gui_growth, "_creator", lambda: None)
    lead = crm_sales.add_lead(db_path, "Mike Lee", phone="602-555-0202")
    g.refresh_sales()
    g.lead_tree.selection_set(f"l{lead['lead_id']}")
    answers(monkeypatch, tab, {"who": "CUST-0002"})
    g.lead_convert()
    assert crm_sales.get_lead(db_path, lead["lead_id"])["customer_id"] == "CUST-0002"
    assert f"l{lead['lead_id']}" not in g.leads


def test_group_message_only_drafts(tab, db_path, monkeypatch):
    g = tab.growth
    shown = []
    monkeypatch.setattr(g, "_messages_window", shown.append)
    g.make_group_message("everyone", "Hi {first_name}, spring is here!", name="Spring", channel="sms")
    assert shown and shown[0]["campaign"]["name"] == "Spring"
    drafts = shown[0]["drafts"]
    assert drafts and {d["status"] for d in drafts} <= {"ready", "blocked"}
    ready = [d for d in drafts if d["status"] == "ready"]
    assert ready and "spring is here" in ready[0]["body"] and "{first_name}" not in ready[0]["body"]
    g.mark_message(ready[0]["draft_id"], "sent")
    row = [r for r in rows(g.camp_tree) if r[0] == "Spring"][0]
    assert "1 sent" in row[3]


def test_plan_make_and_approve(tab, db_path, monkeypatch):
    g = tab.growth
    shown = []
    monkeypatch.setattr(g, "_plan_window", shown.append)
    answers(monkeypatch, tab, {"plan": "", "start": "Today", "budget": "150"})
    g.new_plan()
    assert shown and shown[0]["plan"]["status"] == "draft" and shown[0]["steps"]
    pid = shown[0]["plan"]["plan_id"]
    assert any(r[1] == "Waiting for approval" for r in rows(g.plan_tree))
    g.plan_tree.selection_set(f"p{pid}")
    g.plan_approve()
    assert any(r[1] == "Running" for r in rows(g.plan_tree))
    assert mk.get_plan(db_path, pid)["status"] == "approved"


def test_referral_drafts_thank_you(tab, monkeypatch):
    g = tab.growth
    answers(monkeypatch, tab, {"referrer": "CUST-0001", "referred": "CUST-0002"})
    shown = []
    monkeypatch.setattr(tab, "_show_draft", shown.append)
    g.referral()
    assert shown and shown[0]["body"]


def test_results_on_reports_page(tab, db_path, monkeypatch, tmp_path):
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))
    crm_sales.apply_setup(db_path, "home_services")
    d = crm_sales.add_deal(db_path, "Gutters", customer_id="CUST-0001", value=300)
    crm_sales.update_deal(db_path, d["deal_id"], stage="Won")
    labels = [lbl for _k, lbl in crm_gui.REPORT_KINDS]
    for label in ("Sales: won and lost", "Marketing: what each group message brought in"):
        assert label in labels
    tab.report_kind.set("Sales: won and lost")
    tab.run_report()
    assert tab.report_title.cget("text").startswith("Won and lost deals")
    assert "Win rate 100%" in tab.report_note.cget("text")
    tab.save_report()
    saved = list((tmp_path / "crm_reports").glob("growth_win_rate_*.csv"))
    assert len(saved) == 1
    tab.report_kind.set("Marketing: what each group message brought in")
    tab.run_report()
    assert tab.report_title.cget("text") == "What each group message brought in"


def test_review_link_asked_once(tab, db_path, monkeypatch):
    g = tab.growth
    g.refresh_marketing()
    answers(monkeypatch, tab, {"link": "https://g.page/r/example/review"})
    g.reviews()
    assert mk.get_review_link(db_path) == "https://g.page/r/example/review"
    assert "review" in tab.status.get().lower()
