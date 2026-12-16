"""Business tab CRM section: app address, settings save/load, and the section itself."""
import json
import os
import sys

import pytest

APP = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if APP not in sys.path:
    sys.path.append(APP)            # desk_gui_links lives in AI-Prowler itself

import crm_gui_links as L  # noqa: E402
import crm_sales  # noqa: E402
from crm_db import CRMError  # noqa: E402


@pytest.fixture
def state_dir(tmp_path, monkeypatch):
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))
    return tmp_path


def test_crm_url_follows_remote_access(state_dir):
    assert L.crm_url({}) == ""
    assert L.crm_url({"tunnel_domain": "https://shop.example.com/"}) == "https://shop.example.com/crm/"
    (state_dir / "config.json").write_text(json.dumps({"tunnel_domain": "abc.example.net"}), encoding="utf-8")
    assert L.crm_url() == "https://abc.example.net/crm/"
    assert any("Remote Access" in n for n in L.notes({}))
    assert not any("Remote Access" in n for n in L.notes({"tunnel_domain": "x.example"}))


def test_settings_save_and_load(db_path, tmp_path):
    s = L.load_settings(db_path)
    assert s["business_name"] == "" and s["response_hours"]["Urgent"] == 1
    assert s["health"] == {"no_contact_days": 180, "overdue_invoice_days": 30,
                           "low_rating_days": 90, "winback_months": 12}
    assert [r["name"] for r in s["rules"]] == [
        "Check in after a completed job", "Follow up on an unanswered quote"]
    rules = [dict(r) for r in s["rules"]]
    rules[0].update(enabled=0, delay_days="5")
    rules[1].update(enabled=1, delay_days="10")
    folder = str(tmp_path / "signups")
    msg = L.save_settings(db_path, {"business_name": "Sparkle Windows", "business_type": "software",
                                    "review_link": "https://g.page/r/sparkle", "trial_folder": folder,
                                    "response_hours": {"Urgent": "2", "High": "6", "Normal": "24", "Low": "72"},
                                    "health": {"no_contact_days": "120", "overdue_invoice_days": "45",
                                               "low_rating_days": "60", "winback_months": "9"},
                                    "rules": rules})
    assert msg.startswith("CRM settings saved.")
    s = L.load_settings(db_path)
    assert s["business_name"] == "Sparkle Windows"
    assert s["business_type"] == "software"
    assert s["review_link"] == "https://g.page/r/sparkle"
    assert s["trial_folder"] == folder
    assert s["response_hours"]["Urgent"] == 2 and s["response_hours"]["High"] == 6
    assert s["health"] == {"no_contact_days": 120, "overdue_invoice_days": 45,
                           "low_rating_days": 60, "winback_months": 9}
    assert [(r["enabled"], r["delay_days"]) for r in s["rules"]] == [(0, 5), (1, 10)]
    assert [st["name"] for st in crm_sales.list_stages(db_path)][:3] == ["New lead", "Demo booked", "Trial"]


def test_bad_values_save_nothing(db_path):
    before = L.load_settings(db_path)
    bad_rules = [dict(r) for r in before["rules"]]
    bad_rules[0]["delay_days"] = "soon"
    for bad in ({"review_link": "g.page/r/x"}, {"response_hours": {"Urgent": "soon"}},
                {"response_hours": {"High": "0"}}, {"business_type": "rockets"},
                {"health": {"no_contact_days": "soon"}},
                {"health": {"winback_months": "0"}},
                {"rules": bad_rules},
                {"rules": [{"rule_id": 9999, "enabled": True, "delay_days": 1}]}):
        with pytest.raises(CRMError):
            L.save_settings(db_path, dict({"business_name": "Nope"}, **bad))
    after = L.load_settings(db_path)
    assert after["business_name"] == ""
    assert after["health"] == before["health"]
    assert [(r["enabled"], r["delay_days"]) for r in after["rules"]] == [
        (r["enabled"], r["delay_days"]) for r in before["rules"]]


def test_changing_type_keeps_existing_steps(db_path):
    crm_sales.apply_setup(db_path, "home_services")
    msg = L.save_settings(db_path, {"business_type": "software"})
    assert "stay as they are" in msg
    assert L.load_settings(db_path)["business_type"] == "software"
    assert [st["name"] for st in crm_sales.list_stages(db_path)][1] == "Contacted"


def test_section_builds_and_saves(db_path, state_dir):
    tk = pytest.importorskip("tkinter")
    from tkinter import ttk
    (state_dir / "config.json").write_text(json.dumps({"tunnel_domain": "abc.example.net"}), encoding="utf-8")
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"no display: {exc}")
    root.withdraw()
    try:
        class App:
            pass
        app = App()
        app.root = root
        app.status_var = tk.StringVar(value="Ready")
        parent = ttk.Frame(root)
        parent.pack()
        sec = L.build_section(app, parent, db=db_path)
        assert sec["url_var"].get() == "https://abc.example.net/crm/"
        sec["toggle"]()                                    # show settings: loads them
        assert sec["hours"]["Normal"].get() == "24"
        sec["settings"]["business_name"].set("Sparkle Windows")
        sec["type_box"].set(dict(L.BUSINESS_TYPES)["home_services"])
        sec["hours"]["Urgent"].set("3")
        sec["health"]["no_contact_days"].set("90")
        first_rule = next(iter(sec["rules"].values()))
        first_rule["enabled"].set(False)
        first_rule["delay_days"].set("4")
        assert sec["save"]() is True
        assert "saved" in sec["message"].get()
        s = L.load_settings(db_path)
        assert s["business_name"] == "Sparkle Windows" and s["response_hours"]["Urgent"] == 3
        assert s["health"]["no_contact_days"] == 90
        assert (s["rules"][0]["enabled"], s["rules"][0]["delay_days"]) == (0, 4)
        assert s["business_type"] == "home_services"
        sec["hours"]["Low"].set("never")
        assert sec["save"]() is False and "Low" in sec["message"].get()
        sec["toggle"]()                                    # hide again
    finally:
        root.destroy()


def test_settings_save_as_you_go(db_path, state_dir, monkeypatch):
    """2026-12-15 (David): "make the CRM settings save as you go instead of having to press save button"."""
    import time
    tk = pytest.importorskip("tkinter")
    from tkinter import ttk
    import crm_bid_mail
    monkeypatch.setattr(crm_bid_mail, "detect", lambda *a, **k: {"has_account": False, "say": "no Outlook here"})
    try:
        root = tk.Tk()
    except tk.TclError as exc:
        pytest.skip(f"no display: {exc}")
    root.withdraw()

    def wait():
        end = time.time() + (L.AUTOSAVE_MS / 1000) + 0.6
        while time.time() < end:
            root.update()
            time.sleep(0.02)
    try:
        class App:
            pass
        app = App()
        app.root = root
        app.status_var = tk.StringVar(value="Ready")
        parent = ttk.Frame(root)
        parent.pack()
        sec = L.build_section(app, parent, db=db_path)
        before = L.load_settings(db_path)
        sec["toggle"]()                                    # loading the saved values is not a change
        wait()
        assert L.load_settings(db_path) == before and sec["message"].get() == ""
        sec["settings"]["business_name"].set("Sparkle Windows")
        sec["hours"]["Urgent"].set("2")
        wait()                                             # no Save button: it saved itself
        s = L.load_settings(db_path)
        assert s["business_name"] == "Sparkle Windows" and s["response_hours"]["Urgent"] == 2
        assert sec["message"].get().startswith("✓")
        first_rule = next(iter(sec["rules"].values()))
        first_rule["delay_days"].set("5")
        wait()
        assert L.load_settings(db_path)["rules"][0]["delay_days"] == 5
        sec["hours"]["Low"].set("never")                   # can't be saved yet: says so, keeps the rest
        wait()
        assert "Not saved yet" in sec["message"].get() and L.load_settings(db_path)["response_hours"]["Low"] == 72
        sec["hours"]["Low"].set("48")
        wait()
        assert L.load_settings(db_path)["response_hours"]["Low"] == 48
        m = sec["mail"]                                    # the Scout bid email setup saves itself too
        m["user"].set("bids.example@gmail.com")
        m["via"].set("outlook")
        m["folder"].set("Bids")
        wait()
        mb = crm_bid_mail.mailbox_info(db_path)
        assert mb["user"] == "bids.example@gmail.com" and mb["via"] == "outlook" and mb["folder"] == "Bids" and mb["move"]
        m["move"].set(False)
        wait()
        assert crm_bid_mail.mailbox_info(db_path)["move"] is False
        m["via"].set("imap")
        m["password"].set("abcd efgh")                     # half an app password: not saved yet
        wait()
        assert "Not saved yet" in sec["mail_message"].get() and crm_bid_mail.mailbox_info(db_path)["via"] == "outlook"
        m["password"].set("abcd efgh ijkl mnop")
        wait()
        assert crm_bid_mail.mailbox_info(db_path)["via"] == "imap"
        sec["toggle"]()
    finally:
        root.destroy()
