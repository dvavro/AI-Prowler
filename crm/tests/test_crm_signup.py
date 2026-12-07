import json
import time

import pytest

import crm_sales
import crm_signup as su


@pytest.fixture(autouse=True)
def _fresh_limits():
    su.reset_limits()
    yield
    su.reset_limits()


def form(**kw):
    f = {"name": "Sam Patel", "company": "Desert Bloom Cafe", "email": "sam@desertbloom.com", "phone": "",
         "message": "Need windows cleaned", "website": "", "t": (time.time() - 30) * 1000}
    f.update(kw)
    return f


def leads(db):
    return crm_sales.list_leads(db, status="")


def test_off_until_turned_on(db_path):
    assert not su.is_on(db_path)
    info = su.page_info(db_path)
    assert info["on"] is False and set(info) == {"on", "business", "mode", "title", "intro", "button", "page"}
    # A fresh install's page is plain: nothing about any other business.
    assert info["page"] == {"brand": "", "website": "", "logo": "", "video": "", "who": [], "pictures": [], "faq": []}
    out = su.submit(db_path, form(), "1.1.1.1")
    assert not out["ok"] and leads(db_path) == []
    assert "ON" in su.set_on(db_path, True) and su.is_on(db_path)
    assert "OFF" in su.set_on(db_path, False) and not su.is_on(db_path)


def test_service_business_gets_a_lead_once(db_path):
    su.set_on(db_path, True)
    out = su.submit(db_path, form(), "1.1.1.1")
    assert out == {"ok": True, "message": su.THANKS, "saved": True}
    ls = leads(db_path)
    assert len(ls) == 1 and ls[0]["source"] == "website form" and ls[0]["email"] == "sam@desertbloom.com"
    # Same email again: same thank-you, no second lead (nobody learns who is already here).
    again = su.submit(db_path, form(name="Sam P", email="SAM@desertbloom.com"), "2.2.2.2")
    assert again["message"] == out["message"] and len(leads(db_path)) == 1


def test_software_sales_gets_a_trial(db_path):
    crm_sales.apply_setup(db_path, "software")
    su.set_on(db_path, True)
    assert su.page_info(db_path)["mode"] == "trial"
    assert su.submit(db_path, form(), "1.1.1.1")["ok"]
    ls = leads(db_path)
    assert len(ls) == 1 and ls[0]["source"] == "trial"


def test_page_words_and_trial_form_on_a_service_setup(db_path):
    crm_sales.apply_setup(db_path, "home_services")
    assert su.page_info(db_path)["mode"] == "lead"
    su.save_settings(db_path, "trial", "Try AI Prowler free", "Your AI helper.\n- Jobs and quotes\n- A CRM")
    info = su.page_info(db_path)
    assert info["mode"] == "trial" and info["title"] == "Try AI Prowler free" and "- A CRM" in info["intro"]
    assert su.settings(db_path)["kind"] == "trial"
    su.set_on(db_path, True)
    assert su.submit(db_path, form(), "1.1.1.1")["ok"]
    assert leads(db_path)[0]["source"] == "trial"
    su.save_settings(db_path, "", "", "")                      # back to the usual words
    assert su.page_info(db_path)["title"] == "Get in touch"
    for bad in (("nope", "", ""), ("", "x" * 81, ""), ("", "", "x" * 601)):
        try:
            su.save_settings(db_path, *bad)
        except Exception as e:
            assert "form type" in str(e) or "Keep the headline" in str(e)
        else:
            raise AssertionError(bad)


def test_page_extras_are_checked_and_kept(db_path):
    su.save_page(db_path, {"brand": "Acme Windows", "website": "https://acme.example", "button": "Sign me up",
                           "who": ["Homeowners", "", "Shops"], "pictures": [{"url": "https://acme.example/a.png",
                                                                            "caption": "Our van"}],
                           "faq": [{"q": "Do you clean skylights?", "a": "Yes."}, {"q": "no answer", "a": ""}],
                           "evil": "<script>"})
    info = su.page_info(db_path)
    assert info["business"] == "Acme Windows" and info["button"] == "Sign me up"
    p = info["page"]
    assert p["who"] == ["Homeowners", "Shops"] and len(p["faq"]) == 1 and "evil" not in p and "button" not in p
    for bad in ({"website": "http://acme.example"}, {"logo": "javascript:alert(1)"},
                {"pictures": [{"url": "https://x.example/a.png\" onerror=x"}]}, {"brand": "x" * 81}):
        try:
            su.save_page(db_path, bad)
        except Exception as e:
            assert "https://" in str(e) or "too long" in str(e)
        else:
            raise AssertionError(bad)
    su.save_page(db_path, {})                                   # empty again = plain page
    assert su.page_info(db_path)["page"]["faq"] == []


def test_robots_are_thanked_but_not_saved(db_path):
    su.set_on(db_path, True)
    assert su.submit(db_path, form(website="http://spam"), "1.1.1.1")["saved"] is False
    assert su.submit(db_path, form(t=time.time() * 1000), "1.1.1.2")["saved"] is False      # too fast
    assert su.submit(db_path, form(t=""), "1.1.1.3")["saved"] is False                      # no open time
    assert leads(db_path) == []


def test_checks_the_fields(db_path):
    su.set_on(db_path, True)
    assert not su.submit(db_path, form(name="", company=""), "a")["ok"]
    assert not su.submit(db_path, form(email="", phone=""), "b")["ok"]
    assert not su.submit(db_path, form(email="not-an-email"), "c")["ok"]
    assert not su.submit(db_path, form(email="", phone="12"), "d")["ok"]
    assert not su.submit(db_path, form(message="x" * 1001), "e")["ok"]
    assert su.submit(db_path, form(email="", phone="(602) 555-9999"), "f")["ok"]
    assert len(leads(db_path)) == 1


def test_limits(db_path):
    su.set_on(db_path, True)
    for i in range(5):
        assert su.submit(db_path, form(email=f"p{i}@x.com"), "9.9.9.9")["ok"]
    out = su.submit(db_path, form(email="p6@x.com"), "9.9.9.9")
    assert not out["ok"] and "Too many" in out["message"]
    assert su.submit(db_path, form(email="other@x.com"), "8.8.8.8")["ok"]          # someone else is fine


def test_handle_json(db_path):
    su.set_on(db_path, True)
    assert su.handle_json(b"not json", "1", db_path)[0] == 400
    status, ans = su.handle_json(json.dumps(form()).encode(), "1", db_path)
    assert status == 200 and ans["ok"]


def test_link_and_embed_code():
    url = su.link("https://ap-x.ai-prowler.com")
    assert url == "https://ap-x.ai-prowler.com/crm/signup"
    code = su.embed_code(url)
    assert code.startswith("<iframe") and url in code
    assert su.link("") == ""
