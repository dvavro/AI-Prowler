"""The Twilio setup wizard (desk_twilio_wizard) against the pretend Twilio (desk_twilio_fake) — no Twilio account,
no network, nothing charged (2026-12-03, David: "We will need testing for this without actually creating a twillo
account")."""
from __future__ import annotations

import json
from email.message import EmailMessage

import pytest

import desk_twilio_api as api
import desk_twilio_fake as fake_mod
import desk_twilio_wizard as tw

SID = "AC" + "1234567890abcdef" * 2
TOKEN = "fedcba0987654321" * 2              # shaped like a real auth token: 32 hex characters
BASE = "https://biz.example.com"

DETAILS = {
    "business_name": "Vavro Field Services LLC", "business_type": "PRIVATE_PROFIT", "ein": "12-3456789",
    "website": "https://vavrofield.example.com", "street": "1500 Shadow Pines Dr", "city": "New Smyrna Beach",
    "state": "FL", "zip": "32168", "contact_first": "David", "contact_last": "Vavro",
    "contact_email": "david@example.com", "contact_phone": "+13865550100", "notification_email": "david@example.com",
    "privacy_url": "https://vavrofield.example.com/privacy", "terms_url": "https://vavrofield.example.com/terms",
    "use_case": "Appointment reminders", "sample_message": "Vavro: see you Tue 9am. Reply STOP to opt out.",
    "opt_in_type": "WEB_FORM", "opt_in_urls": "https://vavrofield.example.com/optin.png", "volume": "1,000",
}


@pytest.fixture
def env(tmp_path):
    fake = fake_mod.FakeTwilio(accounts={})
    fake.add_account(SID, TOKEN)
    sent = []
    groups, desk = {}, {}             # Texting / Service Desk switches; the Service Desk's Phone tab settings

    def send(to, subject, body, paths):
        sent.append({"to": to, "subject": subject, "body": body, "paths": list(paths)})
        return to

    def make(**kw):
        kw.setdefault("transport", fake)
        kw.setdefault("base_url_fn", lambda: BASE)
        kw.setdefault("send_fn", send)
        kw.setdefault("desk_settings_fn", lambda: desk)
        kw.setdefault("group_fn", lambda g: groups.get(g, False))
        kw.setdefault("set_group_fn", groups.__setitem__)
        kw.setdefault("business_fn", lambda: {})
        return tw.Wizard(tmp_path, **kw)

    return {"home": tmp_path, "fake": fake, "make": make, "sent": sent, "groups": groups, "desk": desk}


def _ready_number(env):
    w = env["make"]()
    assert w.save_keys(SID, TOKEN)["ok"]
    env["fake"].upgrade(SID)
    assert w.check_upgrade()["ok"]
    nums = w.find_numbers("toll_free")["numbers"]
    assert w.buy_number(nums[0]["number"], "toll_free", confirm=True)["ok"]
    return w


# ── the client ─────────────────────────────────────────────────────────────────

def test_wrong_keys_are_refused_in_plain_words(env):
    w = env["make"]()
    r = w.save_keys(SID, "0" * 32)
    assert not r["ok"] and "didn't accept" in r["msg"]
    assert not (env["home"] / "config.json").exists()


def test_a_bad_account_sid_is_caught_before_asking_twilio(env):
    w = env["make"]()
    assert not w.set_account_sid("SK123")["ok"]
    assert not env["fake"].calls


def test_client_never_shows_the_token():
    c = api.TwilioClient(SID, TOKEN, transport=fake_mod.FakeTwilio())
    assert TOKEN not in repr(c)


def test_network_trouble_is_a_twilio_error():
    def boom(*a, **k):
        raise OSError("no route to host")
    with pytest.raises(api.TwilioError, match="couldn't reach Twilio"):
        api.TwilioClient(SID, TOKEN, transport=boom).account()


# ── the eight steps ────────────────────────────────────────────────────────────

def test_the_whole_setup_with_the_pretend_twilio(env):
    fake, w = env["fake"], env["make"]()
    assert w.next_step() == "account"

    r = w.save_keys(SID, TOKEN)
    assert r["ok"] and "trial" in r["msg"]
    cfg = json.loads((env["home"] / "config.json").read_text())
    assert cfg["twilio_account_sid"] == SID and cfg["twilio_auth_token"] == TOKEN and cfg["sms_provider"] == "twilio"
    assert w.next_step() == "upgrade"

    assert not w.check_upgrade()["ok"]                      # still a trial
    fake.upgrade(SID)
    r = w.check_upgrade()
    assert r["ok"] and "$20.00" in r["msg"]

    found = w.find_numbers("toll_free")
    assert found["ok"] and len(found["numbers"]) == 5
    pick = found["numbers"][0]["number"]
    ask = w.buy_number(pick, "toll_free")
    assert not ask["ok"] and "$2.15 a month" in ask["confirm"] and not fake.numbers   # nothing bought without a yes
    r = w.buy_number(pick, "toll_free", confirm=True)
    assert r["ok"] and "already come to AI-Prowler" in r["msg"]
    rec = next(iter(fake.numbers.values()))
    assert rec["voice_url"] == f"{BASE}/voice-webhook" and rec["sms_url"] == f"{BASE}/sms-webhook"
    assert rec["status_callback"] == f"{BASE}/voice-status"         # missed / dropped calls get logged
    assert json.loads((env["home"] / "config.json").read_text())["twilio_from_number"] == pick
    assert [s["state"] for s in w.steps()][:6] == ["done"] * 5 + ["next"]

    assert w.save_details(DETAILS)["ok"]
    ask = w.submit_texting()
    assert not ask["ok"] and "Submit texting approval" in ask["confirm"] and not fake.verifications
    r = w.submit_texting(confirm=True)
    assert r["ok"]
    hh = w.state["verification_sid"]
    sent = fake.verifications[hh]
    assert sent["business_registration_number"] == "123456789" and sent["privacy_policy_url"].endswith("/privacy")
    assert next(s for s in w.steps() if s["id"] == "texting")["state"] == "waiting"

    fake.review(hh, approve=False, reason="Opt-in image doesn't show consent wording")
    r = w.check_texting()
    assert not r["ok"] and "Opt-in image" in r["msg"]
    assert next(s for s in w.steps() if s["id"] == "texting")["state"] == "next"
    w.save_details(dict(DETAILS, opt_in_urls="https://vavrofield.example.com/optin-with-wording.png"))
    r = w.submit_texting(confirm=True)
    assert r["ok"] and w.state["verification_sid"] == hh           # an edit of the same verification
    assert fake.verifications[hh]["status"] == "PENDING_REVIEW"
    fake.review(hh, approve=True)
    assert w.check_texting()["ok"]

    assert w.confirm_voice_box()["ok"]
    assert w.create_alert("$50")["ok"]
    trig = next(iter(fake.triggers.values()))
    assert trig["trigger_value"] == "50.00" and trig["callback_url"] == BASE + tw.ALERT_PATH
    assert w.next_step() == "desk" and not w.all_done()

    r = w.check_desk()                                     # 9: texting and the Service Desk start switched off
    assert not r["ok"] and "switched off" in r["msg"]
    by = {c["id"]: c for c in r["checks"]}
    assert by["sms_number"]["ok"] and by["calls"]["ok"] and by["carriers"]["ok"]
    assert by["sms_whatsapp"]["fix"] == "sms_whatsapp" and by["service_desk"]["fix"] == "service_desk"
    assert not by["assistant"]["need"] and not by["transfer"]["need"]       # good to know, never blocking
    assert "restarts" in w.fix_desk("sms_whatsapp")["msg"]
    assert w.fix_desk("service_desk")["ok"] and env["groups"] == {"sms_whatsapp": True, "service_desk": True}
    assert w.check_desk()["ok"]
    assert env["desk"].get("voice_mode") is None                 # the phone assistant is never switched on here
    assert w.all_done() and w.next_step() == ""
    assert w.refresh()["ok"]


def test_the_token_is_never_in_the_wizards_own_files(env):
    w = _ready_number(env)
    w.add_mail_text(f"my token is {TOKEN}")
    text = (env["home"] / "twilio_wizard" / "state.json").read_text()
    assert TOKEN not in text and SID in text


def test_the_wizard_picks_up_where_it_left_off(env):
    _ready_number(env)
    again = env["make"]()
    assert again.state["number_sid"] and again.next_step() == "texting"


def test_steps_are_only_done_when_twilio_says_so(env):
    w = _ready_number(env)
    env["fake"].numbers[w.state["number_sid"]]["voice_url"] = "https://elsewhere.example.com/voice"
    assert not w.check_wiring()["ok"] and next(s for s in w.steps() if s["id"] == "wiring")["state"] == "next"
    r = w.wire()
    assert r["ok"] and env["fake"].numbers[w.state["number_sid"]]["voice_url"] == f"{BASE}/voice-webhook"


def test_wiring_needs_a_public_address(env):
    w = env["make"](base_url_fn=lambda: "")
    w.save_keys(SID, TOKEN)
    env["fake"].upgrade(SID)
    w.check_upgrade()
    n = w.find_numbers()["numbers"][0]["number"]
    assert w.buy_number(n, confirm=True)["ok"] and not w.state["wired"]
    r = w.wire()
    assert not r["ok"] and "Remote Access" in r["msg"]


def test_a_trial_cant_get_texting_approved(env):
    w = env["make"]()
    w.save_keys(SID, TOKEN)
    n = w.find_numbers()["numbers"][0]["number"]
    w.buy_number(n, confirm=True)
    w.save_details(DETAILS)
    r = w.submit_texting(confirm=True)
    assert not r["ok"] and "Upgrade" in r["msg"]


LOCAL = dict(DETAILS, legal_form="Limited Liability Corporation", industry="PROFESSIONAL_SERVICES",
             rep_title="Owner", rep_position="CEO")


def _local_number(env):
    w = env["make"]()
    w.save_keys(SID, TOKEN)
    env["fake"].upgrade(SID)
    w.check_upgrade()
    assert not w.find_numbers("local", "38")["ok"]
    found = w.find_numbers("local", "386")
    assert found["ok"] and "New Smyrna Beach" in found["numbers"][0]["place"]
    assert "$1.15" in w.buy_number(found["numbers"][0]["number"], "local")["confirm"]
    assert w.buy_number(found["numbers"][0]["number"], "local", confirm=True)["ok"]
    return w


def _texting(w):
    return next(s for s in w.steps() if s["id"] == "texting")


def test_a_local_number_registers_for_texting_in_two_paid_steps(env):
    fake, w = env["fake"], _local_number(env)
    assert _texting(w)["state"] == "next" and "$4.50" in _texting(w)["detail"]
    r = w.save_details(DETAILS)                                   # the carriers' extra questions for a local number
    assert not r["ok"] and any("kind of company" in p for p in r["problems"])
    assert w.save_details(LOCAL)["ok"]

    ask = w.submit_texting()                                      # 1) the business (brand) — asks, with the price
    assert not ask["ok"] and "$4.50" in ask["confirm"] and "$15" in ask["confirm"]
    assert not fake.brands and not fake.bundles                   # nothing made without a yes
    r = w.submit_texting(confirm=True)
    assert r["ok"] and "confirm the brand" in r["msg"]
    (bn, brand), = fake.brands.items()
    assert brand["skip_automatic_sec_vet"] is True                # Low-Volume Standard
    profile = fake.bundles[brand["customer_profile_bundle_sid"]]
    assert profile["kind"] == "CustomerProfiles" and profile["policy_sid"] == tw.PROFILE_POLICY
    eus = {fake.end_users[s]["type"]: fake.end_users[s]["attributes"] for s in profile["assigned"] if s in fake.end_users}
    biz, rep = eus["customer_profile_business_information"], eus["authorized_representative_1"]
    assert biz["business_type"] == "Limited Liability Corporation" and biz["business_registration_number"] == "123456789"
    assert biz["business_identity"] == "direct_customer" and biz["business_industry"] == "PROFESSIONAL_SERVICES"
    assert rep["phone_number"] == "+13865550100" and rep["business_title"] == "Owner" and rep["job_position"] == "CEO"
    address = fake.addresses[next(iter(fake.addresses))]
    assert (address["City"], address["Region"], address["PostalCode"]) == ("New Smyrna Beach", "FL", "32168")
    a2p = fake.bundles[brand["a2p_profile_bundle_sid"]]
    a2p_eu = next(fake.end_users[s]["attributes"] for s in a2p["assigned"] if s in fake.end_users)
    assert a2p["policy_sid"] == tw.A2P_POLICY and a2p_eu == {"company_type": "private",
                                                              "brand_contact_email": "david@example.com"}
    assert _texting(w)["state"] == "waiting"
    assert "Already" in w.submit_texting(confirm=True)["msg"] and len(fake.brands) == 1

    fake.review_brand(bn)                                         # 2) approved → the campaign
    r = w.check_texting()
    assert not r["ok"] and "submit the texting campaign" in r["msg"] and _texting(w)["state"] == "next"
    ask = w.submit_texting()
    assert "$15" in ask["confirm"] and "$1.50 a month" in ask["confirm"] and not fake.campaigns
    r = w.submit_texting(confirm=True)
    assert r["ok"]
    (mg, svc), = fake.services.items()
    assert svc["numbers"] == [w.state["number_sid"]] and svc["inbound_request_url"] == BASE + "/sms-webhook"
    assert svc["use_inbound_webhook_on_number"] is True           # the number's own webhook keeps answering
    (qe, camp), = fake.campaigns.items()
    assert camp["us_app_to_person_usecase"] == "LOW_VOLUME" and len(camp["message_samples"]) == 2
    assert "consent box" in camp["message_flow"] and "optin.png" in camp["message_flow"]
    assert camp["has_embedded_links"] is False and camp["has_embedded_phone"] is False
    assert _texting(w)["state"] == "waiting"

    fake.review_campaign(qe)
    assert w.check_texting()["ok"] and _texting(w)["state"] == "done"
    env["groups"].update(sms_whatsapp=True, service_desk=True)
    by = {c["id"]: c for c in w.check_desk()["checks"]}
    assert by["carriers"]["ok"]


def test_rejected_brand_and_campaign_are_fixed_and_resubmitted(env):
    fake, w = env["fake"], _local_number(env)
    w.save_details(LOCAL)
    w.submit_texting(confirm=True)
    bn = next(iter(fake.brands))
    fake.review_brand(bn, approve=False, reason="TAX_ID: the EIN doesn't match the business name")
    r = w.check_texting()
    assert not r["ok"] and "EIN doesn't match" in r["msg"] and _texting(w)["state"] == "next"
    w.save_details(dict(LOCAL, ein="98-7654321"))
    assert "Resubmit" in w.submit_texting()["confirm"]
    assert w.submit_texting(confirm=True)["ok"] and fake.brands[bn]["status"] == "PENDING" and len(fake.brands) == 1
    biz = next(e["attributes"] for e in fake.end_users.values() if e["type"] == "customer_profile_business_information")
    assert biz["business_registration_number"] == "987654321"     # the same profile, corrected

    fake.review_brand(bn)
    w.check_texting()
    w.submit_texting(confirm=True)
    qe = next(iter(fake.campaigns))
    fake.review_campaign(qe, approve=False, reason="Opt-in isn't clear")
    r = w.check_texting()
    assert not r["ok"] and "Opt-in isn't clear" in r["msg"]
    assert "removed first" in w.submit_texting()["confirm"]
    assert w.submit_texting(confirm=True)["ok"]
    assert qe not in fake.campaigns and len(fake.campaigns) == 1 and len(fake.services) == 1


def test_an_existing_business_profile_is_reused(env):
    fake, w = env["fake"], _local_number(env)
    fake.bundles["BU" + "9" * 32] = {"sid": "BU" + "9" * 32, "kind": "CustomerProfiles", "status": "twilio-approved",
                                     "policy_sid": tw.PROFILE_POLICY, "assigned": [], "email": "x@y.z"}
    w.save_details(LOCAL)
    assert w.submit_texting(confirm=True)["ok"]
    assert [b for b in fake.bundles.values() if b["kind"] == "CustomerProfiles"] == [fake.bundles["BU" + "9" * 32]]
    assert next(iter(fake.brands.values()))["customer_profile_bundle_sid"] == "BU" + "9" * 32
    assert w.state["tendlc"]["profile_reused"] is True


def test_an_incomplete_business_profile_is_explained_and_costs_nothing(env, monkeypatch):
    fake, w = env["fake"], _local_number(env)
    monkeypatch.setattr(fake, "_evaluate", lambda b: ["Authorized representative"] if b["kind"] == "CustomerProfiles"
                        else [])
    w.save_details(LOCAL)
    r = w.submit_texting(confirm=True)
    assert not r["ok"] and "Authorized representative" in r["msg"] and "nothing was charged" in r["msg"]
    assert not fake.brands and not w.state["tendlc"].get("brand_sid")


def test_sole_proprietors_and_public_companies_use_the_console(env):
    fake, w = env["fake"], _local_number(env)
    w.save_details(dict(LOCAL, business_type="SOLE_PROPRIETOR", ein=""))
    assert _texting(w)["state"] == "manual" and "Sole proprietor" in _texting(w)["detail"]
    assert "Sole proprietor" in w.submit_texting(confirm=True)["msg"] and not fake.bundles
    w.save_details(dict(LOCAL, business_type="PUBLIC_PROFIT"))
    assert "ticker" in w.submit_texting(confirm=True)["msg"]


def test_a_number_already_in_another_messaging_service_is_explained(env):
    fake, w = env["fake"], _local_number(env)
    fake.services["MG" + "1" * 32] = {"sid": "MG" + "1" * 32, "numbers": [w.state["number_sid"]]}
    w.save_details(LOCAL)
    w.submit_texting(confirm=True)
    fake.review_brand(next(iter(fake.brands)))
    w.check_texting()
    r = w.submit_texting(confirm=True)
    assert not r["ok"] and "already in another Messaging Service" in r["msg"]


def test_local_registration_walks_through_in_practice(tmp_path):
    w = tw.Wizard(tmp_path, practice=True)
    w.save_keys(fake_mod.PRACTICE_SID, fake_mod.PRACTICE_TOKEN)
    w.check_upgrade(), w.check_upgrade()
    n = w.find_numbers("local", "386")["numbers"][0]["number"]
    w.buy_number(n, "local", confirm=True)
    w.save_details(LOCAL)
    assert w.submit_texting(confirm=True)["ok"]
    w.check_texting()
    w.check_texting()                                       # the pretend brand approves after a couple of looks
    assert w.submit_texting(confirm=True)["ok"]
    w.check_texting()
    assert w.check_texting()["ok"] and _texting(w)["state"] == "done"
    assert not (tmp_path / "twilio_wizard" / "state.json").exists()


def test_no_numbers_in_that_area_code(env):
    w = env["make"]()
    w.save_keys(SID, TOKEN)
    r = w.find_numbers("local", "000")
    assert not r["ok"] and "another area code" in r["msg"]


def test_business_details_are_checked_before_submitting(env):
    probs = tw.Wizard.check_details(dict(DETAILS, ein="", terms_url=DETAILS["privacy_url"],
                                         sample_message="See you Tuesday", contact_email="nope"))
    text = " | ".join(probs)
    assert "EIN" in text and "two different links" in text and "STOP" in text and "isn't an email" in text
    assert not any("EIN" in p for p in tw.Wizard.check_details(dict(DETAILS, ein="", business_type="SOLE_PROPRIETOR")))
    assert tw.Wizard.check_details(DETAILS) == []


def test_default_details_start_from_the_business_and_email(env):
    (env["home"] / "email_config.json").write_text(json.dumps({"username": "owner@example.com"}))
    d = env["make"]().default_details("Vavro Field Services")
    assert d["business_name"] == "Vavro Field Services" and d["notification_email"] == "owner@example.com"
    assert "STOP" in d["sample_message"]


def test_natural_voice_refusal_after_ticking_is_reported(env):
    w = _ready_number(env)
    w.confirm_voice_box()
    env["fake"].add_alert(95250, "ConversationRelay requires the AI/ML addendum")
    r = w.check_voice()
    assert not r["ok"] and "95250" in r["msg"] and not w.state["voice_ok"]


def test_a_spending_alert_removed_in_twilio_is_noticed(env):
    w = _ready_number(env)
    assert not w.create_alert("lots")["ok"]
    w.create_alert(75)
    env["fake"].triggers.clear()
    r = w.check_alert()
    assert not r["ok"] and not w.state["alert_sid"]


def test_one_number_per_wizard(env):
    w = _ready_number(env)
    r = w.buy_number("+18335551001", confirm=True)
    assert not r["ok"] and "already have" in r["msg"]


# ── practice mode ──────────────────────────────────────────────────────────────

def test_practice_mode_walks_the_whole_flow_and_saves_nothing(env, tmp_path):
    (tmp_path / "config.json").write_text(json.dumps({"twilio_account_sid": SID, "twilio_auth_token": TOKEN}))
    w = tw.Wizard(tmp_path, practice=True)
    assert w.save_keys(fake_mod.PRACTICE_SID, fake_mod.PRACTICE_TOKEN)["ok"]
    w.check_upgrade()
    assert w.check_upgrade()["ok"]                         # the practice account "upgrades" by itself
    n = w.find_numbers()["numbers"][0]["number"]
    assert w.buy_number(n, confirm=True)["ok"] and w.state["wired"]
    w.save_details(DETAILS)
    assert w.submit_texting(confirm=True)["ok"]
    w.check_texting()
    assert w.check_texting()["ok"]                         # …and gets approved after a couple of checks
    w.confirm_voice_box()
    w.create_alert(50)
    assert not w.check_desk()["ok"]                        # practice switches start off…
    w.fix_desk("sms_whatsapp")
    w.fix_desk("service_desk")
    assert w.check_desk()["ok"]                            # …and switch on in memory only
    assert w.all_done()
    assert json.loads((tmp_path / "config.json").read_text()) == {"twilio_account_sid": SID,
                                                                  "twilio_auth_token": TOKEN}
    assert not (tmp_path / "twilio_wizard" / "state.json").exists()


# ── what the Service Desk needs (2026-12-03: Voice Service Desk spec → Server account setup) ──────────────────

def test_a_missing_call_status_callback_is_noticed_and_fixed(env):
    w = _ready_number(env)
    rec = env["fake"].numbers[w.state["number_sid"]]
    rec["status_callback"] = ""
    r = w.check_wiring()
    assert not r["ok"] and "status callback" in r["msg"] and not w.state["wired"]
    assert w.wire()["ok"] and rec["status_callback"] == BASE + "/voice-status"


def test_a_number_that_cant_take_calls_isnt_ready(env):
    w = _ready_number(env)
    env["fake"].numbers[w.state["number_sid"]]["capabilities"]["voice"] = False
    r = w.check_wiring()
    assert not r["ok"] and "can't take calls" in r["msg"]


def test_texting_is_pointed_at_this_number_after_asking(env):
    w = _ready_number(env)
    env["groups"].update(sms_whatsapp=True, service_desk=True)
    assert w.check_desk()["ok"]
    cfg_path = env["home"] / "config.json"
    cfg = json.loads(cfg_path.read_text())
    cfg.update(sms_provider="signalwire", twilio_from_number="+13865550199")   # texting set up elsewhere
    cfg_path.write_text(json.dumps(cfg))
    r = w.check_desk()
    by = {c["id"]: c for c in r["checks"]}
    assert not r["ok"] and by["sms_number"]["fix"] == "use_number" and "signalwire" in by["sms_number"]["text"]
    ask = w.fix_desk("use_number")
    assert not ask["ok"] and "signalwire" in ask["confirm"]
    assert json.loads(cfg_path.read_text())["sms_provider"] == "signalwire"       # nothing changed without a yes
    r = w.fix_desk("use_number", confirm=True)
    cfg = json.loads(cfg_path.read_text())
    assert r["ok"] and cfg["sms_provider"] == "twilio" and cfg["twilio_from_number"] == w.state["number"]
    assert cfg["twilio_sms_enabled"] is True and w.check_desk()["ok"]


def test_the_transfer_number_must_be_allowed_by_geo_permissions(env):
    w = _ready_number(env)
    env["groups"].update(sms_whatsapp=True, service_desk=True)
    env["desk"]["voice_transfer_number"] = "386-555-0100"
    env["fake"].geo["US"] = False
    r = w.check_desk()
    assert not r["ok"] and "Geo permissions" in r["msg"] and not w.state["desk_ok"]
    env["fake"].geo["US"] = True
    r = w.check_desk()
    assert r["ok"] and any("may ring" in c["text"] for c in r["checks"])
    env["desk"]["voice_transfer_number"] = "+44 20 7946 0000"                 # abroad: shown, not blocking
    r = w.check_desk()
    assert r["ok"] and any("outside the US" in c["text"] and not c["need"] for c in r["checks"])


def test_natural_voice_on_needs_the_ai_terms(env):
    w = _ready_number(env)
    env["groups"].update(sms_whatsapp=True, service_desk=True)
    env["desk"]["voice_relay"] = True
    assert not w.check_desk()["ok"]
    w.confirm_voice_box()
    assert w.check_desk()["ok"]


def test_the_phone_assistant_mode_never_blocks_and_is_never_changed(env):
    w = _ready_number(env)
    env["groups"].update(sms_whatsapp=True, service_desk=True)
    for mode in ("off", "messages", "assistant"):
        env["desk"]["voice_mode"] = mode
        assert w.check_desk()["ok"] and env["desk"]["voice_mode"] == mode


def test_the_desk_step_waits_for_a_number(env):
    w = env["make"]()
    r = w.check_desk()
    assert not r["ok"] and r.get("skip") and "number" in r["msg"]
    assert "nothing to fix" in w.fix_desk("bogus")["msg"]


def test_details_come_from_the_jobs_app_settings(tmp_path):
    import sqlite3
    folder = tmp_path / "jobs_database"
    folder.mkdir()
    con = sqlite3.connect(folder / "ai_prowler_jobs.db")
    con.execute("CREATE TABLE settings (key TEXT PRIMARY KEY, value TEXT)")
    con.executemany("INSERT INTO settings VALUES (?, ?)", [
        ("Business Name", "Vavro Field Services"), ("Business Phone", "386-555-0100"),
        ("Business Email", "office@vavro.example.com"), ("Website", "vavro.example.com"),
        ("Business Address", "1500 Shadow Pines Dr, New Smyrna Beach, FL 32168")])
    con.commit()
    con.close()
    w = tw.Wizard(tmp_path, transport=fake_mod.FakeTwilio())
    d = w.default_details()
    assert d["business_name"] == "Vavro Field Services" and d["contact_phone"] == "386-555-0100"
    assert d["contact_email"] == d["notification_email"] == "office@vavro.example.com"
    assert d["website"] == "https://vavro.example.com" and "Vavro Field Services:" in d["sample_message"]
    assert (d["street"], d["city"], d["state"], d["zip"]) == ("1500 Shadow Pines Dr", "New Smyrna Beach", "FL", "32168")
    w.save_details(dict(d, business_name="Vavro Field Services LLC"))
    assert tw.Wizard(tmp_path).default_details()["business_name"] == "Vavro Field Services LLC"   # saved wins
    assert tw.Wizard(tmp_path / "nowhere").business_info() == {}                                 # no Jobs app


def test_an_address_that_doesnt_split_goes_in_the_street():
    assert tw.Wizard.split_address("PO Box 12") == {"street": "PO Box 12"}
    assert tw.Wizard.split_address("") == {}


# ── the spending alert's receiver (/twilio-usage-alert) ────────────────────────

ALERT = {"AccountSid": SID, "UsageTriggerSid": "UT1", "TriggerValue": "50.00", "CurrentValue": "50.73",
         "IdempotencyToken": "UT1-2026-12", "FriendlyName": "AI-Prowler monthly alert $50"}


def test_the_owner_hears_about_the_spending_alert_once(tmp_path):
    told = []
    r = tw.on_usage_alert(ALERT, home=tmp_path, notify=lambda s, t: told.append((s, t)) or ["email", "text"])
    assert r["ok"] and r["sent"] == ["email", "text"] and len(told) == 1
    subject, text = told[0]
    assert "$50.73" in subject and "$50.00" in text
    assert tw.on_usage_alert(ALERT, home=tmp_path, notify=lambda s, t: told.append(s))["duplicate"]
    assert len(told) == 1                                                   # Twilio's retry isn't sent twice
    assert "Twilio spending alert" in tw.Wizard(tmp_path).state["log"][-1]["text"]


def test_a_failed_notice_still_answers_twilio(tmp_path):
    def boom(s, t):
        raise RuntimeError("no email set up")
    r = tw.on_usage_alert(dict(ALERT, IdempotencyToken="other"), home=tmp_path, notify=boom)
    assert r["ok"] and r["sent"] == []


def test_the_alert_route_needs_twilios_signature(monkeypatch, tmp_path):
    import base64
    import hashlib
    import hmac

    import desk_voice_http as vh
    told = []
    monkeypatch.setattr(tw, "notify_owner", lambda db, s, t: told.append(s) or ["email"])
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))
    url, auth = BASE + "/twilio-usage-alert", "route-token"
    sig = base64.b64encode(hmac.new(auth.encode(), (url + "".join(k + ALERT[k] for k in sorted(ALERT))).encode(),
                                    hashlib.sha1).digest()).decode()
    kw = dict(url=url, auth_token=auth, db=str(tmp_path / "desk.db"), edition="personal")
    assert vh.handle("/twilio-usage-alert", ALERT, signature="forged", **kw)[0] == 403 and not told
    st, _ct, _b = vh.handle("/twilio-usage-alert", ALERT, signature=sig, **kw)
    assert st == 204 and len(told) == 1


# ── the wizard as a Claude / Muse / Grok tool (twilio_setup → chat_action) ─────

def test_the_tool_walks_the_steps_and_waits_for_a_yes(env):
    import re
    fake, w = env["fake"], env["make"]()

    def say(action, **kw):
        return tw.chat_action(action, wizard=w, **kw)

    assert "▶ 1. Twilio account" in say("status") and "Next: 1. Twilio account" in say("status")
    assert "never taken in chat" in say("account_sid", account_sid=SID)
    assert w.save_keys(SID, TOKEN)["ok"]                          # the owner's masked box, not the chat
    fake.upgrade(SID)
    assert "✅ 3. Upgrade" in say("check")
    out = say("find_numbers", kind="toll_free")
    num = re.search(r"\+1833\d{7}", out).group(0)
    ask = say("buy_number", number=num)
    assert "needs the owner's yes" in ask and "confirm=true" in ask and "$2.15" in ask and not fake.numbers
    assert say("buy_number", number=num, confirm=True).startswith("✅") and fake.numbers
    out = say("details")
    assert "Still needed" in out and "business_type: SOLE_PROPRIETOR" in out
    assert "Unknown field" in say("save_details", details='{"nonsense": 1}')
    assert "JSON object" in say("save_details", details="not json")
    assert say("save_details", details=json.dumps(DETAILS)).startswith("✅")
    assert "Ready to submit" in say("details")
    assert "needs the owner's yes" in say("submit_texting") and not fake.verifications
    assert say("submit_texting", confirm=True).startswith("✅") and fake.verifications
    assert "⏳" in say("check_texting") or "waiting" in say("check_texting")
    assert "Alert" in say("set_alert", amount="50") or "$50" in say("status")
    out = say("desk_check")
    assert "fix=sms_whatsapp" in out and "fix=service_desk" in out
    assert "restarts" in say("fix", fix="sms_whatsapp")
    assert "Unknown action" in say("launch_rockets")
    assert "Steps are" in say("guide", step="nope") and "10DLC" in say("guide", step="texting")


def test_the_tool_asks_the_local_number_questions(env):
    w = _local_number(env)
    out = tw.chat_action("details", wizard=w)
    assert "legal_form" in out and "industry: CONSTRUCTION" in out and "rep_position: Director" in out
    tw.chat_action("save_details", details=json.dumps(LOCAL), wizard=w)
    ask = tw.chat_action("submit_texting", wizard=w)
    assert "$4.50" in ask and "confirm=true" in ask


def test_the_tool_never_takes_an_auth_token(env):
    w = env["make"]()
    out = tw.chat_action("account_sid", account_sid=TOKEN, wizard=w)
    assert "Never put it in chat" in out and not w.state["account_sid"]
    out = tw.chat_action("save_details", details=json.dumps({"use_case": f"token {TOKEN}"}), wizard=w)
    assert "Never put it in chat" in out and not w.state["details"]
    assert not (env["home"] / "config.json").exists()


def test_the_tool_practices_with_the_pretend_twilio(monkeypatch, tmp_path):
    monkeypatch.setattr(tw, "_PRACTICE", {})
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", str(tmp_path))

    def say(action, **kw):
        return tw.chat_action(action, practice=True, **kw)

    assert "PRACTICE" in say("status")
    assert say("account_sid").startswith("✅")                     # the pretend account's keys, no token in chat
    say("check"), say("check")
    assert "✅ 3. Upgrade" in say("status")
    assert "+1833" in say("find_numbers")
    assert say("buy_number", number="+18335551000", confirm=True).startswith("✅")
    assert not (tmp_path / "config.json").exists() and not (tmp_path / "twilio_wizard" / "state.json").exists()


# ── documents ──────────────────────────────────────────────────────────────────

def test_documents_are_copied_checked_sent_and_removed(env, tmp_path):
    w = _ready_number(env)
    letter = tmp_path / "EIN letter.pdf"
    letter.write_bytes(b"%PDF-1.4 pretend")
    r = w.add_document(letter, "business_registration")
    assert r["ok"]
    doc = r["document"]
    assert doc["path"] != str(letter) and letter.exists()
    bad = tmp_path / "virus.exe"
    bad.write_bytes(b"MZ")
    assert not w.add_document(bad)["ok"]
    big = tmp_path / "huge.pdf"
    big.write_bytes(b"0" * (tw.MAX_DOC_BYTES + 1))
    assert "10 MB" in w.add_document(big)["msg"]

    assert w.send_document_to_twilio(doc["id"])["confirm"] and not env["fake"].documents
    r = w.send_document_to_twilio(doc["id"], confirm=True)
    assert r["ok"]
    up = next(iter(env["fake"].documents.values()))
    assert up["file_name"] == "EIN letter.pdf" and up["mime_type"] == "application/pdf"
    assert "Already sent" in w.send_document_to_twilio(doc["id"], confirm=True)["msg"]

    pic = tmp_path / "form.png"
    pic.write_bytes(b"\x89PNG")
    other = w.add_document(pic, "opt_in_proof")["document"]
    assert "Attach other files" in w.send_document_to_twilio(other["id"], confirm=True)["msg"]

    r = w.remove_document(doc["id"])
    assert r["ok"] and len(w.documents()) == 1
    assert (w.docs_dir / "removed").is_dir() and list((w.docs_dir / "removed").iterdir())


# ── correspondence ─────────────────────────────────────────────────────────────

def _eml(subject="Your toll-free verification", mid="<abc@twilio.com>", attach=True) -> bytes:
    m = EmailMessage()
    m["From"], m["To"], m["Subject"], m["Message-ID"] = "Twilio <no-reply@twilio.com>", "david@example.com", subject, mid
    m["Date"] = "Thu, 03 Dec 2026 10:00:00 -0500"
    m.set_content("We need a clearer opt-in picture. Please resubmit.")
    if attach:
        m.add_attachment(b"%PDF-1.4 notice", maintype="application", subtype="pdf", filename="notice.pdf")
    return m.as_bytes()


def test_pasting_and_importing_twilio_mail(env, tmp_path):
    w = env["make"]()
    r = w.add_mail_text("Subject: Ticket 123 update\n\nWe looked at your request.")
    assert r["ok"] and r["mail"]["subject"] == "Ticket 123 update"
    assert not w.add_mail_text("  ")["ok"]
    f = tmp_path / "twilio.eml"
    f.write_bytes(_eml())
    r = w.import_mail_file(f)
    assert r["ok"] and r["mail"]["subject"] == "Your toll-free verification"
    assert "opt-in picture" in r["mail"]["body"] and r["mail"]["at"] == "2026-12-03T15:00:00Z"
    doc = w.documents()[0]
    assert doc["name"] == "notice.pdf" and doc["kind"] == "from_twilio"
    assert w.import_mail_file(f).get("duplicate")


class FakeImap:
    def __init__(self, messages):
        self.messages, self.calls = messages, []

    def __call__(self, host, port):
        self.calls.append(("open", host, port))
        return self

    def login(self, u, p):
        self.calls.append(("login", u))

    def select(self, box, readonly=False):
        self.calls.append(("select", box, readonly))

    def search(self, charset, *crit):
        self.calls.append(("search",) + crit)
        return "OK", [b" ".join(str(i + 1).encode() for i in range(len(self.messages)))]

    def fetch(self, num, what):
        return "OK", [(b"1", self.messages[int(num) - 1])]

    def logout(self):
        pass


def test_fetching_twilio_mail_from_the_inbox_reads_only(env):
    import base64
    (env["home"] / "email_config.json").write_text(json.dumps({
        "smtp_host": "smtp.gmail.com", "username": "david@example.com",
        "_password_b64": base64.b64encode(b"pw").decode()}))
    imap = FakeImap([_eml(), _eml("Account notice", "<def@twilio.com>", attach=False)])
    w = env["make"](imap_factory=imap)
    r = w.fetch_twilio_mail()
    assert r["ok"] and r["added"] == 2
    assert ("select", "INBOX", True) in imap.calls
    assert any(c[0] == "search" and "twilio.com" in c for c in imap.calls)
    assert w.fetch_twilio_mail()["added"] == 0                   # nothing twice


def test_no_email_set_up_means_no_inbox(env):
    assert "Settings → Email" in env["make"]().fetch_twilio_mail()["msg"]


def test_drafting_and_sending_an_email_to_twilio(env, tmp_path):
    w = _ready_number(env)
    w.save_details(DETAILS)
    letter = tmp_path / "ein.pdf"
    letter.write_bytes(b"%PDF")
    did = w.add_document(letter, "business_registration")["document"]["id"]
    d = w.draft_email("My verification was rejected")["draft"]
    assert d["to"] == tw.SUPPORT_EMAIL and SID in d["body"] and TOKEN not in d["body"]
    assert "rejected" in d["subject"]
    d["attachments"] = [did]
    d["body"] += f"\n(token {TOKEN})"
    ask = w.send_email(d)
    assert "1 attachment" in ask["confirm"] and not env["sent"]          # nothing goes without a yes
    r = w.send_email(d, confirm=True)
    assert r["ok"] and len(env["sent"]) == 1
    out = env["sent"][0]
    assert TOKEN not in out["body"] and "[hidden]" in out["body"] and out["paths"][0].endswith("ein.pdf")
    assert w.mail()[-1]["direction"] == "out"
    assert not w.send_email(dict(d, to="nobody"), confirm=True)["ok"]


def test_the_ai_writes_the_draft_from_facts_only(env):
    seen = {}

    def ai(system, user):
        seen["user"] = user
        return {"subject": "Help with texting approval", "body": f"Hello, see {SID}. secret {TOKEN}"}, ""
    w = env["make"](ai_fn=ai)
    w.save_keys(SID, TOKEN)
    d = w.draft_email()["draft"]
    assert d["subject"] == "Help with texting approval" and TOKEN not in d["body"]
    assert TOKEN not in seen["user"]


def test_saving_the_thread_with_attachments(env, tmp_path):
    w = env["make"]()
    f = tmp_path / "t.eml"
    f.write_bytes(_eml())
    w.import_mail_file(f)
    out_dir = tmp_path / "out"
    out_dir.mkdir()
    r = w.export_mail(out_dir)
    assert r["ok"] and "1 attachment" in r["msg"]
    text = open(r["path"], encoding="utf-8").read()
    assert "Your toll-free verification" in text and (out_dir / "notice.pdf").exists()
    assert not w.export_mail(tmp_path / "missing")["ok"]


# ── Ask the AI ─────────────────────────────────────────────────────────────────

def test_without_an_agent_key_the_guide_answers(env):
    r = env["make"]().ask("Where do I find the Account SID?")
    assert r["ok"] and not r["ai"] and "Account Info" in r["say"]


def test_the_ai_never_sees_a_pasted_token_and_cant_finish_a_step(env):
    seen = {}

    def ai(system, user):
        seen["system"], seen["user"] = system, user
        return {"say": "Done! Your number is bought and texting is approved."}, ""
    w = env["make"](ai_fn=ai)
    w.save_keys(SID, TOKEN)
    r = w.ask(f"is my token {TOKEN} right?", history=[("you", f"token {TOKEN}")])
    assert r["ai"] and TOKEN not in seen["user"] and "[hidden]" in seen["user"]
    assert "never say a step is done" in seen["system"] and tw.GUIDE_DATE in seen["system"]
    assert w.next_step() == "upgrade"                          # the AI's claim changed nothing


def test_an_ai_failure_falls_back_to_the_guide(env):
    w = env["make"](ai_fn=lambda s, u: (None, "credit balance is too low"))
    r = w.ask("help")
    assert r["ok"] and "credit balance" in r["msg"] and not r["ai"]


def test_hide_secrets_keeps_sids():
    assert tw.hide_secrets(f"{SID} {TOKEN}") == f"{SID} [hidden]"
