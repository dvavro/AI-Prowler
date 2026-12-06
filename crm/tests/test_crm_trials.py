import csv
import datetime
import io
import json

import pytest

import crm_bulk
import crm_marketing as mk
import crm_pwa_api as api
import crm_sales
import crm_software as sw
import crm_trials as tr
from crm_db import CRMError

TODAY = datetime.date.today()


def call(action, role="", **params):
    return json.loads(api.crm_app(action, params, user="jamie", role=role))


def test_one_trial_sign_up(db_path):
    out = tr.add_trial(db_path, name="Sam Patel", email="Sam@DesertBloom.com", company="Desert Bloom Cafe",
                       start="2026-12-01 09:30", plan="Pro", actor="web form")
    assert out["new_lead"] and out["new_deal"]
    assert crm_sales.get_setup(db_path) == "software"          # set up for software sales if not chosen yet
    lead = crm_sales.get_lead(db_path, out["lead_id"])
    assert lead["source"] == "trial" and lead["email"] == "Sam@DesertBloom.com"
    deal = crm_sales.get_deal(db_path, out["deal_id"])
    assert deal["stage"] == "Trial" and deal["status"] == "open"
    acc = sw.get_account(db_path, out["deal_id"])
    assert acc["trial_start"] == "2026-12-01" and acc["trial_end"] == "2026-12-15" and acc["plan"] == "Pro"
    assert {t["kind"] for t in acc["follow_ups"]} == {"trial_ending"}
    # Signing up again (same email, any case) adds nothing new.
    again = tr.add_trial(db_path, name="Sam", email="sam@desertbloom.com")
    assert not again["new_lead"] and not again["new_deal"] and again["deal_id"] == out["deal_id"]
    assert len(crm_sales.list_leads(db_path, status="")) == 1
    # Matched by phone too, and a lost lead who comes back is opened again with a new trial.
    other = tr.add_trial(db_path, name="Ana", phone="(602) 555-0101")
    crm_sales.update_deal(db_path, other["deal_id"], stage="Lost", lost_reason="Too busy")
    crm_sales.update_lead(db_path, other["lead_id"], status="lost")
    back = tr.add_trial(db_path, name="Ana R", phone="602-555-0101", start="12/04/2026")
    assert back["lead_id"] == other["lead_id"] and back["new_deal"] and not back["new_lead"]
    assert crm_sales.get_lead(db_path, other["lead_id"])["status"] == "open"
    assert sw.get_account(db_path, back["deal_id"])["trial_start"] == "2026-12-04"
    with pytest.raises(CRMError):
        tr.add_trial(db_path, name="Nobody")


def test_import_a_list(db_path, tmp_path):
    text = ("First Name,Last Name,E-mail,Phone Number,Company,Signed up\n"
            "Sam,Patel,sam@x.com,,Desert Bloom,2026-12-01\n"
            "Ana,Ruiz,,602-555-0101,,12/2/2026\n"
            "No,Contact,,,,\n"
            "Sam,P,SAM@x.com,,,\n")
    out = tr.import_trials(db_path, text=text, actor="jamie")
    assert out["added"] == 2 and out["already"] == 1 and len(out["problems"]) == 1
    assert out["problems"][0]["row"] == 4
    assert "2 new sign-ups added" in out["message"]
    names = sorted(l["name"] for l in crm_sales.list_leads(db_path))
    assert names == ["Ana Ruiz", "Sam Patel"]
    f = tmp_path / "signups.csv"
    f.write_text("email\nnew@x.com\n", encoding="utf-8")
    assert tr.import_trials(db_path, path=str(f))["added"] == 1
    with pytest.raises(CRMError):
        tr.import_trials(db_path, text="Name,Shoe size\nSam,9\n")


def test_save_messages_file_and_mark_all_sent(db_path):
    for n, email in (("Sam Patel", "sam@x.com"), ("Ana Ruiz", "ana@x.com"), ("Bo Li", "bo@x.com")):
        tr.add_trial(db_path, name=n, email=email)
    lst = mk.save_list(db_path, "Trials", "leads", filters={"source": "trial"})
    camp = mk.save_campaign(db_path, "Trial tips", list_id=lst["list_id"], text="Hi {first_name}, tips inside.",
                            channel="email", subject="Your trial")
    mk.build_drafts(db_path, camp["campaign_id"])
    # Bo asks not to be contacted after the messages were made: left out of the file.
    bo = [l for l in crm_sales.list_leads(db_path) if l["name"] == "Bo Li"][0]
    crm_sales.update_lead(db_path, bo["lead_id"], extra={"do_not_contact": True})
    out = crm_bulk.save_messages_file(db_path, camp["campaign_id"])
    rows = list(csv.reader(io.StringIO(out["csv"])))
    assert rows[0] == ["Name", "Send by", "To", "Subject", "Message"]
    assert sorted(r[0] for r in rows[1:]) == ["Ana Ruiz", "Sam Patel"] and out["count"] == 2
    assert rows[1][1] == "Email" and rows[1][3] == "Your trial"
    left = [d for d in mk.list_drafts(db_path, camp["campaign_id"]) if d["who"] == "Bo Li"][0]
    assert left["status"] == "blocked"
    done = crm_bulk.mark_all_sent(db_path, camp["campaign_id"], draft_ids=out["draft_ids"], actor="jamie")
    assert done["marked"] == 2
    assert {d["status"] for d in mk.list_drafts(db_path, camp["campaign_id"])} == {"sent", "blocked"}
    assert crm_bulk.mark_all_sent(db_path, camp["campaign_id"])["marked"] == 0
    with pytest.raises(CRMError):
        crm_bulk.save_messages_file(db_path, camp["campaign_id"])


def test_sign_up_folder(db_path, tmp_path):
    folder = tmp_path / "signups"
    assert tr.set_trial_folder(db_path, str(folder)) == str(folder)
    assert tr.scan_folder(db_path) == {}                  # no setup chosen yet: nothing happens
    crm_sales.apply_setup(db_path, "software")
    assert tr.scan_folder(db_path) == {}                  # folder not made yet
    assert tr.make_folder(db_path) == str(folder) and folder.is_dir()
    (folder / "week1.csv").write_text("Name,Email\nSam,sam@x.com\nBad,\n", encoding="utf-8")
    (folder / "notes.txt").write_text("not a list", encoding="utf-8")
    r = tr.scan_folder(db_path)
    assert r["files"] == ["week1.csv"] and r["added"] == 1 and r["problems"][0]["file"] == "week1.csv"
    assert r["message"].startswith("Trial sign-up folder: 1 new sign-up from 1 file")
    assert tr.scan_folder(db_path) == {}                  # each file only once
    assert (folder / "week1.csv").exists()                # files are never moved or deleted
    (folder / "week2.csv").write_text("Email\nana@x.com\nsam@x.com\n", encoding="utf-8")
    home = call("sales_home")["data"]
    assert "1 new sign-up" in home["trial_import"] and home["trial_folder"] == str(folder)
    assert len(crm_sales.list_leads(db_path)) == 2
    assert call("sales_home")["data"]["trial_import"] == ""


def test_chat_tool(db_path, monkeypatch, tmp_path):
    import crm_extras_tools as xt
    import crm_sales_tools
    monkeypatch.setattr(crm_sales_tools, "_db", lambda: db_path)
    monkeypatch.setattr(xt, "_db", lambda: db_path)
    tool = {t.__name__: t for t in xt.TOOLS}["crm_trial_signups"]
    out = tool(name="Sam Patel", email="sam@x.com")
    assert "Added Sam Patel" in out and "deal #" in out, out
    f = tmp_path / "s.csv"
    f.write_text("Name,Phone\nAna,602-555-0101\nNo phone,\n", encoding="utf-8")
    out = tool(file_path=str(f))
    assert out.startswith("1 new sign-up added") and "row 3" in out, out


def test_phone_actions_and_roles(db_path):
    r = call("trial_add", role="staff", name="Sam", email="sam@x.com", start="")
    assert r["ok"] and r["data"]["new_lead"] and "reminder" in r["data"]["message"], r
    assert not call("trial_import", role="staff", text="email\na@x.com\n")["ok"]
    r = call("trial_import", role="owner", text="email\na@x.com\n")
    assert r["ok"] and r["data"]["added"] == 1, r
    assert not call("campaign_file", role="staff", campaign_id=1)["ok"]
    assert not call("campaign_all_sent", role="staff", campaign_id=1)["ok"]
