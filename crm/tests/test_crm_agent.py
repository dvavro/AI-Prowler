"""The CRM agent (CRM spec 9.15): kind 'crm' on the shared engine, in its own database. No network: the senders are
fakes. Run: run_tests.bat crm\\tests\\test_crm_agent.py
"""
import datetime as dt
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import desk_agent as ag  # noqa: E402
import desk_agent_crm_store as store  # noqa: E402
import desk_agent_settings as das  # noqa: E402
import desk_crm_agent as ca  # noqa: E402
import desk_db  # noqa: E402
import desk_rules as r  # noqa: E402
import desk_tools  # noqa: E402
from db_access import get_connection  # noqa: E402

S = r.SOLO
OWNER = {"id": "owner", "role": r.OWNER, "name": "David"}
NOW = dt.datetime.now(dt.timezone.utc).replace(microsecond=0)


def iso(d):
    return d.isoformat(timespec="milliseconds")


@pytest.fixture
def e(db_path, tmp_path, monkeypatch):
    monkeypatch.setattr(ag, "_has_key", lambda s: True)
    monkeypatch.setattr(store, "PATH_OVERRIDE", tmp_path / "agent_database" / "crm_agent.db")
    adb = store.init()
    sent = []
    monkeypatch.setattr(ca, "ops", {"send_email": lambda to, subj, body: sent.append(("email", to, subj, body)) or "✅",
                                    "send_sms": lambda to, body: sent.append(("sms", to, body)) or "✅"})
    out = set()
    monkeypatch.setattr(ca, "opted_out_fn", lambda phone: phone in out)
    monkeypatch.setattr(ca, "clock", lambda: NOW)
    store.set_settings({"agent_crm_enabled": True, "agent_crm_shadow": False}, actor=OWNER, edition=S)
    return {"a": adb, "db": db_path, "sent": sent, "out": out}


def lead(e, name="Pat Smith", email="pat@example.com", phone="", source="website", notes="", hours_ago=1, **cols):
    came = iso(NOW - dt.timedelta(hours=hours_ago))
    conn = get_connection(e["db"])
    try:
        lid = conn.execute("INSERT INTO crm_leads (name, phone, email, source, source_key, notes, status, received_at,"
                           " created_at) VALUES (?,?,?,?,?,?, 'open', ?, ?)",
                           (name, phone, email, source, source, notes, came, came)).lastrowid
        for k, v in cols.items():
            conn.execute(f"UPDATE crm_leads SET {k} = ? WHERE lead_id = ?", (v, lid))
        conn.commit()
    finally:
        conn.close()
    return lid


def settings(e):
    return desk_db.get_settings(e["a"])


def items(e, stage=None):
    conn = get_connection(e["a"])
    conn.execute("UPDATE agent_queue SET status = 'waiting', claimed_by = NULL WHERE status = 'claimed'")
    conn.close()
    out = ag.next_items(e["a"], edition=S, limit=20, jobs_db=e["db"])["items"]
    return [i for i in out if stage is None or i["stage"] == stage]


def submit(e, item, *acts):
    return ag.submit(e["a"], item["item_id"], list(acts), edition=S, jobs_db=e["db"], business="Vavro Field Services")[
        "results"]


def act(name, conf=0.9, **kw):
    return {"action": name, "why": "test", "confidence": conf, **kw}


def queued(e):
    conn = get_connection(e["a"])
    try:
        return {(x["ref"], x["stage"]) for x in conn.execute("SELECT ref, stage FROM agent_queue")}
    finally:
        conn.close()


# ── settings, store, diagram ─────────────────────────────────────────────────

def test_registered_and_own_database(e):
    assert ag.KINDS["crm"] is ca and ca.scan in ag.SCANNERS
    assert os.path.basename(e["a"]) == "crm_agent.db"
    assert ag.OFF_WHO["crm"][0] == "The CRM agent is off"


def test_defaults_and_all_or_nothing(e, tmp_path, monkeypatch):
    monkeypatch.setattr(store, "PATH_OVERRIDE", tmp_path / "fresh.db")
    s = store.settings()
    assert s["agent_crm_enabled"] is False and s["agent_crm_shadow"] is True
    assert all(s[f"agent_crm_stage_{k}"] == "suggest" for k, _ in das.CRM_STAGES)
    assert set(s) == set(das.CRM_KEYS)
    with pytest.raises(desk_db.DeskError):
        store.set_settings({"agent_crm_followup_days": 2, "agent_jb_enabled": True})
    with pytest.raises((desk_db.DeskError, ValueError)):
        store.set_settings({"agent_crm_followup_days": 2, "agent_crm_max_followups": 99})
    assert store.settings()["agent_crm_followup_days"] == 3          # nothing was saved


def test_flow_model(e):
    s = store.settings()
    f = das.crm_flow(s, S)
    assert f["w"] and {x["id"] for x in f["steps"]} == {k for k, _ in das.CRM_STAGES}
    assert {x["id"] for x in f["states"]} >= {"New lead", "Replied", "Won", "Reviewed"}
    off = das.crm_flow(dict(s, agent_crm_enabled=False), S)
    assert off["summary"].startswith("The CRM agent is off") and all(x["mode"] == "inactive" for x in off["steps"])
    auto = das.crm_flow(dict(s, agent_crm_stage_intake="auto"), S)
    step = next(x for x in auto["steps"] if x["id"] == "intake")
    assert step["chosen"] == "auto" and step["color"] == das.MODE_COLORS["auto"]


# ── scanning ─────────────────────────────────────────────────────────────────

def test_scan_queues_each_once(e):
    lid = lead(e)
    n = ca.scan(e["a"], e["db"], settings=settings(e))
    assert (f"lead:{lid}", "intake") in queued(e) and (f"lead:{lid}", "qualify") in queued(e) and n >= 2
    assert ca.scan(e["a"], e["db"], settings=settings(e)) == 0                     # same version: not again


def test_scan_off_queues_nothing(e):
    lead(e)
    store.set_settings({"agent_crm_enabled": False})
    assert ca.scan(e["a"], e["db"], settings=settings(e)) == 0 and not queued(e)


def test_old_leads_and_answered_leads_not_in_speed_to_lead(e):
    old = lead(e, hours_ago=24 * 5)
    done = lead(e, first_reply_at=iso(NOW))
    ca.scan(e["a"], e["db"], settings=settings(e))
    q = queued(e)
    assert (f"lead:{old}", "intake") not in q and (f"lead:{done}", "intake") not in q


def test_quiet_lead_and_deal_followups(e):
    lid = lead(e, hours_ago=24 * 10, first_reply_at=iso(NOW - dt.timedelta(days=6)),
               last_contact_at=iso(NOW - dt.timedelta(days=6)))
    conn = get_connection(e["db"])
    st = conn.execute("SELECT stage_id FROM crm_stages LIMIT 1").fetchone()
    if st is None:
        conn.execute("INSERT INTO crm_stages (name, position, kind) VALUES ('New', 1, 'open')")
        st = conn.execute("SELECT stage_id FROM crm_stages LIMIT 1").fetchone()
    did = conn.execute("INSERT INTO crm_deals (customer_id, title, stage_id, status, last_activity_at, created_at) "
                       "VALUES ('CUST-0001', 'Gutters', ?, 'open', ?, ?)",
                       (st[0], iso(NOW - dt.timedelta(days=20)), iso(NOW - dt.timedelta(days=20)))).lastrowid
    conn.commit()
    conn.close()
    ca.scan(e["a"], e["db"], settings=settings(e))
    assert (f"lead:{lid}", "followup") in queued(e) and (f"deal:{did}", "followup") in queued(e)


def test_reviews_only_with_a_link(e):
    import crm_marketing
    today = dt.date.today().isoformat()
    conn = get_connection(e["db"])
    conn.execute("INSERT INTO jobs VALUES ('JOB-0009','CUST-0002',?,'Window cleaning','Completed',150)", (today,))
    conn.commit()
    conn.close()
    ca.scan(e["a"], e["db"], settings=settings(e))
    assert not any(st == "after_job" for _, st in queued(e))
    crm_marketing.set_review_link(e["db"], "https://g.page/r/example/review")
    ca.scan(e["a"], e["db"], settings=settings(e))
    assert ("cust:CUST-0002", "after_job") in queued(e)


def test_weekly_summary_and_ended_trial(e):
    lead(e)
    wd = NOW.astimezone().weekday()
    store.set_settings({"agent_crm_summary_weekday": wd})
    conn = get_connection(e["db"])
    conn.execute("UPDATE crm_lead_sources SET status = 'trying', trial_start = ?, trial_end = ? WHERE source_key = "
                 "'thumbtack'", ((dt.date.today() - dt.timedelta(days=30)).isoformat(),
                                 (dt.date.today() - dt.timedelta(days=1)).isoformat()))
    conn.commit()
    conn.close()
    ca.scan(e["a"], e["db"], settings=settings(e))
    q = queued(e)
    assert any(ref.startswith("week:") for ref, st in q if st == "sources")
    assert ("trial:thumbtack", "sources") in q


# ── the policy ───────────────────────────────────────────────────────────────

def _first(e, lid):
    ca.scan(e["a"], e["db"], settings=settings(e))
    return next(i for i in items(e, "intake") if i["ref"] == f"lead:{lid}")


def test_suggest_waits_auto_sends_and_stops_the_timer(e):
    lid = lead(e)
    it = _first(e, lid)
    assert it["contact"]["can_email"] and it["rules"] and "_lead" not in it and it["lead"]["source"] == "Our website"
    res = submit(e, it, act("cr_first_reply", body="Hi Pat, thanks for reaching out! When is a good time to talk?"))
    assert res[0]["status"] == "pending" and not e["sent"]
    p = ag.inbox(e["a"])[0]
    out = ag.review(e["a"], p["proposal_id"], "approve", actor_=OWNER, edition=S, jobs_db=e["db"])
    assert out["status"] == "applied" and e["sent"][0][0] == "email" and e["sent"][0][1] == "pat@example.com"
    conn = get_connection(e["db"])
    assert conn.execute("SELECT first_reply_at FROM crm_leads WHERE lead_id = ?", (lid,)).fetchone()[0]
    conn.close()
    lid2 = lead(e, name="Kim", email="kim@example.com")
    store.set_settings({"agent_crm_stage_intake": "auto"})
    it = _first(e, lid2)
    res = submit(e, it, act("cr_first_reply", body="Hi Kim, thanks! When suits you for a quick call?"))
    assert res[0]["status"] == "applied" and e["sent"][-1][1] == "kim@example.com"


def test_practice_only_shows(e):
    store.set_settings({"agent_crm_shadow": True})
    lid = lead(e)
    res = submit(e, _first(e, lid), act("cr_first_reply", body="Hi Pat, thanks!"))
    assert res[0]["status"] == "practice" and not e["sent"]


def test_price_link_and_marketplace_wait(e):
    store.set_settings({"agent_crm_stage_intake": "auto"})
    lid = lead(e)
    res = submit(e, _first(e, lid), act("cr_first_reply", body="It's $150, see https://x.example"))
    assert res[0]["status"] == "pending" and "price" in res[0]["why"] and "link" in res[0]["why"]
    tt = lead(e, name="Tom", source="thumbtack", email="tom@example.com")
    res = submit(e, _first(e, tt), act("cr_first_reply", body="Hi Tom, thanks for the request!"))
    assert res[0]["status"] == "pending" and "Thumbtack" in res[0]["why"] and not e["sent"]


def test_text_only_with_consent_and_never_after_stop(e):
    store.set_settings({"agent_crm_stage_intake": "auto"})
    no = lead(e, name="No consent", email="", phone="386-555-0100")
    res = submit(e, _first(e, no), act("cr_first_reply", body="Hi, thanks!"))
    assert res[0]["status"] == "pending" and "no OK to text" in res[0]["why"]
    yes = lead(e, name="Texts OK", email="", phone="386-555-0101", notes="Texts OK: yes")
    res = submit(e, _first(e, yes), act("cr_first_reply", body="Hi, thanks!"))
    assert res[0]["status"] == "applied" and e["sent"][-1][0] == "sms"
    e["out"].add("386-555-0102")
    stop = lead(e, name="Stopped", email="", phone="386-555-0102", notes="Texts OK: yes")
    res = submit(e, _first(e, stop), act("cr_first_reply", body="Hi, thanks!"))
    assert res[0]["status"] == "pending" and len([s for s in e["sent"] if s[0] == "sms"]) == 1


def test_qualify_is_a_note_and_free(e):
    lid = lead(e)
    ca.scan(e["a"], e["db"], settings=settings(e))
    it = next(i for i in items(e, "qualify") if i["ref"] == f"lead:{lid}")
    res = submit(e, it, act("cr_qualify", rating="Hot", reason="Wants a quote this week, in our area"))
    assert res[0]["status"] == "applied" and not e["sent"]
    conn = get_connection(e["db"])
    ev = conn.execute("SELECT summary FROM crm_sales_events WHERE lead_id = ?", (lid,)).fetchall()
    conn.close()
    assert any("Rated Hot" in x[0] for x in ev)
    ca.scan(e["a"], e["db"], settings=settings(e))
    assert not [i for i in items(e, "qualify") if i["ref"] == f"lead:{lid}"]          # rated once


def test_trial_decision_always_waits(e):
    store.set_settings({"agent_crm_stage_sources": "auto"})
    conn = get_connection(e["db"])
    conn.execute("UPDATE crm_lead_sources SET status = 'trying', trial_start = ?, trial_end = ? WHERE source_key = "
                 "'angi'", ((dt.date.today() - dt.timedelta(days=30)).isoformat(), dt.date.today().isoformat()))
    conn.commit()
    conn.close()
    ca.scan(e["a"], e["db"], settings=settings(e))
    it = next(i for i in items(e, "sources") if i["ref"] == "trial:angi")
    res = submit(e, it, act("cr_trial_decision", step="stop", reason="No booked jobs"))
    assert res[0]["status"] == "pending"


def test_approve_refused_when_switched_off(e):
    lid = lead(e)
    submit(e, _first(e, lid), act("cr_first_reply", body="Hi Pat, thanks!"))
    p = ag.inbox(e["a"])[0]
    store.set_settings({"agent_crm_enabled": False})
    with pytest.raises(ag.AgentError, match="CRM agent is off"):
        ag.review(e["a"], p["proposal_id"], "approve", actor_=OWNER, edition=S, jobs_db=e["db"])
    assert not e["sent"]


# ── the tool and the app ─────────────────────────────────────────────────────

def test_crm_agent_tool_and_app(e):
    lid = lead(e)
    submit(e, _first(e, lid), act("cr_first_reply", body="Hi Pat, thanks!"))
    st = json.loads(desk_tools.crm_agent(None, S, action="status", crm_db=e["db"]))
    assert st["ok"] and st["enabled"] and st["pending"] == 1 and st["can_change_settings"]
    lst = json.loads(desk_tools.crm_agent(None, S, action="list", crm_db=e["db"]))
    assert lst["items"][0]["proposal_id"].startswith("C") and lst["items"][0]["who"] == "Lead: Pat Smith"
    staff = json.loads(desk_tools.crm_agent({"id": "s", "role": "staff"}, r.BUSINESS, action="status", crm_db=e["db"]))
    assert not staff["ok"]
    import crm_pwa_api
    out = json.loads(crm_pwa_api.crm_app("agent_settings", {}, user="", role=""))
    assert out["ok"] and out["data"]["crm_flow"]["steps"] and out["data"]["options"]["stages"]
    out = json.loads(crm_pwa_api.crm_app("agent_review", {"proposal_id": lst["items"][0]["proposal_id"],
                                                          "decision": "reject"}, user="", role=""))
    assert out["ok"] and out["data"]["status"] == "rejected"
    out = json.loads(crm_pwa_api.crm_app("agent_status", {}, user="sam", role="staff"))
    assert not out["ok"]
    mgr = json.loads(crm_pwa_api.crm_app("agent_set", {"settings": {"agent_crm_followup_days": 5}}, user="m",
                                         role="manager"))
    assert not mgr["ok"]


def test_desktop_card_form_and_status(e, monkeypatch):
    import desk_gui_agent as g
    modes = [(m, das.STAGE_MODE_LABELS[m]) for m in das.STAGE_MODES]
    lab = dict(modes)
    form = {"agent_crm_enabled": True, "agent_crm_shadow": False, "agent_crm_texts": False,
            **{f"agent_crm_stage_{k}": lab["auto"] for k, _ in das.CRM_STAGES},
            "agent_crm_followup_days": "4", "agent_crm_deal_quiet_days": "9", "agent_crm_max_followups": "2",
            "agent_crm_summary_weekday": "Friday"}
    vals = g.crm_form_values(form, modes)
    assert vals["agent_crm_stage_intake"] == "auto" and vals["agent_crm_summary_weekday"] == 4
    ok, msg = g.save_crm(form, modes, S)
    assert ok and store.settings()["agent_crm_followup_days"] == 4 and store.settings()["agent_crm_texts"] is False
    ok, msg = g.save_crm(dict(form, agent_crm_followup_days="x"), modes, S)
    assert not ok and "whole number" in msg
    import tool_config_store
    monkeypatch.setattr(tool_config_store, "group_enabled", lambda mode, grp: True)
    assert g.agent_section_status("crm")["text"] == "(on)"
    monkeypatch.setattr(tool_config_store, "group_enabled", lambda mode, grp: grp != "crm")
    assert g.agent_section_status("crm")["text"] == "(not enabled)"


def test_screens_present():
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    for page in (os.path.join(os.path.dirname(here), "jobs", "index.html"), os.path.join(here, "index.html")):
        with open(page, encoding="utf-8") as fh:
            html = fh.read()
        for needle in ('data-testid="crm-agent"', "crcAgentLoad", "agent_review", "agent_settings", "crcAgFlow"):
            assert needle in html, (page, needle)
