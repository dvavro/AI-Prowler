"""Lexi on an AI-Prowler Server (David, 2026-12-23: "Lexi needs to be server limited in what she can do").

Role by role: setup is the owner's, tools are only what the server has and the role allows, field crew hear only about
their own work, and a personal install is unchanged. No model calls, no network.
"""
import sqlite3
from datetime import date, datetime

import pytest

import setup_wizard as sw
import tool_config_store as tcs
from lexi import actions, policy, server_limits as sl
from lexi.session import LexiSession
from lexi.settings import SettingsStore
from lexi.setup_engine import SetupEngine
from lexi.summaries import SummaryEngine

ROLES = ("field_crew", "staff", "manager", "owner")


def who(role, name="Ana Cruz", mode="server"):
    return {"id": name.lower().replace(" ", "-"), "name": name, "role": role, "mode": mode}


@pytest.fixture(autouse=True)
def _switches(monkeypatch, tmp_path):
    monkeypatch.setattr(tcs, "_state_dir", lambda: tmp_path)
    for g in ("job_tracker", "service_desk", "crm"):
        tcs.set_group_enabled("server", g, True)
    tcs.set_hr_apps_enabled(True)


@pytest.fixture
def data(tmp_path):
    """Two crews, one invoice, a CRM follow-up, four tickets and an estimate."""
    t = date.today().isoformat()
    jobs = sqlite3.connect(tmp_path / "jobs.db")
    jobs.execute("CREATE TABLE jobs (job_id, customer_name, service_date, start_time, job_status, service_type, paused, "
                 "invoice_sent_date, payment_status, quote_amount, crew)")
    jobs.executemany("INSERT INTO jobs VALUES (?,?,?,?,?,?,?,?,?,?,?)", [
        ("J1", "Ana's customer", t, "08:00", "Scheduled", "Wash", 0, "", "", 100, "Ana Cruz"),
        ("J2", "Ben's customer", t, "09:00", "Scheduled", "Wash", 0, "", "", 200, "Ben Low"),
        ("J3", "Shared customer", t, "10:00", "Scheduled", "Wash", 0, "", "", 300, "Ben Low, ANA CRUZ"),
        ("J4", "Anabel's customer", t, "11:00", "Scheduled", "Wash", 0, "", "", 300, "Ana Cruz-Smith")])
    jobs.execute("CREATE TABLE invoices (invoice_id, customer_name, due_date, total_due, amount_paid, payment_status)")
    jobs.execute("INSERT INTO invoices VALUES ('I1','Owes Money','2020-01-01',500,0,'Unpaid')")
    jobs.execute("CREATE TABLE customers (customer_id, first_name, last_name, company_name)")
    jobs.execute("CREATE TABLE crm_followups (followup_id, kind, due_at, status, customer_id)")
    jobs.execute("INSERT INTO crm_followups VALUES (1,'call',?,'open',1)", (t,))
    jobs.commit()
    desk = sqlite3.connect(tmp_path / "tickets.db")
    desk.execute("CREATE TABLE tickets (ticket_id, title, priority, state, assignee, filed_by, visibility, due_response_at, "
                 "due_resolve_at, first_response_at, created_at)")
    desk.executemany("INSERT INTO tickets VALUES (?,?,?,?,?,?,?,?,?,?,?)", [
        ("T1", "mine", "P3", "Open", "ana-cruz", "x", "normal", "", "", "", t),
        ("T2", "filed by me", "P3", "Open", "ben-low", "ana-cruz", "private", "", "", "", t),
        ("T3", "ben's", "P3", "Open", "ben-low", "x", "normal", "", "", "", t),
        ("T4", "ben's private", "P3", "Open", "ben-low", "x", "private", "", "", "", t)])
    desk.commit()
    est = sqlite3.connect(tmp_path / "est.db")
    est.execute("CREATE TABLE estimates (id, title, status, due_date, updated_at, change_order_of, is_practice)")
    est.execute("INSERT INTO estimates VALUES (1,'Miller roof','draft','','',NULL,0)")
    est.commit()
    for c in (jobs, desk, est):
        c.close()
    (tmp_path / "hr.json").write_text('{"requests": [{"id": "R1", "type": "time_off", "status": "pending"}]}')
    return {"jobs_db": tmp_path / "jobs.db", "tickets_db": tmp_path / "tickets.db", "estimator_db": tmp_path / "est.db",
            "hr_db": tmp_path / "hr.json"}


def session(tmp_path, identity, data=None):
    s = LexiSession(identity, "browser", SettingsStore(tmp_path / "settings.json"))
    prog = sw.Progress(path=tmp_path / "progress.json", picked=True, services=["files"])
    s.setup_engine = SetupEngine(progress_loader=lambda: prog, flow_path=tmp_path / "flow.json")
    if data:
        s.summary_engine = SummaryEngine(paths=data, setup_status_fn=lambda uid: s.setup_view(),
                                         state_path=tmp_path / "brief.json")
    s.set_mode("printed")
    return s


def said(events):
    return " ".join(str(e.get("text") or "") for e in events if e.get("type") == "transcript" and e.get("role") == "lexi")


def cards(events):
    return [e["card"] for e in events if e.get("card")]


# ── setup is the owner's ──────────────────────────────────────────────────────
@pytest.mark.parametrize("role", ROLES[:3])
def test_only_the_owner_sets_the_server_up(tmp_path, role):
    s = session(tmp_path, who(role))
    assert not s.capabilities()["setup"]["available"]
    for text in ("help me set up", "check my setup", "review setup"):
        ev = s.message(text)
        assert "done by the owner" in said(ev) and not [c for c in cards(ev) if c.get("type", "").startswith("setup")]
    before = dict(s.setup_engine._loader().states)
    for action in ("skip", "done", "done", "take_me_there"):
        s.setup_action(action, "index")
    assert s.setup_engine._loader().states == before, "someone else changed the server's setup"
    assert "setup" not in said(s.message("hi")).lower() and "Setup is partly done" not in said(s.greet(open_id="1"))


def test_the_owner_gets_setup_on_a_server(tmp_path, monkeypatch):
    monkeypatch.setattr(sw.Progress, "state", lambda self, m: sw.NOT_STARTED)      # whatever this PC has set up
    s = session(tmp_path, who("owner"))
    assert s.capabilities()["setup"]["available"]
    assert any(c.get("type") == "setup_step" for c in cards(s.message("help me set up")))


# ── tools ─────────────────────────────────────────────────────────────────────
def names(role, mode):
    return {t["name"] for t in policy.offered_tools(role=role, phase=4, install_mode=mode)}


@pytest.mark.parametrize("role", ROLES)
def test_no_tool_the_server_does_not_have(role):
    import mcp_tool_catalog as tc
    got = names(role, "server")
    assert got <= set(tc.tools_available_in_mode("server"))
    assert not got & {"run_script", "git_status", "list_directory", "compare_documents", "est_spec_check",
                      "grep_documents", "send_file", "plan_publish_to_server"}


def test_company_settings_need_the_right_role():
    crew, staff, manager, owner = (names(r, "server") for r in ROLES)
    assert crew < staff < manager < owner
    for t in ("agent_config_update", "crm_credentials", "tickets_settings", "est_data_import"):
        assert t in owner and t not in manager and t not in staff, t
    for t in ("backup_job_database", "pricebook_update", "voice_calls", "create_setting"):
        assert t in manager and t not in staff, t
    assert not [t for t in staff if t.startswith("hr_") and not t.startswith("hr_my_")] and "create_job" in staff
    assert len([t for t in crew if t.startswith("hr_my_")]) == 6                      # 2026-12-27: everybody has their own
    assert crew == sl.CREW_TOOLS          # 2026-12-25: what the server itself keeps to their own work
    assert {"send_sms", "send_email", "invoice_email"} & staff == {"send_sms", "send_email"}


def test_every_limited_tool_is_a_real_one():
    known = policy.tools_by_name()
    missing = [t for t in list(sl.SERVER_ROLE_MIN) + list(sl.SERVER_NEVER) if t not in known]
    assert not missing, missing
    assert set(sl.SERVER_ROLE_MIN.values()) <= set(ROLES)


def test_a_personal_install_keeps_its_tools():
    before = {t["name"] for t in policy.offered_tools(role="owner", phase=4)}
    now = names("owner", "personal")
    assert {"agent_config_update", "crm_credentials", "plan_publish_to_server"} <= now
    assert all(t.startswith("hr_") or t == "check_sms_replies" for t in before - now), before - now


class Runner:
    def __init__(self):
        self.ran = []

    def list_tools(self):
        return [{"name": n, "description": n, "inputSchema": {"type": "object", "properties": {}}}
                for n in ("create_job", "tickets_settings", "git_status", "hr_list_employees")]

    def call_tool(self, name, args, timeout_sec=None):
        self.ran.append(name)
        return "ok"


class Model:
    """A model that insists on one tool, offered or not."""
    provider = model = "test"

    def __init__(self, tool):
        self.tool, self.n, self.seen, self.system = tool, 0, [], ""

    def __call__(self, system, messages, tools):
        self.system, self.seen = system, [t["name"] for t in tools]
        self.n += 1
        calls = [{"id": "1", "name": self.tool, "args": {}}] if self.n == 1 else []
        return {"text": "" if calls else "That's not something I can do.", "tool_calls": calls, "usage": {}, "model": "test"}


@pytest.mark.parametrize("tool", ["tickets_settings", "git_status", "hr_list_employees"])
def test_a_tool_the_model_insists_on_is_refused(tmp_path, tool):
    s, run, model = session(tmp_path, who("staff")), Runner(), Model(tool)
    s.operate_engine = actions.OperateEngine(provider=model, executor=run)
    s.operate_engine.run(s, "do it anyway")
    assert run.ran == [] and tool not in model.seen and "create_job" in model.seen
    assert "whose role is staff" in model.system and "no Remote app" in model.system


def test_an_approval_is_checked_again_after_a_role_change(tmp_path):
    s, run = session(tmp_path, who("owner")), Runner()
    s.operate_engine = actions.OperateEngine(provider=Model("x"), executor=run)
    s._operate_continuation = {"messages": [], "call": {"id": "1", "name": "tickets_settings", "args": {}},
                               "format": "openai", "query": "", "executed": [], "failures": []}
    s.identity = who("staff")                              # no longer the owner
    out = s.operate_engine.resume(s, True)
    assert run.ran == [] and "Nothing was changed" in out["text"]


def test_a_missing_role_on_a_server_is_the_least_one():
    assert sl.role_of({"mode": "server"}) == "field_crew" and sl.role_of({"mode": "server", "role": "boss"}) == "field_crew"
    assert sl.role_of({"mode": "personal"}) == "owner" and sl.can_setup({"mode": "personal"})


def test_her_tools_get_the_persons_document_scopes(monkeypatch):
    got = {}

    def tool(ctx=None):
        got.update(ctx.request_context.request.state.user)
        return "ok"
    monkeypatch.setattr(actions, "cached_catalog", lambda mode: {"tools": {"t": {
        "name": "t", "description": "", "inputSchema": {}, "_fn": tool, "_context_kwarg": "ctx", "_is_async": False}}})
    me = who("staff")
    me["account"] = {"name": "Ana Cruz", "role": "owner", "scopes": ["scope:sales"], "private_collection_enabled": True}
    actions.DirectExecutor(me).call_tool("t", {})
    assert got["scopes"] == ["scope:sales"] and got["private_collection_enabled"]
    assert got["role"] == "staff" and got["id"] == "ana-cruz", "the signed-in role wins"


# ── pending work ──────────────────────────────────────────────────────────────
def pending(data, role, kind="pending", mode="server", name="Ana Cruz"):
    me = who(role, name, mode)
    return SummaryEngine(paths=data, setup_status_fn=lambda uid: {"available": False}).build(
        kind=kind, role=role, user_id=me["id"], identity=me, now=datetime.now())


def test_field_crew_hear_only_about_their_own_work(data):
    card = pending(data, "field_crew")
    ids = {(i["source_app"], str(i["record_id"])) for i in card["items"]}
    assert ids == {("jobs", "J1"), ("jobs", "J3"), ("desk", "T1"), ("desk", "T2")}, ids
    assert card["counts"]["jobs_today"] == 2 and "invoices_unpaid" not in card["counts"]
    assert not any("couldn't check" in w for w in card["warnings"])


def test_staff_see_the_work_but_not_hr_or_private_tickets(data):
    card = pending(data, "staff")
    ids = {(i["source_app"], str(i["record_id"])) for i in card["items"]}
    assert {("jobs", "J2"), ("money", "I1"), ("desk", "T3"), ("crm", "1"), ("estimator", "1")} <= ids
    assert ("desk", "T4") not in ids and not [i for i in ids if i[0] == "hr"]


def test_managers_and_the_owner_see_everything(data):
    for role in ("manager", "owner"):
        ids = {(i["source_app"], str(i["record_id"])) for i in pending(data, role)["items"]}
        assert ("desk", "T4") in ids and [i for i in ids if i[0] == "hr"], role


def test_an_app_that_is_off_is_not_read(data):
    tcs.set_group_enabled("server", "crm", False)
    tcs.set_hr_apps_enabled(False)
    card = pending(data, "owner")
    assert not [i for i in card["items"] if i["source_app"] in ("crm", "hr")] and not card["warnings"]
    assert "switched off on this server" in " ".join(pending(data, "owner", "crm")["warnings"])


def test_a_personal_install_reads_everything_as_before(data):
    tcs.set_group_enabled("server", "crm", False)
    ids = {(i["source_app"], str(i["record_id"])) for i in pending(data, "owner", mode="personal")["items"]}
    assert {("jobs", "J2"), ("crm", "1"), ("desk", "T4"), ("money", "I1")} <= ids


# ── opening apps, help, the AI key ────────────────────────────────────────────
def test_what_she_opens(tmp_path):
    crew, staff, boss = (session(tmp_path, who(r)) for r in ("field_crew", "staff", "owner"))
    assert "only for a personal" in said(boss.message("open remote"))
    assert "for the owner and managers" in said(staff.message("open HR admin"))
    assert "field crew role" in said(crew.message("open CRM"))
    assert any(c["type"] == "navigation" for c in cards(crew.message("open the estimator")))           # to look at (2026-12-27)
    assert any(c["type"] == "navigation" for c in cards(crew.message("open HR portal")))
    assert any(c["type"] == "navigation" for c in cards(crew.message("open jobs")))
    assert any(c["type"] == "navigation" for c in cards(boss.message("open HR admin")))
    tcs.set_group_enabled("server", "crm", False)
    assert "Add a service" in said(boss.message("open CRM")) and "owner can switch it on" in said(staff.message("open CRM"))
    home = session(tmp_path, who("owner", "Owner", "personal"))
    assert any(c["type"] == "navigation" for c in cards(home.message("open remote")))


def test_an_estimator_that_isnt_theirs_stays_shut():
    me = dict(who("field_crew"), account={"estimator_role": "none"})
    assert "don't have access" in sl.app_block(me, "estimator") and not sl.app_block(who("field_crew"), "estimator")


def test_her_instructions_for_crew():
    note = sl.persona_note(who("field_crew"))
    assert "never costs or margins" in note and "hr_my_clock" in note and "log_time_entry" in note and "other people's HR" in note
    assert "hr_my_" not in sl.persona_note(who("owner"))


def test_tools_without_a_ctx_know_who_it_is(monkeypatch):
    """The Estimator's take none: they ask the server module who is calling."""
    import contextvars
    from types import SimpleNamespace as NS
    caller = contextvars.ContextVar("t", default=None)
    monkeypatch.setattr(actions, "_server_module", lambda: NS(_CALLER=caller))
    monkeypatch.setattr(actions, "cached_catalog", lambda mode: {"tools": {"t": {
        "name": "t", "description": "", "inputSchema": {}, "_fn": lambda: str(caller.get()), "_context_kwarg": None, "_is_async": False}}})
    me = dict(who("field_crew"), account={"role": "owner", "estimator_role": "field"})
    got = actions.DirectExecutor(me).call_tool("t", {})
    assert "'role': 'field_crew'" in got and "'id': 'ana-cruz'" in got and "'estimator_role': 'field'" in got
    assert caller.get() is None, "it must not stay for the next person"


def test_help_fits_the_role(tmp_path):
    text = {r: said(session(tmp_path, who(r, f"P {r}")).message("what can you do")) for r in ROLES}
    assert "help me set up" in text["owner"] and not any("help me set up" in text[r] for r in ROLES[:3])
    assert "your own jobs" in text["field_crew"] and "CRM" not in text["field_crew"]
    home = said(session(tmp_path, who("owner", "Owner", "personal")).message("what can you do"))
    assert "Phase 1, setup" in home


def test_the_ai_key_is_the_owners_business(tmp_path):
    ev = session(tmp_path, who("staff")).message("which AI provider do you use")
    assert "owner" in said(ev) and not cards(ev)


def test_only_managers_are_offered_to_index_the_guide(tmp_path):
    from lexi.manual import ManualEngine
    eng = ManualEngine(actions.OperateEngine(provider=Model("x"), executor=Runner()))
    assert "pending" not in eng.index_offer(session(tmp_path, who("staff")))
    assert eng.index_offer(session(tmp_path, who("manager", "Max M"))).get("pending")
