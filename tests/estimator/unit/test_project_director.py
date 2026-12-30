"""Every project gets a Director job (2026-11-12, David): the project lane.

The person builds the estimate on the screens; the Director says what to do next and why, then runs the checks, the
approval, the quote and the follow-up. Also: the Bid Writer takes inclusions sent as a list.
"""
import pytest

from estimator.agents import queue
from estimator.context import personal_context
from estimator.director import engine
from estimator.director.playbooks import playbook_for_lane
from estimator.errors import ConfirmationRequired, InvalidInput
from estimator.estimating import quick, service
from estimator.modules.registry import ModuleRegistry

CTX = personal_context()
REG = ModuleRegistry().load()
SLAB = {"area_sqft": 400}


def _project(db, title="NSB Slab"):
    est = service.create_estimate(db, CTX, title, address="1 Main St")
    return est, engine.adopt(db, CTX, est["id"], registry=REG)


def _price(db, eid):
    est = service.get_estimate(db, CTX, eid)
    return quick.answer(db, CTX, eid, "concrete", SLAB, est["rev"], REG)


def test_project_playbook_guides_then_checks_approves_and_quotes():  # PD-01
    pb = playbook_for_lane("project")
    assert [s.action for s in pb.stages] == ["guide_build", "review", "approve", "write_bid", "follow_up"]


def test_a_new_project_gets_a_director_job_that_says_what_to_do_and_why(db):  # PD-02
    est, r = _project(db)
    job, ns = r["job"], r["next_step"]
    assert job["lane"] == "project" and job["stage"] == "build" and job["estimate_id"] == est["id"]
    assert job["state"] == "waiting_on_user" and job["request_text"] == "NSB Slab"
    # 2026-11-14: a project with no trades picked asks for them first.
    assert ns["say"].startswith("Pick the trades") and ns["why"] and ns["pick_trades"] is True
    assert {t["key"] for t in ns["todo"]} >= {"trades", "plans", "price", "customer"}
    assert ns["ready_ok"] is False and ns["needs_customer"] is True
    assert r["estimate"]["total_cents"] == 0


def test_every_open_step_links_to_where_it_is_done(db):  # PD-02b
    """2026-11-24 (David: "when I click that it takes me no where. We need all the steps from the director to be a link to
    take me to the next page"): no open step without a link, and no link that is just the project page again."""
    est, r = _project(db)
    eid = est["id"]
    todo = {t["key"]: t for t in r["next_step"]["todo"]}
    for key, t in todo.items():
        if not t["done"]:
            assert t["link"], key
            assert t["link"] != f"#/projects/{eid}", key                 # the same page: clicking it went nowhere
    assert todo["plans"]["link"] == f"#/projects/{eid}?go=plans"
    # 2026-11-29 (David): no plans yet → one button per way in (upload, ✨ AI design, type the measurements)
    assert todo["plans"]["text"].startswith("Add the plans") and "type the measurements" in todo["plans"]["text"]
    links = [c["link"] for c in todo["plans"]["choices"]]
    assert links == [f"#/projects/{eid}?go=plans", f"#/projects/{eid}?go=design", f"#/quick/{eid}"]
    assert todo["customer"]["link"] == f"#/projects/{eid}?go=customer"
    assert todo["trades"]["link"] == f"#/projects/{eid}?go=trades"
    # no plans: the AI draws them from a description (the ✨ AI design card on the project page)
    assert todo["design"]["link"] == f"#/projects/{eid}?go=design" and "AI design" in todo["design"]["text"]


def test_the_director_says_when_ai_design_is_busy_and_when_its_plans_are_ready(db):  # PD-02c
    """2026-11-25 (David: "the user is not notified of a plan to look at, and it would be nice if there is an AI Busy")."""
    from estimator.design import runs
    est, r = _project(db)
    eid = est["id"]

    def todo():
        return {t["key"]: t for t in engine.adopt(db, CTX, eid, registry=REG)["next_step"]["todo"]}
    assert "design" in todo() and "design_busy" not in todo()
    runs.save({"estimate_id": eid, "trade": runs.PLANS, "status": "working", "step": "the AI is laying out the job", "rev": 0})
    t = todo()
    assert "AI busy" in t["design_busy"]["text"] and t["design_busy"]["link"] == f"#/projects/{eid}?go=design"
    assert "design" not in t                                         # not "describe the job" while it's drawing them
    runs.save({"estimate_id": eid, "trade": runs.PLANS, "status": "proposed", "step": "", "rev": 2})
    t = todo()
    assert "design_busy" not in t and "plans are ready (revision 2)" in t["design_review"]["text"]
    assert t["design_review"]["link"] == f"#/projects/{eid}?go=design" and not t["design_review"]["done"]
    runs.save({"estimate_id": eid, "trade": runs.PLANS, "status": "working", "step": "approving: reading the new plans",
               "rev": 2})
    assert not {"design_busy", "design_review"} & set(todo())        # approving takes seconds: nothing to wait for


def test_asking_again_reuses_the_job_and_writes_nothing(db):  # PD-03
    est, r = _project(db)
    again = engine.adopt(db, CTX, est["id"], registry=REG)
    assert again["job"]["id"] == r["job"]["id"]
    assert again["job"]["rev"] == r["job"]["rev"]          # an unchanged step doesn't bump the job
    n = db.execute("SELECT COUNT(*) FROM director_jobs WHERE estimate_id = ?", (est["id"],)).fetchone()[0]
    assert n == 1


def test_a_reopened_estimate_links_back_to_each_trades_answers(db):
    """2026-12-01 (David: "I reopened the estimate to make changes but the director did not show me links to get back
    to type in changes"): reopened, the Director lists a Change link per priced trade (opening its answers on the
    estimate) and one for the hand lines; they never become the next step or hold the estimate back."""
    from estimator.estimating import reopen
    est, r = _project(db)
    eid, jid = est["id"], r["job"]["id"]
    _price(db, eid)
    # every trade, not just one (David: "all trades should support reopen for change instructions")
    quick.answer(db, CTX, eid, "roofing", {"roof_area_sqft": 2000, "pitch": "5/12", "material": "architectural"},
                 service.get_estimate(db, CTX, eid)["rev"], REG)
    ns = engine.adopt(db, CTX, eid, registry=REG)["next_step"]
    assert not any(t["key"].startswith("change_") for t in ns["todo"])          # nothing to change before approval
    e = service.get_estimate(db, CTX, eid)
    service.set_status(db, CTX, eid, e["rev"], "approved")
    reopen.reopen(db, CTX, eid, service.get_estimate(db, CTX, eid)["rev"], confirm=True)
    ns = engine.next_step(db, CTX, jid, registry=REG)["next_step"]
    todo = {t["key"]: t for t in ns["todo"]}
    assert todo["change_concrete"]["link"] == f"#/estimates/{eid}?edit=concrete" and not todo["change_concrete"]["done"]
    assert todo["change_concrete"]["text"].startswith("Change Concrete: open its answers")
    assert todo["change_roofing"]["link"] == f"#/estimates/{eid}?edit=roofing"
    assert todo["change_lines"]["link"] == f"#/estimates/{eid}"
    assert ns["say"].startswith("Reopened for changes.") and "use the Change links below" in ns["say"]
    assert "tell me it's ready" in ns["say"] and ns["ready_ok"] is True        # still ready whenever you are


def test_priced_project_goes_through_ready_review_approve_and_quote(db):  # PD-04
    est, r = _project(db)
    jid = r["job"]["id"]
    _price(db, est["id"])
    r = engine.adopt(db, CTX, est["id"], registry=REG)
    ns = r["next_step"]
    assert ns["ready_ok"] is True and "tell me it's ready" in ns["say"]
    assert next(t for t in ns["todo"] if t["key"] == "price")["done"]
    r = engine.next_step(db, CTX, jid, customer={"name": "Pat Lee", "email": "pat@example.com"}, registry=REG)
    assert not r["next_step"]["needs_customer"]
    r = engine.next_step(db, CTX, jid, ready=True, registry=REG)
    assert r["job"]["stage"] in ("review", "approve")
    # The owner approves (and signs off the review over the limit); the concrete prices here are samples.
    r = engine.next_step(db, CTX, jid, reviewed=True, approve=True, confirm_sample_prices=True, registry=REG)
    if r["job"]["stage"] == "approve":
        r = engine.next_step(db, CTX, jid, approve=True, confirm_sample_prices=True, registry=REG)
    assert r["estimate"]["status"] == "approved" and r["job"]["stage"] == "write_bid"
    assert "pat@example.com" in r["next_step"]["say"] and r["next_step"]["bid_id"]
    with pytest.raises(ConfirmationRequired):            # sending reaches the customer: it asks first
        engine.next_step(db, CTX, jid, send=True, registry=REG)


def test_ready_with_nothing_priced_stays_on_build(db):  # PD-05
    est, r = _project(db)
    r = engine.next_step(db, CTX, r["job"]["id"], ready=True, registry=REG)
    assert r["job"]["stage"] == "build" and "nothing on the estimate is priced" in r["notes"][0]


def test_a_project_is_built_on_the_screens_not_with_answers(db):  # PD-06
    est, r = _project(db)
    with pytest.raises(InvalidInput, match="built on the Estimates screen"):
        engine.next_step(db, CTX, r["job"]["id"], answers=SLAB, registry=REG)


def test_a_revision_keeps_the_same_director_job(db):  # PD-07
    est, r = _project(db)
    _price(db, est["id"])
    cur = service.get_estimate(db, CTX, est["id"])
    service.set_status(db, CTX, est["id"], cur["rev"], "approved", roles=service.APPROVE_ROLES)
    new = service.create_revision(db, CTX, est["id"], "customer wants 5 in")
    r2 = engine.adopt(db, CTX, new["id"], registry=REG)
    assert r2["job"]["id"] == r["job"]["id"] and r2["job"]["estimate_id"] == new["id"]
    assert r2["job"]["stage"] == "build"


def test_an_older_version_leaves_my_work_and_points_to_the_newer_one(db):  # PD-07b
    """2026-12-02 (David: the old fence version stayed in Needs attention as "sent" while its Director said
    finished - its revision had already been marked lost)."""
    from estimator import team
    est, r = _project(db)
    _price(db, est["id"])
    cur = service.get_estimate(db, CTX, est["id"])
    service.set_status(db, CTX, est["id"], cur["rev"], "approved", roles=service.APPROVE_ROLES)
    db.execute("UPDATE estimates SET status = 'sent', assigned_to = ? WHERE id = ?", (CTX.user_id, est["id"]))
    assert est["id"] in [e["id"] for e in team.my_work(db, CTX)["estimates"]]
    new = service.create_revision(db, CTX, est["id"], "customer wants 5 in")
    db.execute("UPDATE estimates SET status = 'lost' WHERE id = ?", (new["id"],))
    ids = [e["id"] for e in team.my_work(db, CTX)["estimates"]]
    assert est["id"] not in ids                                              # history, not open work
    db.execute("UPDATE director_jobs SET state = 'done', estimate_id = ? WHERE id = ?", (est["id"], r["job"]["id"]))
    ns = engine.status(db, CTX, r["job"]["id"], registry=REG)["next_step"]
    assert ns["newer_estimate_id"] == new["id"]
    assert "older version" in ns["say"] and "now lost" in ns["say"] and f"#{new['id']}" in ns["say"]


def test_practice_and_finished_projects_get_no_new_job(db):  # PD-08
    est = service.create_estimate(db, CTX, "Practice")
    db.execute("UPDATE estimates SET is_practice = 1 WHERE id = ?", (est["id"],))
    assert engine.adopt(db, CTX, est["id"], registry=REG) is None
    est = service.create_estimate(db, CTX, "Old job")
    cur = service.get_estimate(db, CTX, est["id"])
    service.set_status(db, CTX, est["id"], cur["rev"], "archived", roles=service.APPROVE_ROLES)
    assert engine.adopt(db, CTX, est["id"], registry=REG) is None


# ---------------------------------------------------------------- Start a new quote or estimate (Dashboard)

def test_intake_preview_reads_the_job_and_changes_nothing(db):  # PD-11
    n = db.execute("SELECT COUNT(*) FROM estimates").fetchone()[0]
    p = engine.intake(db, CTX, "pour a concrete slab for a shed", preview=True, registry=REG)
    assert p["kind"] == "trade" and p["module_id"] == "concrete" and p["ask_plans"] and "plans" in p["say"]
    p = engine.intake(db, CTX, "pressure wash the driveway", preview=True, registry=REG)
    assert p["kind"] == "service" and p["ask_plans"] is False
    assert db.execute("SELECT COUNT(*) FROM estimates").fetchone()[0] == n
    with pytest.raises(InvalidInput):
        engine.intake(db, CTX, "  ", preview=True, registry=REG)


def test_intake_trade_without_plans_goes_to_the_measurements_form(db):  # PD-12
    r = engine.intake(db, CTX, "pour a concrete slab for a shed", has_plans=False,
                      customer={"name": "Pat Lee", "email": "pat@example.com"}, address="1 Main St", registry=REG)
    eid = r["estimate"]["id"]
    assert r["job"]["lane"] == "project" and r["route"] == f"#/quick/{eid}?module=concrete"
    ns = r["next_step"]
    price = next(t for t in ns["todo"] if t["key"] == "price_concrete")      # one to-do per trade (2026-11-14)
    assert "concrete" in price["text"].lower() and price["link"] == f"#/quick/{eid}?module=concrete"
    assert ns["trades_wanted"] == ["concrete"] and ns["pick_trades"] is False
    assert not ns["needs_customer"]
    est = service.get_estimate(db, CTX, eid)
    assert "Pat Lee" in est["title"] and est["address"] == "1 Main St"


def test_intake_with_plans_goes_to_the_project_page(db):  # PD-13
    r = engine.intake(db, CTX, "bid the framing and drywall from the plans", has_plans=True, registry=REG)
    assert r["job"]["lane"] == "project" and r["route"] == f"#/projects/{r['estimate']['id']}"
    assert r["next_step"]["say"].startswith("Add the plans")


def test_intake_records_every_trade_it_names(db):  # PD-15 (2026-11-14)
    r = engine.intake(db, CTX, "bid the framing and drywall from the plans", has_plans=True, registry=REG)
    wanted = r["next_step"]["trades_wanted"]
    assert wanted[0] in ("framing", "drywall") and set(wanted) >= {"framing", "drywall"}


# ---------------------------------------------------------------- Which trades the project quotes (2026-11-14, David)

def test_picked_trades_each_get_a_price_to_do(db):  # PD-16
    est, r = _project(db)
    r = engine.set_project_trades(db, CTX, est["id"], ["concrete", "framing"], registry=REG)
    ns = r["next_step"]
    assert ns["trades_wanted"] == ["concrete", "framing"] and ns["pick_trades"] is False
    assert next(t for t in ns["todo"] if t["key"] == "trades")["done"]
    keys = {t["key"] for t in ns["todo"]}
    assert {"price_concrete", "price_framing"} <= keys
    # Concrete priced, framing not: the estimate isn't ready, and "ready" says framing is still to price.
    _price(db, est["id"])
    r = engine.adopt(db, CTX, est["id"], registry=REG)
    ns = r["next_step"]
    assert "price_concrete" not in {t["key"] for t in ns["todo"]} and ns["ready_ok"] is False
    r = engine.next_step(db, CTX, r["job"]["id"], ready=True, registry=REG)
    assert r["job"]["stage"] == "build" and "still to price" in r["notes"][0]
    # Take framing off the list: now it's ready.
    r = engine.set_project_trades(db, CTX, est["id"], ["concrete"], registry=REG)
    assert r["next_step"]["ready_ok"] is True


def test_no_plans_offers_a_button_per_way_in_for_every_trade(db):  # PD-16b (2026-11-29, David)
    """"I don't know where to go to just enter by measurements ... make buttons ... for all 3 options (Add plans, Use AI
    Design, Price trade from typed measurements). This should be for all trades.\""""
    est, _ = _project(db)
    eid = est["id"]
    ns = engine.set_project_trades(db, CTX, eid, ["concrete", "framing"], registry=REG)["next_step"]
    assert ns["say"].startswith("Add the plans") and "pick one below" in ns["say"]
    labels = [c["label"] for c in ns["choices"]]
    links = [c["link"] for c in ns["choices"]]
    assert labels[0].startswith("📄 Upload plans") and labels[1].startswith("✨ AI design")
    assert labels[2:] == ["⚡ Type the Concrete measurements", "⚡ Type the Framing measurements"]
    assert links == [f"#/projects/{eid}?go=plans", f"#/projects/{eid}?go=design",
                     f"#/quick/{eid}?module=concrete", f"#/quick/{eid}?module=framing"]
    # once a trade is priced from typed measurements, the plans step is done: no more choice buttons
    _price(db, eid)
    ns = engine.adopt(db, CTX, eid, registry=REG)["next_step"]
    assert "choices" not in ns
    assert "choices" not in next(t for t in ns["todo"] if t["key"] == "plans")


def test_service_only_project_skips_the_plans_step(db):  # PD-18 (2026-11-15, Jamie)
    est, _ = _project(db, "Car detail")
    ns = engine.set_project_trades(db, CTX, est["id"], ["car_detailing"], registry=REG)["next_step"]
    keys = [t["key"] for t in ns["todo"]]
    assert "plans" not in keys and "price_car_detailing" in keys
    assert ns["say"].startswith("Price Car Detailing") and "measure" not in keys
    # 2026-12-28: a service priced by its size is shown on the satellite map or a photo first
    ns = engine.set_project_trades(db, CTX, est["id"], ["pressure_washing"], registry=REG)["next_step"]
    assert "satellite map" in ns["say"] and "plans" not in [t["key"] for t in ns["todo"]]
    # A construction trade on the same project brings the plans step back.
    ns = engine.set_project_trades(db, CTX, est["id"], ["car_detailing", "concrete"], registry=REG)["next_step"]
    assert "plans" in [t["key"] for t in ns["todo"]]


def test_won_before_sending_is_recorded(db, fake_host):  # PD-19 (2026-11-15, Jamie)
    # A quote handed over in person: outcome=won at the "send it?" step used to be ignored without a word.
    est, r = _project(db)
    _price(db, est["id"])
    jid = r["job"]["id"]
    engine.next_step(db, CTX, jid, customer={"name": "Sam Lee"}, ready=True, registry=REG)
    r = engine.next_step(db, CTX, jid, reviewed=True, approve=True, confirm_sample_prices=True, registry=REG)
    assert r["job"]["stage"] == "write_bid"
    r = engine.next_step(db, CTX, jid, outcome="won", registry=REG)
    assert any("wasn't emailed" in n for n in r["notes"])
    assert "Make it a job" in r["next_step"]["say"]


def test_project_trades_are_checked(db):  # PD-17
    est, _ = _project(db)
    with pytest.raises(InvalidInput, match="unknown trades"):
        engine.set_project_trades(db, CTX, est["id"], ["concrete", "basket_weaving"], registry=REG)
    with pytest.raises(InvalidInput):
        engine.set_project_trades(db, CTX, est["id"], {"concrete": 1}, registry=REG)
    r = engine.set_project_trades(db, CTX, est["id"], "concrete, concrete,framing", registry=REG)   # text, duplicates
    assert r["next_step"]["trades_wanted"] == ["concrete", "framing"]


def test_uploaded_plans_say_to_start_reading_not_wait(db):  # PD-18 (2026-11-15, David)
    """Uploaded plans aren't read until someone clicks 📖 Read the plans, so the Director says to, with a link to the
    plan set; "wait" is only for a set that is actually being read."""
    est, _ = _project(db)
    engine.set_project_trades(db, CTX, est["id"], ["concrete"], registry=REG)
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type,"
                    " file_size, sha256, status, uploaded_by, created_at)"
                    " VALUES ('default', ?, 'x.pdf', 'x.pdf', 'pdf', 1, 'aa', 'uploaded', 'owner', '2026-11-15T12:00:00+00:00')",
                    (est["id"],)).lastrowid
    db.commit()
    ns = engine.adopt(db, CTX, est["id"], registry=REG)["next_step"]
    read = next(t for t in ns["todo"] if t["key"] == "read")
    assert read["link"] == f"#/plan-sets/{ps}" and f"#{ps}" in read["text"] and not read["done"]
    assert ns["say"].startswith("Read the plans") and "reading" not in {t["key"] for t in ns["todo"]}
    db.execute("UPDATE plan_sets SET status = 'processing' WHERE id = ?", (ps,))
    db.commit()
    ns = engine.adopt(db, CTX, est["id"], registry=REG)["next_step"]
    assert ns["say"].startswith("Wait for the plans to be read") and "read" not in {t["key"] for t in ns["todo"]}


def test_intake_service_is_a_quick_quote(db):  # PD-14
    r = engine.intake(db, CTX, "pressure wash the driveway", has_plans=False, customer={"name": "Sam"}, registry=REG)
    assert r["job"]["lane"] == "quick_quote" and r["route"] == f"#/jobs/{r['job']['id']}"


def test_migration_23_keeps_jobs_and_their_steps():  # PD-10
    import sqlite3
    from estimator.database.migrations import migrate
    conn = sqlite3.connect(":memory:", isolation_level=None)
    conn.execute("PRAGMA foreign_keys = ON")              # a cascade from the old table would delete the steps
    migrate(conn, 22)
    conn.execute("INSERT INTO director_jobs (id, company_id, lane, stage, created_at, updated_at, customer_json)"
                 " VALUES (7, 'default', 'quick_quote', 'approve', 'x', 'x', '{\"name\": \"Pat\"}')")
    conn.execute("INSERT INTO director_steps (job_id, stage, agent_role, state, started_at)"
                 " VALUES (7, 'triage', 'director', 'done', 'x')")
    assert migrate(conn, 23) == [23]                      # (later migrations come after it - 24: auto calibration)
    assert conn.execute("SELECT lane, customer_json FROM director_jobs WHERE id = 7").fetchone() == \
        ("quick_quote", '{"name": "Pat"}')
    assert conn.execute("SELECT COUNT(*) FROM director_steps WHERE job_id = 7").fetchone()[0] == 1
    conn.execute("INSERT INTO director_jobs (company_id, lane, stage, created_at, updated_at)"
                 " VALUES ('default', 'project', 'build', 'x', 'x')")
    conn.execute("DELETE FROM director_jobs WHERE id = 7")  # the steps still follow their job
    assert conn.execute("SELECT COUNT(*) FROM director_steps").fetchone()[0] == 0
    assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_bid_writer_takes_inclusions_as_a_list():  # PD-09
    out = queue._check_actions("bid_writer", [{"action": "draft_bid", "scope_text": "Pour the slab.",
                                               "inclusions": ["Forms", "- Fill dirt"], "exclusions": ["Permits"]}], {})
    assert out[0]["inclusions"] == "- Forms\n- Fill dirt" and out[0]["exclusions"] == "- Permits"
    with pytest.raises(InvalidInput, match="must be text"):
        queue._check_actions("bid_writer", [{"action": "draft_bid", "scope_text": "x", "inclusions": {"a": 1}}], {})
