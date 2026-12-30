"""Every tool field crew get through Lexi (lexi/server_limits.py CREW_TOOLS), run for real as a crew member on throwaway databases:
nothing of another person's comes back, and nothing of theirs changes (David, 2026-12-25: "their own jobs only")."""
import datetime
import json
import sqlite3
import sys
from pathlib import Path

import pytest

SRC = Path(__file__).resolve().parents[2]
if str(SRC) not in sys.path:
    sys.path.insert(0, str(SRC))

from db_access import init_db  # noqa: E402
from lexi.server_limits import CREW_TOOLS  # noqa: E402

SAM = {"id": "u-sam", "name": "Sam Crew", "role": "field_crew"}
VAL = {"id": "u-val", "name": "Val Other", "role": "field_crew"}
DAY = datetime.date.today().isoformat()
TS = DAY + "T12:00:00+00:00"
OTHERS = ("JOB-0202", "Rival Customer", "TE-0202", "Val's secret", "ZTPLACE-VAL")


@pytest.fixture(scope="module")
def mcp():
    import ai_prowler_mcp as ap
    ap._prewarm_event.set()
    return ap


@pytest.fixture
def world(tmp_path, monkeypatch, mcp):
    import desk_db
    import requests
    path, desk = str(tmp_path / "jobs.db"), str(tmp_path / "desk.db")
    init_db(path)
    desk_db.init_db(desk)
    c = sqlite3.connect(path)
    for n, who, cust in ((101, SAM, "Own Customer"), (202, VAL, "Rival Customer")):
        job = f"JOB-0{n}"
        c.execute("INSERT INTO jobs (job_id, customer_name, crew, service_date, job_status, last_edited_at) VALUES (?,?,?,?,?,?)",
                  (job, cust, who["name"], DAY, "Scheduled", TS))
        c.execute("INSERT INTO time_entries (entry_id, job_id, entry_date, crew, last_edited_at) VALUES (?,?,?,?,?)",
                  (f"TE-0{n}", job, DAY, who["name"], TS))
        c.execute("INSERT INTO route_stops (route_date, crew_id, stop_number, job_id, last_edited_at) VALUES (?,?,?,?,?)",
                  (DAY, who["name"], 1, job, TS))
    c.commit()
    c.close()
    me = {"user": VAL}
    monkeypatch.setattr(mcp, "_IS_SERVER_MODE", True)
    monkeypatch.setattr(mcp, "_resolve_job_db_path", lambda ctx, filepath="": path)
    monkeypatch.setattr(mcp, "_desk_db_path", lambda: desk)
    monkeypatch.setattr(mcp, "_current_user", lambda ctx: me["user"])
    monkeypatch.setattr(mcp, "_team_members", lambda: [{"id": u["id"], "name": u["name"]} for u in (SAM, VAL)])

    def no_net(*a, **k):
        raise AssertionError("no internet in tests")
    for f in ("get", "post", "request"):
        monkeypatch.setattr(requests, f, no_net)
    # Val's own ticket and trip, made the ordinary way
    out = mcp.create_ticket("Val's secret leak", description="for Val only", ctx=None)
    assert "Filed" in out, out
    ticket = out.split("Filed ")[1].split(" ")[0]
    trip = mcp.add_mileage_trip(to_place="ZTPLACE-VAL", purpose="supplies", miles="12", date=DAY, ctx=None)
    me["user"] = SAM
    con = sqlite3.connect(path)
    stops = dict(con.execute("SELECT job_id, id FROM route_stops").fetchall())
    trips = con.execute("SELECT trip_id FROM mileage_trips").fetchall() if "✅" in trip else []
    con.close()
    return {"db": path, "desk": desk, "ticket": ticket, "stops": stops, "trip": trips[0][0] if trips else "", "trip_out": trip}


def rows_of_val(w):
    """Everything of Val's, exactly as stored."""
    out = []
    c = sqlite3.connect(w["db"])
    for sql in ("SELECT * FROM jobs WHERE job_id = 'JOB-0202'", "SELECT * FROM time_entries WHERE entry_id = 'TE-0202'",
                "SELECT * FROM route_stops WHERE job_id = 'JOB-0202'", "SELECT * FROM mileage_trips WHERE to_label LIKE 'ZTPLACE%'"):
        out.append(c.execute(sql).fetchall())
    c.close()
    c = sqlite3.connect(w["desk"])
    out.append(c.execute("SELECT * FROM tickets WHERE ticket_id = ?", (w["ticket"],)).fetchall())
    c.close()
    return out


def test_every_crew_tool_exists_on_the_server(mcp):
    from estimator.mcp_tools import est_tools                        # the Estimator's are registered from its own module
    missing = [t for t in CREW_TOOLS if not callable(getattr(mcp, t, None) or getattr(est_tools, t, None))]
    assert missing == []


def test_the_setup_really_holds_things_of_vals(world):
    rows = rows_of_val(world)
    assert all(rows), (world["trip_out"], rows)


READS = [
    ("read_job_spreadsheet", dict(sheet_name="Jobs_Schedule")), ("read_job_spreadsheet", dict(sheet_name="TimeLog")),
    ("read_job_spreadsheet", dict(sheet_name="Route_Planner")), ("get_board_updates", dict(since=DAY + "T00:00:00")),
    ("get_board_updates", dict(since=DAY + "T00:00:00", with_ids=True)),
    ("get_approved_route_stops", dict(start_date=DAY)), ("get_approved_route_stops", dict(start_date=DAY, crew="Val Other")),
    ("prescreen_route_jobs", dict(route_date=DAY, crew="Val Other")), ("get_route_drive_matrix", dict(route_date=DAY, crew="Val Other")),
    ("get_mileage_log", dict(start_date=DAY, end_date=DAY)), ("get_mileage_log", dict(start_date=DAY, end_date=DAY, crew="Val Other")),
    ("get_mileage_report", dict(start_date=DAY, end_date=DAY)), ("get_mileage_report", dict(start_date=DAY, end_date=DAY, crew="Val Other")),
    ("review_mileage_log", dict(start_date=DAY, end_date=DAY, crew="Val Other")), ("manage_vehicles", dict(action="list")),
    ("my_tickets", {}), ("list_tickets", {}), ("list_tickets", dict(assignee="u-val")), ("list_tickets", dict(text="secret")),
    ("search_tickets", dict(query="secret leak")),
]


@pytest.mark.parametrize("tool,args", READS, ids=[f"{t}-{i}" for i, (t, _) in enumerate(READS)])
def test_nothing_of_another_persons_comes_back(mcp, world, tool, args):
    assert tool in CREW_TOOLS
    out = str(getattr(mcp, tool)(ctx=None, **args))
    if out.lstrip().startswith("{"):
        json.loads(out)
    found = [x for x in OTHERS if x in out]
    assert not found, (tool, found, out[:600])


def test_another_persons_ticket_cant_be_opened(mcp, world):
    out = mcp.get_ticket(world["ticket"], ctx=None)
    assert "for Val only" not in out and "Val's secret" not in out, out


@pytest.mark.parametrize("tool,args", [
    ("update_job_spreadsheet", lambda w: dict(job_identifier="JOB-0202", updates={"Job Status": "Cancelled"}, id_column="JobID",
                                              sheet_name="Jobs_Schedule")),
    ("pause_job", lambda w: dict(job_id="JOB-0202", reason="x")),
    ("job_cancelled_on_arrival", lambda w: dict(job_id="JOB-0202")),
    ("schedule_next_recurring_job", lambda w: dict(job_identifier="JOB-0202", when="any")),
    ("delete_route_stop", lambda w: dict(stop_id=str(w["stops"]["JOB-0202"]), confirm=True)),
    ("reorder_route_stop", lambda w: dict(stop_id=str(w["stops"]["JOB-0202"]), new_position=1)),
    ("pin_route_stop", lambda w: dict(route_date=DAY, job_id="JOB-0202", position=1)),
    ("pin_route_stop", lambda w: dict(route_date=DAY, job_id="JOB-0202", position=1, crew="Val Other")),
    ("apply_route_order", lambda w: dict(route_date=DAY, stop_order=["JOB-0202"], crew="Val Other")),
    ("apply_route_order", lambda w: dict(route_date=DAY, stop_order=["JOB-0202"])),
    ("replan_route_day", lambda w: dict(route_date=DAY, crew="Val Other")),
    ("approve_route_schedule", lambda w: dict(route_date=DAY, crew="Val Other")),
    ("unapprove_route_schedule", lambda w: dict(route_date=DAY, crew="Val Other")),
    ("suggest_route_schedule", lambda w: dict(route_date=DAY, crew="Val Other")),
    ("update_mileage_trip", lambda w: dict(trip_id=w["trip"], reason="x", miles="99")),
    ("fix_mileage_gap", lambda w: dict(entry_id="TE-0202", clock_out_time="17:00", reason="x")),
    ("build_mileage_log", lambda w: dict(date=DAY, crew="Val Other")),
    ("update_ticket", lambda w: dict(ticket_id=w["ticket"], title="hacked")),
    ("set_ticket_state", lambda w: dict(ticket_id=w["ticket"], state="Fixed", reason="x")),
    ("assign_ticket", lambda w: dict(ticket_id=w["ticket"], assignee="u-sam")),
    ("add_ticket_note", lambda w: dict(ticket_id=w["ticket"], note="hello")),
    ("reply_to_customer", lambda w: dict(ticket_id=w["ticket"], message="hello", preview=False)),
], ids=lambda v: v if isinstance(v, str) else "")
def test_nothing_of_another_persons_changes(mcp, world, tool, args):
    assert tool in CREW_TOOLS
    before = rows_of_val(world)
    try:
        out = str(getattr(mcp, tool)(ctx=None, **args(world)))
    except AssertionError as exc:
        out = str(exc)
    assert rows_of_val(world) == before, (tool, out[:400])


def test_the_route_email_only_ever_holds_the_persons_own_route(mcp, world, monkeypatch):
    seen = []
    monkeypatch.setattr(mcp, "_email_route_results", lambda db, day, crew, *a, **k: seen.append(crew) or "sent")
    mcp.email_route_now(DAY, crew="Val Other", ctx=None)
    assert [s.lower() for s in seen] == ["sam crew"]


def test_their_own_work_still_works(mcp, world):
    assert "JOB-0101" in mcp.read_job_spreadsheet(sheet_name="Jobs_Schedule", ctx=None)
    assert mcp.pin_route_stop(DAY, "JOB-0101", 1, ctx=None).startswith("✅")
    assert "✅" in mcp.pause_job("JOB-0101", ctx=None)
    out = mcp.create_ticket("Truck needs tires", ctx=None)
    assert "Filed" in out and "Truck needs tires" in mcp.list_tickets(ctx=None)
