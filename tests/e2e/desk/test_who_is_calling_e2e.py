"""A real team server, asked over /mcp the way Claude, Grok and Muse ask it, each person with their own sign-in (2026-12-27): HR records and
the Estimator go by who is calling. Throwaway server and home folder; no AI, no browser."""
import json
import urllib.error
import urllib.request

import pytest

from conftest import TOKEN_OF, _start, _stop
from test_lexi_every_page_e2e import _home

pytestmark = pytest.mark.e2e


@pytest.fixture(scope="module")
def team(tmp_path_factory):
    home = _home(tmp_path_factory, "roles_team")
    s = _start("business", tmp_path_factory, also_on=("crm", "job_tracker", "hr"),
               extra_env=dict(home, ESTIMATOR_DATA_DIR=str(tmp_path_factory.mktemp("roles_est")), ESTIMATOR_WATCHER="off"))
    yield s
    _stop(s)


def rpc(server, name, method, params, sid=""):
    head = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream", "Authorization": f"Bearer {TOKEN_OF[name]}"}
    if sid:
        head["mcp-session-id"] = sid
    body = {"jsonrpc": "2.0", "method": method, "params": params}
    if not method.startswith("notifications/"):
        body["id"] = 1
    req = urllib.request.Request(server.base + "/mcp", data=json.dumps(body).encode(), headers=head)
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            raw, got = r.read().decode("utf-8"), r.headers.get("mcp-session-id") or ""
    except urllib.error.HTTPError as e:
        raise AssertionError((method, e.code, e.read()[:300]))
    data = [x[5:].strip() for x in raw.splitlines() if x.startswith("data:")] or ([raw] if raw.strip().startswith("{") else [])
    return (json.loads(data[-1]) if data else {}), got


_sids = {}


def tool(server, name, what, **args):
    if name not in _sids:
        _d, _sids[name] = rpc(server, name, "initialize", {"protocolVersion": "2025-03-26", "capabilities": {}, "clientInfo": {"name": "t", "version": "1"}})
        rpc(server, name, "notifications/initialized", {}, _sids[name])
    d, _ = rpc(server, name, "tools/call", {"name": what, "arguments": args}, _sids[name])
    return " ".join(c.get("text", "") for c in d["result"]["content"])


CREW, STAFF, MANAGER, OWNER = "Cris Crew", "Sam Staff", "Mia Manager", "Olive Owner"


def test_hr_records(team):
    made = tool(team, OWNER, "hr_create_employee", personal={"first_name": "ZTEST", "last_name": "Secret"},
                employment={"start_date": "2030-01-07", "work_state": "FL"}, compensation={})
    assert "EMP-" in made, made
    for who in (OWNER, MANAGER):
        assert "Secret" in tool(team, who, "hr_list_employees"), who
    for who in (STAFF, CREW):
        for what, args in (("hr_list_employees", {}), ("hr_get_employee", {"id_or_name": "Secret"}), ("hr_get_report", {"report_name": "headcount_by_department"}),
                           ("hr_backup_now", {})):
            out = tool(team, who, what, **args)
            assert "for the owner and managers" in out and "Secret" not in out, (who, what, out)


def test_everyone_has_their_own(team):
    for who in (CREW, STAFF, MANAGER):
        assert "Vacation (PTO)" in tool(team, who, "hr_my_time_off")
    assert "✅" in tool(team, CREW, "hr_my_time_off_request", start_date="2030-07-01")
    assert "2030-07-01" in tool(team, CREW, "hr_my_time_off") and "2030-07-01" not in tool(team, STAFF, "hr_my_time_off")
    assert "✅" in tool(team, CREW, "hr_my_clock", way="in") and "since" in tool(team, CREW, "hr_my_hours")
    assert "aren't clocked in" in tool(team, "Dee Crew", "hr_my_hours")


def test_the_estimator(team):
    e = json.loads(tool(team, STAFF, "est_create_estimate", title="ZTEST Miller roof"))
    assert e["ok"], e
    r = json.loads(tool(team, STAFF, "est_add_line_item", estimate_id=e["id"], rev=e["rev"], kind="labor", description="Helper", quantity="4",
                        unit="hr", unit_cost_cents=3131))
    assert r["ok"], r
    assert "3131" in tool(team, OWNER, "est_get_estimate", estimate_id=e["id"])
    seen = tool(team, CREW, "est_get_estimate", estimate_id=e["id"])
    assert "ZTEST Miller roof" in seen and "3131" not in seen and "cost" not in seen.lower()
    no = json.loads(tool(team, CREW, "est_create_estimate", title="mine"))
    assert no["ok"] is False and no["error"] == "permission_denied"
    assert json.loads(tool(team, CREW, "pricebook_get"))["error"] == "permission_denied"


def test_the_crm_stays_with_the_office(team):
    assert "only available to owner" in tool(team, CREW, "crm_list_customers")
    assert "only available to owner" not in tool(team, STAFF, "crm_list_customers")
