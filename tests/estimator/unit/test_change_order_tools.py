"""2026-12-06 (David: close the change-order gaps): the change-order MCP tools.

Covers est_create_change_order / est_list_change_orders / est_get_change_order and the
est_director_next(change_order=...) forwarding, all through the MCP tool layer: create
(asks first) -> price -> quote -> accept -> the job's amount goes up, no second job.
The Director pieces themselves are covered by test_director_change_orders.py (which drives
engine.next_step directly); these tests go through the tools only, so the forwarding gap
in est_director_next is locked here too.
"""
import asyncio
import json

import pytest

from estimator.bids import service as bids
from estimator.mcp_tools import est_tools as t

CUSTOMER = {"name": "Pat Smith", "email": "pat@example.com", "address": "1 Main St"}


def j(s):
    assert isinstance(s, str)
    return json.loads(s)


def _won_via_tools(fake_host):
    """A quick-quote Director job driven to done through the tools: sent, won, converted."""
    r = j(t.est_director_start("pressure wash", answers={"driveway_sqft": 1000}, customer=CUSTOMER))
    jid = r["job"]["id"]
    r = j(t.est_director_next(jid, approve=True, confirm_sample_prices=True, send=True, confirm=True))
    r = j(t.est_director_next(jid, outcome="won"))
    r = j(t.est_director_next(jid, convert=True, confirm=True))
    assert r["job"]["state"] == "done" and r["estimate"]["status"] == "won"
    return {"parent_id": r["estimate"]["id"], "parent_job_id": jid,
            "parent_total_cents": r["estimate"]["total_cents"]}


def _tool_text(res):
    """Text out of a FastMCP call_tool result: a (content blocks, {'result': ...}) tuple."""
    if isinstance(res, tuple) and len(res) == 2 and isinstance(res[1], dict) and "result" in res[1]:
        return res[1]["result"]
    if hasattr(res, "content"):
        res = res.content
    while isinstance(res, (list, tuple)) and res:
        res = res[0]
    if isinstance(res, dict):
        return res.get("text", json.dumps(res))
    if isinstance(res, str):
        return res
    return res.text


def test_create_change_order_tool_asks_first_then_makes_it(fake_host):
    won = _won_via_tools(fake_host)
    ask = j(t.est_create_change_order(won["parent_id"], "extend the patio 10 ft"))
    assert ask["error"] == "needs_confirmation" and "Make change order 1" in ask["message"]
    assert j(t.est_list_change_orders(won["parent_id"]))["count"] == 0   # nothing yet
    made = j(t.est_create_change_order(won["parent_id"], "extend the patio 10 ft", confirm=True))
    assert made["id"] != won["parent_id"] and made["status"] == "draft"
    assert made["title"].endswith("Change order 1")
    co = made["change_order"]
    assert co["n"] == 1 and co["of_estimate_id"] == won["parent_id"]
    assert co["job_id"] and co["summary"] == "extend the patio 10 ft"
    assert made["director_job_id"] is not None
    assert j(t.est_list_change_orders(won["parent_id"]))["count"] == 1


def test_create_change_order_tool_gates(fake_host):
    draft = j(t.est_create_estimate("not accepted yet"))
    # No accepted quote: reopen for changes, not a change order.
    r = j(t.est_create_change_order(draft["id"], "add blinds", confirm=True))
    assert r["error"] == "not_editable" and "reopen it for changes" in r["message"]
    assert j(t.est_list_change_orders(draft["id"]))["count"] == 0
    # A change order has to say what is added.
    won = _won_via_tools(fake_host)
    assert j(t.est_create_change_order(won["parent_id"], "", confirm=True))["error"] == "invalid_input"
    assert "say what the customer wants" in j(t.est_create_change_order(
        won["parent_id"], "   ", confirm=True))["message"]
    assert j(t.est_create_change_order(999, "add blinds", confirm=True))["error"] == "not_found"
    assert j(t.est_get_change_order(999))["error"] == "not_found"


def test_list_and_get_change_orders(fake_host):
    won = _won_via_tools(fake_host)
    pid = won["parent_id"]
    first = j(t.est_create_change_order(pid, "extend the patio 10 ft", confirm=True))
    second = j(t.est_create_change_order(pid, "add the back steps", confirm=True))
    lst = j(t.est_list_change_orders(pid))
    assert lst["count"] == 2
    assert [c["n"] for c in lst["change_orders"]] == [1, 2]
    assert [c["id"] for c in lst["change_orders"]] == [first["id"], second["id"]]
    assert lst["change_orders"][1]["summary"] == "add the back steps"
    assert lst["change_orders"][1]["title"].endswith("Change order 2")
    assert lst["change_orders"][0]["total_cents"] == 0   # empty, unpriced
    info = j(t.est_get_change_order(second["id"]))
    assert info["change_order"]["n"] == 2 and info["change_order"]["of_estimate_id"] == pid
    assert info["change_order"]["of_title"] == first["change_order"]["of_title"]
    assert info["change_order"]["job_id"] == first["change_order"]["job_id"]
    assert info["change_order"]["summary"] == "add the back steps"
    # The parent isn't a change order.
    assert j(t.est_get_change_order(pid))["change_order"] is None


def test_director_next_forwards_change_order(fake_host):
    """The forwarding gap: est_director_next must pass change_order to director.next_step."""
    won = _won_via_tools(fake_host)
    ask = j(t.est_director_next(won["parent_job_id"], change_order=True,
                                change_summary="add the back steps"))
    assert ask["error"] == "needs_confirmation" and "Make change order 1" in ask["message"]
    out = j(t.est_director_next(won["parent_job_id"], change_order=True,
                                change_summary="add the back steps", confirm=True))
    assert out["change_order"]["n"] == 1
    assert out["change_order"]["of_estimate_id"] == won["parent_id"]
    assert out["job"]["id"] != won["parent_job_id"] and out["estimate"]["id"] != won["parent_id"]
    assert out["estimate"]["status"] == "draft"
    # The Director's estimate summary carries no title; the estimate itself does.
    assert j(t.est_get_estimate(out["estimate"]["id"]))["title"].endswith("Change order 1")
    assert j(t.est_list_change_orders(won["parent_id"]))["count"] == 1


def test_change_order_end_to_end_through_the_tools(fake_host):
    """Create via the tool -> price -> quote -> accept -> the job's amount goes up, no second job."""
    won = _won_via_tools(fake_host)
    parent_total = won["parent_total_cents"]
    made = j(t.est_create_change_order(won["parent_id"], "extend the patio 10 ft", confirm=True))
    co_id, co_job = made["id"], made["director_job_id"]
    job_id = made["change_order"]["job_id"]
    assert job_id and fake_host.named("create_job")          # the parent's job exists
    priced = j(t.est_add_line_item(co_id, made["rev"], "material", "Extra 10 ft of patio",
                                   "1", "ea", unit_cost_cents=50000))
    assert priced["totals"]["total_cents"] == 50000
    r = j(t.est_director_next(co_job, ready=True))
    assert r["job"]["stage"] == "approve" and r["estimate"]["total_cents"] == 50000
    r = j(t.est_director_next(co_job, approve=True))
    assert r["estimate"]["status"] == "approved" and r["job"]["stage"] == "write_bid"
    r = j(t.est_director_next(co_job, send=True, confirm=True))
    assert r["job"]["stage"] == "follow_up"
    r = j(t.est_director_next(co_job, outcome="won"))
    assert r["job"]["state"] == "waiting_on_user" and "Add it to job" in r["next_step"]["say"]
    ask = j(t.est_director_next(co_job, convert=True))
    assert ask["error"] == "needs_confirmation" and f"sets job {job_id} to" in ask["message"]
    jobs_before = len(fake_host.named("create_job"))
    out = j(t.est_director_next(co_job, convert=True, confirm=True))
    assert out["job"]["state"] == "done" and out["estimate"]["status"] == "won"
    assert len(fake_host.named("create_job")) == jobs_before           # no second job
    upd = fake_host.named("update_job_spreadsheet")[-1]
    assert upd["job_identifier"] == job_id and upd["id_column"] == "JobID"
    assert upd["updates"]["Quote Amount ($)"] == bids.dollars(parent_total + 50000)
    assert any("quote_id" in n for n in out["notes"])                  # Created in AI-Prowler: quote_id ...
    assert j(t.est_list_change_orders(won["parent_id"]))["change_orders"][0]["status"] == "won"


def test_new_tools_registered_on_fastmcp_and_callable(monkeypatch, fake_host):
    """The tools are on a real FastMCP server, and a real MCP call_tool invocation works."""
    import sys
    # In the full run other tests leave a stand-in FastMCP (_FakeFastMCP, no list_tools) in sys.modules: drop the
    # mcp modules for this test so the real package is imported (monkeypatch puts the others back afterwards).
    for name in [k for k in sys.modules if k == "mcp" or k.startswith("mcp.")]:
        monkeypatch.delitem(sys.modules, name)
    pytest.importorskip("mcp")
    from mcp.server.fastmcp import FastMCP
    server = FastMCP("change-order-tools-test")
    names = t.register(server)
    listed = {tool.name for tool in asyncio.run(server.list_tools())}
    for n in ("est_create_change_order", "est_list_change_orders", "est_get_change_order"):
        assert n in names and n in listed
    won = _won_via_tools(fake_host)
    made = j(t.est_create_change_order(won["parent_id"], "extend the patio 10 ft", confirm=True))
    res = asyncio.run(server.call_tool("est_list_change_orders", {"estimate_id": won["parent_id"]}))
    out = json.loads(_tool_text(res))
    assert out["count"] == 1 and out["change_orders"][0]["id"] == made["id"]
    res = asyncio.run(server.call_tool("est_get_change_order", {"estimate_id": made["id"]}))
    assert json.loads(_tool_text(res))["change_order"]["n"] == 1
