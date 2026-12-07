import asyncio
import inspect

import pytest

import crm_db
import crm_mcp_tools as tools
import crm_timeline


def test_timeline_merges_sources_newest_first(db_path):
    crm_db.add_interaction(db_path, "CUST-0001", "call", "Asked for pressure washing quote",
                           direction="in", occurred_at="2026-10-19T15:00:00+00:00")
    t = crm_timeline.get_timeline(db_path, "CUST-0001")
    kinds = [e["kind"] for e in t["events"]]
    assert kinds == ["job", "invoice", "job", "quote", "interaction"]
    assert t["summary"]["lifetime_value"] == 100.0
    assert t["summary"]["open_balance"] == 50.0
    assert t["summary"]["open_quotes"] == 1
    assert t["summary"]["next_job_date"] == "2099-01-15"


def test_timeline_kind_filter_and_limit(db_path):
    t = crm_timeline.get_timeline(db_path, "CUST-0001", kinds=["quote"])
    assert [e["kind"] for e in t["events"]] == ["quote"]
    assert len(crm_timeline.get_timeline(db_path, "CUST-0001", limit=2)["events"]) == 2


def test_retired_interaction_hidden(db_path):
    r = crm_db.add_interaction(db_path, "CUST-0002", "note", "Wrong customer")
    crm_db.retire_interaction(db_path, r["interaction_id"])
    assert crm_timeline.get_timeline(db_path, "CUST-0002")["events"] == []


def test_tools_end_to_end(db_path):
    assert "Maria Torres" in tools.crm_list_customers(search="torres")
    out = tools.crm_update_customer_profile("CUST-0001", status="Active", add_tags="vip,residential",
                                            preferred_contact="SMS", user="jamie")
    assert "Tags: vip, residential" in out and "Preferred contact: sms" in out
    assert "Added contact" in tools.crm_add_contact("CUST-0001", "Carlos Torres", role="Spouse")
    assert "Logged call" in tools.crm_add_interaction("CUST-0001", "call", "Confirmed Friday visit",
                                                       direction="out")
    tl = tools.crm_get_customer_timeline("CUST-0001")
    assert "Confirmed Friday visit" in tl and "Quote QTE-0001" in tl
    assert "Carlos Torres" in tools.crm_get_customer("CUST-0001")


def test_tools_return_friendly_errors(db_path):
    assert tools.crm_get_customer("CUST-9999").startswith("Could not do that")
    assert tools.crm_add_interaction("CUST-0001", "fax", "x").startswith("Could not do that")
    assert tools.crm_update_customer_profile("CUST-0001") == "Nothing to change."


def test_register_uses_tool_decorator():
    registered = []

    class FakeMCP:
        def tool(self):
            def deco(fn):
                registered.append(fn.__name__)
                return fn
            return deco

    names = tools.register(FakeMCP())
    assert names == registered and "crm_get_customer_timeline" in names and len(names) == 45


class _FakeCtx:
    pass


class _FakeMCP:
    def __init__(self):
        self.tools = {}

    def tool(self):
        def deco(fn):
            self.tools[fn.__name__] = fn
            return fn
        return deco


USERS = {"own": {"role": "owner"}, "crew": {"role": "field_crew"}, "staff": {"role": "Staff"}}


def test_server_roles_are_checked(db_path):
    server = _FakeMCP()
    tools.register(server, current_user=lambda ctx: None if ctx is None else USERS[ctx],
                   context_cls=_FakeCtx)
    guarded = server.tools["crm_health_settings"]
    assert guarded(ctx="crew") == tools.NO_ACCESS
    assert guarded(ctx="own").startswith("Health settings:")
    assert guarded(ctx="staff").startswith("Health settings:")
    assert guarded().startswith("Health settings:")      # personal mode: no login
    sig = inspect.signature(guarded)
    assert sig.parameters["ctx"].annotation is _FakeCtx and "no_contact_days" in sig.parameters

    def broken(ctx):
        raise ValueError("no auth")
    other = _FakeMCP()
    tools.register(other, current_user=broken, context_cls=_FakeCtx)
    assert other.tools["crm_today"](ctx="x") == tools.NO_ACCESS


def test_real_fastmcp_hides_ctx(db_path):
    fastmcp = pytest.importorskip("mcp.server.fastmcp")   # AI Prowler uses mcp 1.x
    server = fastmcp.FastMCP("test")
    tools.register(server, current_user=lambda ctx: None, context_cls=fastmcp.Context)
    listed = asyncio.run(server.list_tools())
    assert len(listed) == 45
    for t in listed:   # the request context is filled in by the server, never by the AI
        assert "ctx" not in t.inputSchema.get("properties", {}), t.name
    out = asyncio.run(server.call_tool("crm_health_settings", {}))
    assert "Health settings:" in str(out)
