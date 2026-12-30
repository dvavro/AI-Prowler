"""On a server the Estimator's tools work as the person calling (2026-12-27; before, everybody's Claude, Grok or Muse worked as the owner):
field crew look, without costs or margins, and change nothing."""
import json

import pytest

from estimator.context import PERSONAL_COMPANY_ID
from estimator.mcp_tools import est_tools as t

BAD = ("cost", "margin", "overhead", "profit", "burden", "markup")
WHO = {"now": None}


@pytest.fixture
def tools(monkeypatch):
    monkeypatch.setattr(t, "_context_provider", t.context_for(lambda: WHO["now"]))
    WHO["now"] = None
    return {f.__name__: t._for_caller(f) for f in t.TOOLS}


def person(role, **kw):
    WHO["now"] = dict({"id": f"u-{role}", "name": role, "role": role}, **kw)


def j(s):
    return json.loads(s)


@pytest.fixture
def estimate(tools):
    person("owner")
    e = j(tools["est_create_estimate"]("Miller driveway"))
    r = j(tools["est_add_line_item"](e["id"], e["rev"], "labor", "Helper", "4", "hr", unit_cost_cents=3000))
    assert r["ok"], r
    return e["id"], r["rev"]


def keys(v):
    if isinstance(v, dict):
        for k, x in v.items():
            yield str(k)
            yield from keys(x)
    elif isinstance(v, list):
        for x in v:
            yield from keys(x)


def test_crew_see_the_estimate_and_no_costs(tools, estimate):
    eid, _ = estimate
    person("owner")
    assert [k for k in keys(j(tools["est_get_estimate"](eid))) if "cost" in k]          # the owner does
    person("field_crew")
    for name, args in (("est_get_estimate", (eid,)), ("est_list_estimates", ()), ("est_project_status", (eid,)), ("est_jobs_board", ())):
        out = j(tools[name](*args))
        assert out["ok"], (name, out)
        assert not [k for k in keys(out) if any(b in k.lower() for b in BAD)], name
    got = j(tools["est_get_estimate"](eid))
    assert "Miller driveway" in json.dumps(got) and "Helper" in json.dumps(got) and "3000" not in json.dumps(got)


def test_crew_change_nothing(tools, estimate):
    eid, rev = estimate
    person("field_crew")
    import inspect
    for name, fn in tools.items():
        if name in t.FIELD_TOOLS:
            continue
        need = [p for p in inspect.signature(fn).parameters.values() if p.default is p.empty and p.kind == p.POSITIONAL_OR_KEYWORD]
        out = j(fn(*[eid] * len(need)))
        assert out["ok"] is False and out["error"] == "permission_denied" and "field crew" in out["message"], (name, out)
    person("owner")
    assert j(tools["est_get_estimate"](eid))["rev"] == rev


def test_what_crew_may_use_only_reads(tools):
    assert t.FIELD_TOOLS <= set(tools)
    for n in t.FIELD_TOOLS:
        assert not any(w in n for w in ("create", "update", "add", "delete", "set_", "save", "approve", "send", "run", "import", "export")), n


def test_the_office_works_as_itself(tools, estimate):
    eid, rev = estimate
    for role in ("staff", "manager", "owner"):
        person(role)
        r = j(tools["est_add_line_item"](eid, rev, "labor", role, "1", "hr", unit_cost_cents=100))
        assert r["ok"], (role, r)
        rev = r["rev"]
        assert t._ctx().user_id == f"u-{role}" and t._ctx().role == role and t._ctx().mode == "server"


@pytest.mark.parametrize("who", [{}, {"id": "x"}, {"id": "x", "role": "boss"}, {"id": "x", "role": "staff", "estimator_role": "none"},
                                 {"id": "x", "role": "owner", "estimator_role": "none"}])
def test_no_role_here_no_estimator(tools, who):
    WHO["now"] = who
    for name in ("est_list_estimates", "est_create_estimate", "pricebook_get"):
        out = j(tools[name](*(["x"] if name == "est_create_estimate" else [])))
        assert out["ok"] is False and out["error"] == "permission_denied", (who, name, out)


def test_the_same_company_as_the_app(tools, estimate):
    person("owner", company_id="acme-roofing")
    assert t._ctx().company_id == "acme-roofing" and j(tools["est_list_estimates"]())["estimates"] == []
    person("owner")
    assert t._ctx().company_id == PERSONAL_COMPANY_ID and len(j(tools["est_list_estimates"]())["estimates"]) == 1


def test_the_server_itself_and_a_personal_install_work_as_before(tools):
    WHO["now"] = None
    assert t._ctx().role == "owner" and t._ctx().mode != "server" and j(tools["est_list_estimates"]())["ok"]


def test_lexi_and_the_tools_agree_on_what_crew_get():
    from lexi import server_limits as sl
    lexis = {n for n in sl.CREW_TOOLS if n.startswith(("est_", "plan_", "symbol_"))}
    assert lexis and lexis <= t.FIELD_TOOLS
