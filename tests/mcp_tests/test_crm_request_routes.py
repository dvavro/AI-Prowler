"""2026-12-10 (David, CRM spec 9.14): the company's public Request-a-bid page is served at /crm/request, with
/crm/request-info and /crm/request-send, by the same code as the sign-up page - no sign-in."""
import asyncio
import json


def _get(mcp_module, path, method="GET", body=b""):
    sent = []

    async def send(m):
        sent.append(m)

    async def receive():
        return {"type": "http.request", "body": body, "more_body": False}

    scope = {"method": method, "headers": [], "client": ["10.0.0.9", 1]}
    asyncio.run(mcp_module._crm_app_serve(path, send, scope=scope, receive=receive))
    status = sent[0]["status"]
    return status, b"".join(m.get("body", b"") for m in sent[1:])


def test_request_page_routes(mcp_module, monkeypatch):
    monkeypatch.setattr(mcp_module, "_crm_turned_off", lambda disabled=None: False)
    assert {"/crm/request", "/crm/request-info", "/crm/request-send"} <= mcp_module._CRM_SIGNUP_PATHS
    st, page = _get(mcp_module, "/crm/request?from=nextdoor")      # also puts the crm folder on the path
    assert st == 200 and b"/crm/request-send" in page
    import crm_request
    monkeypatch.setattr(crm_request, "page_info", lambda db: {"on": False, "title": "Request a bid", "business": "X"})
    st, info = _get(mcp_module, "/crm/request-info")
    assert st == 200 and json.loads(info)["title"] == "Request a bid"
    got = {}
    monkeypatch.setattr(crm_request, "handle_json", lambda b, v, db=None: got.update(body=b, visitor=v) or
                        (200, {"ok": True, "message": "Thanks", "saved": True}))
    st, ans = _get(mcp_module, "/crm/request-send", "POST", b'{"name": "Lee"}')
    assert st == 200 and json.loads(ans) == {"ok": True, "message": "Thanks"}
    assert got == {"body": b'{"name": "Lee"}', "visitor": "10.0.0.9"}
    st, _ = _get(mcp_module, "/crm/request-send")
    assert st == 405
    st, page = _get(mcp_module, "/crm/signup")                      # the sign-up page is unchanged
    assert st == 200 and b"/crm/signup-send" in page


def test_request_page_is_closed_while_the_crm_is_off(mcp_module, monkeypatch):
    monkeypatch.setattr(mcp_module, "_crm_turned_off", lambda disabled=None: True)
    st, info = _get(mcp_module, "/crm/request-info")
    assert st == 200 and json.loads(info)["on"] is False
    st, ans = _get(mcp_module, "/crm/request-send", "POST", b'{"name": "Lee"}')
    assert json.loads(ans)["ok"] is False and "isn't taking requests" in json.loads(ans)["message"]


def test_crm_switch_follows_its_core_tool(mcp_module):
    """2026-12-10: the CRM is off when its core read tool is off (the "CRM" group unticked)."""
    assert mcp_module._crm_turned_off(disabled=frozenset({"crm_list_customers"})) is True
    assert mcp_module._crm_turned_off(disabled=frozenset()) is False
    assert "Setup" in mcp_module._CRM_OFF_MESSAGE and "MCP Tool Configuration" in mcp_module._CRM_OFF_MESSAGE
