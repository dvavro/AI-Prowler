"""Working together on the web (takeoff parity F9, 2026-12-04): presence, the change feed, "what changed since I
left?", sheet comments, and field crew - the Phase 5 gate's API test: field crew can't read costs."""
import json

import pytest

from estimator.api import auth, nav, router

API = "/estimator-api"
NOW = "2026-12-04T10:00:00+00:00"


@pytest.fixture
def plan(call):
    eid = call("POST", f"{API}/estimates", {"title": "Collab job"}).json()
    eid = (eid.get("estimate") or eid)["id"]
    conn = router._open_db()
    try:
        ps = conn.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type,"
                          " file_size, sha256, status, uploaded_by, created_at) VALUES ('default', ?, 'x.pdf',"
                          " 'Job.pdf', 'pdf', 1, 'aa', 'processed', 'owner', ?)", (eid, NOW)).lastrowid
        sid = conn.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title) VALUES"
                           " ('default', ?, 1, 'A-101', 'FLOOR PLAN')", (ps,)).lastrowid
        conn.commit()
    finally:
        conn.close()
    return {"est": eid, "ps": ps, "sheet": sid}


def test_presence_feed_and_comments_between_two_people(call, plan, session_for):          # WCO-01
    auth.configure(mode="server")
    maria, ed = session_for("manager", "maria"), session_for("staff", "ed")
    r = call("POST", f"{API}/estimates/{plan['est']}/presence", {"sheet_id": plan["sheet"]}, headers=maria)
    assert r.status == 200, r.body
    here = call("GET", f"{API}/estimates/{plan['est']}/presence", headers=ed).json()
    assert here["text"] == "Maria is on A-101."                    # 2026-12-05: her name, not her login id
    assert here["people"][0]["user"] == "maria"
    c = call("POST", f"{API}/sheets/{plan['sheet']}/comments", {"text": "Door swing?", "x": 0.5, "y": 0.5},
             headers=maria).json()
    assert c["comment"]["author"] == "maria"
    feed = call("GET", f"{API}/estimates/{plan['est']}/changes", headers=ed).json()
    assert feed["items"][-1]["text"] == "maria commented on a sheet A-101"
    left = call("POST", f"{API}/estimates/{plan['est']}/changes/since-i-left", {"use_ai": False}, headers=ed).json()
    assert left["by"] == "plain" and "maria commented on a sheet" in left["summary"]
    assert call("POST", f"{API}/comments/{c['comment']['id']}/resolve", {}, headers=ed).json()["comment"]["resolved"]
    # the live stream (polled every SSE_POLL_SECONDS = 1 s) carries the comment as a pointer, so the other browser's
    # open sheet redraws its comments within the gate's 2 s
    from estimator.api import live, server
    conn = router._open_db()
    try:
        got = live.updates(conn, __import__("estimator.context", fromlist=["x"]).personal_context(), 0)["events"]
    finally:
        conn.close()
    assert [e["action"] for e in got][-2:] == ["comment_added", "comment_resolved"]
    assert server.SSE_POLL_SECONDS <= 1.0


def test_field_crew_reads_plans_and_comments_but_never_costs(call, plan, session_for):    # WCO-02 (the gate)
    auth.configure(mode="server")
    pat = session_for("field", "pat")
    me = call("GET", f"{API}/me", headers=pat).json()["me"]
    assert [s["id"] for s in me["menu"]] == ["dashboard", "jobs", "projects", "plans", "reviews", "estimates", "help"]
    assert not any(me["permissions"].values())
    assert call("GET", f"{API}/collab/plans", headers=pat).json()["plans"][0]["title"] == "Collab job"
    assert call("GET", f"{API}/estimates/{plan['est']}/plans", headers=pat).status == 200
    assert call("GET", f"{API}/sheets/{plan['sheet']}", headers=pat).status == 200
    ps = call("GET", f"{API}/plan-sets/{plan['ps']}", headers=pat)
    assert ps.status == 200 and ps.json()["sheets"][0]["sheet_no"] == "A-101" and "cents" not in ps.body.decode()
    assert call("POST", f"{API}/sheets/{plan['sheet']}/comments", {"text": "Check grid line 3"},
                headers=pat).status == 200
    est = call("GET", f"{API}/estimates/{plan['est']}", headers=pat).json()
    assert "unit_cost_cents" not in json.dumps(est) and "cost_cents" not in json.dumps(est)
    assert call("GET", f"{API}/estimates/{plan['est']}/detail", headers=pat).status == 200
    for path in ("/dashboard", "/estimates"):  # no /projects route in the API; the list is /estimates
        assert call("GET", API + path, headers=pat).status == 200, path
    for path in ("/price-book", f"/estimates/{plan['est']}/takeoff", "/bids",
                 f"/reports/takeoff/{plan['est']}/summary"):
        r = call("GET", API + path, headers=pat)
        assert r.status == 403 and r.json()["error"] == "permission_denied", path
        assert "cents" not in r.body.decode() and "total" not in r.body.decode()
    r = call("POST", f"{API}/comments/1/resolve", {}, headers=pat)
    assert r.status == 403


def test_nav_and_screens_know_field_crew():                                           # WCO-03
    assert [s["id"] for s in nav.menu_for("field")] == ["dashboard", "jobs", "projects", "plans", "reviews", "estimates", "help"]
    assert nav.permissions("field")["see_margins"] is False
    assert not any(nav.permissions("field").values())
    app = (router.WEB_DIR / "app.js").read_text(encoding="utf-8")
    assert "state.redrawComments()" in app
    assert "function changeFeedCard" in app
    assert '"/changes/since-i-left"' in app and "function sheetComments" in app
    assert "startPresence" in app
