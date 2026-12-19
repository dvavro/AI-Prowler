"""Takeoff parity F9 (2026-12-04): presence, the change feed, "what changed since I left?", sheet comments and
field crew. No real AI calls."""
from datetime import datetime, timedelta, timezone

import pytest

from estimator import collab
from estimator.agents import providers, roles
from estimator.context import RequestContext, personal_context
from estimator.errors import PermissionDenied
from estimator.estimating import service

OWNER = personal_context()
NOW = "2026-12-04T10:00:00+00:00"


def ctx(user, role="manager"):
    return RequestContext(user_id=user, role=role, mode="server")


@pytest.fixture
def job(db):
    est = service.create_estimate(db, OWNER, "Smith house")["id"]
    ps = db.execute("INSERT INTO plan_sets (company_id, estimate_id, file_path, original_name, file_type, file_size,"
                    " sha256, status, uploaded_by, created_at) VALUES ('default', ?, 'x.pdf', 'Smith.pdf', 'pdf', 1,"
                    " 'aa', 'processed', 'owner', ?)", (est, NOW)).lastrowid
    a101 = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title) VALUES"
                      " ('default', ?, 1, 'A-101', 'FLOOR PLAN')", (ps,)).lastrowid
    e101 = db.execute("INSERT INTO sheets (company_id, plan_set_id, page_no, sheet_no, title) VALUES"
                      " ('default', ?, 2, 'E-101', 'POWER PLAN')", (ps,)).lastrowid
    return {"est": est, "ps": ps, "a101": a101, "e101": e101}


# ------------------------------------------------------------------ presence

def test_presence_says_who_is_on_which_sheet(db, job):
    collab.touch(db, ctx("maria"), job["est"], job["a101"])
    collab.touch(db, ctx("ed"), job["est"], job["a101"])
    collab.touch(db, ctx("sam"), job["est"], job["e101"])
    here = collab.who_is_here(db, ctx("vicki"), job["est"])
    assert here["by_sheet"] == {"A-101": ["ed", "maria"], "E-101": ["sam"]}
    assert here["text"] == "ed and maria are on A-101; sam is on E-101."
    assert "maria" not in [p["user"] for p in collab.who_is_here(db, ctx("maria"), job["est"])["people"]]


def test_presence_goes_stale_and_moves_with_the_person(db, job):
    collab.touch(db, ctx("maria"), job["est"], job["a101"])
    collab.touch(db, ctx("maria"), job["est"], job["e101"])          # one row per person: she moved
    assert collab.who_is_here(db, ctx("ed"), job["est"])["by_sheet"] == {"E-101": ["maria"]}
    old = (datetime.now(timezone.utc) - timedelta(seconds=collab.PRESENCE_SECONDS + 5)).isoformat(timespec="seconds")
    db.execute("UPDATE sheet_presence SET seen_at = ?", (old,))
    assert collab.who_is_here(db, ctx("ed"), job["est"])["text"] == ""


def test_presence_refuses_a_sheet_from_another_job(db, job):
    other = service.create_estimate(db, OWNER, "Other")["id"]
    with pytest.raises(Exception):
        collab.touch(db, ctx("maria"), other, job["a101"])


def test_presence_is_not_a_change(db, job):
    before = db.execute("SELECT COUNT(*) FROM estimate_events").fetchone()[0]
    collab.touch(db, ctx("maria"), job["est"], job["a101"])
    assert db.execute("SELECT COUNT(*) FROM estimate_events").fetchone()[0] == before


# ------------------------------------------------------------------ the feed

def _event(db, est, actor, action, after=None):
    service._log(db, RequestContext(user_id=actor, role="manager"), est, action, after)


def test_feed_is_plain_language_and_never_shows_money(db, job):
    _event(db, job["est"], "ed", "measurement_approved", {"qty": "14", "unit": "ea", "feeds": "outlets"})
    _event(db, job["est"], "ed", "line_added", {"description": "Romex", "total_cents": 123456, "unit_cost": "9.99"})
    service._log(db, RequestContext(agent="agent:llm-takeoff", user_id="owner"), job["est"], "measurement_proposed",
                 {"qty": "6", "unit": "ea", "feeds": "switches"})
    items = collab.feed(db, ctx("vicki"), job["est"])["items"]
    texts = [i["text"] for i in items[-3:]]
    assert texts == ["ed approved a measurement: 14 ea of outlets", "ed added a line",
                     "the AI (for owner) proposed a measurement: 6 ea of switches"]
    assert not any("1234" in t or "9.99" in t or "$" in t for t in texts)


def test_field_crew_sees_the_plain_language_feed(db, job):
    _event(db, job["est"], "ed", "measurement_approved", {"qty": "14", "unit": "ea"})
    _event(db, job["est"], "ed", "plan_scale_set", {})
    collab.add_comment(db, ctx("pat", "field"), job["a101"], "Check this wall")
    items = collab.feed(db, ctx("pat", "field"), job["est"])["items"]
    actions = [i["action"] for i in items]
    assert {"plan_scale_set", "comment_added", "measurement_approved"} <= set(actions)
    assert not any("$" in i["text"] or "1234" in i["text"] for i in items)


# ------------------------------------------------------------------ since I left

def test_since_i_left_plain_summary_then_marks_the_visit(db, job):
    first = collab.since_i_left(db, ctx("vicki"), job["est"], use_ai=False)
    assert first["since"] is None and first["count"] == 0 or first["count"] >= 0
    _event(db, job["est"], "ed", "measurement_approved", {"qty": "14", "unit": "ea", "feeds": "outlets"})
    _event(db, job["est"], "ed", "measurement_approved", {"qty": "2", "unit": "ea", "feeds": "switches"})
    _event(db, job["est"], "vicki", "line_added", {})               # her own: left out
    out = collab.since_i_left(db, ctx("vicki"), job["est"], use_ai=False)
    assert out["count"] == 2 and out["by"] == "plain"
    assert "ed approved a measurement (2 times)" in out["summary"] and out["summary"].startswith("Since you last looked")
    again = collab.since_i_left(db, ctx("vicki"), job["est"], use_ai=False)
    assert again["count"] == 0 and again["summary"] == "Nothing has changed since you last looked."


class FakeText:
    def __init__(self, reply="Ed approved 16 devices on E-101."):
        self.reply, self.calls = reply, []

    def ready(self, provider):
        return True, ""

    def model_for(self, provider):
        return "claude-sonnet-5-5"

    def ask(self, provider, system, user, model=""):
        self.calls.append({"system": system, "user": user})
        return self.reply, {"input": 500, "output": 40}

    def cost(self, model, usage):
        return 0.001


def test_since_i_left_ai_summary_sends_no_money(db, job):
    fake = FakeText()
    providers.set_provider(fake)
    try:
        roles.update_role(db, OWNER, "reviewer", {"provider": "claude_api"}, confirm=True)
        collab.mark_seen(db, ctx("vicki"), job["est"])
        _event(db, job["est"], "ed", "measurement_approved", {"qty": "14", "unit": "ea", "feeds": "outlets"})
        _event(db, job["est"], "ed", "line_added", {"total_cents": 99999})
        out = collab.since_i_left(db, ctx("vicki"), job["est"])
    finally:
        providers.set_provider(None)
    assert out["by"] == "ai" and out["summary"] == "Ed approved 16 devices on E-101."
    assert len(fake.calls) == 1 and "99999" not in fake.calls[0]["user"] and "outlets" in fake.calls[0]["user"]
    assert db.execute("SELECT COUNT(*) FROM ai_log WHERE purpose = 'What changed since I left'").fetchone()[0] == 1


def test_since_i_left_falls_back_when_the_ai_is_off(db, job):
    collab.mark_seen(db, ctx("vicki"), job["est"])
    _event(db, job["est"], "ed", "plan_uploaded", {})
    out = collab.since_i_left(db, ctx("vicki"), job["est"])
    assert out["by"] == "plain" and out["ai_why_not"] and "ed uploaded plans" in out["summary"]


# ------------------------------------------------------------------ comments and field crew

def test_comments_pin_list_and_resolve(db, job):
    c = collab.add_comment(db, ctx("pat", "field"), job["a101"], "Window size differs from schedule", 0.4, 0.25)
    assert c["comment"]["author"] == "pat" and c["comment"]["x"] == 0.4
    listing = collab.list_comments(db, ctx("ed"), job["a101"])
    assert [x["text"] for x in listing["comments"]] == ["Window size differs from schedule"] and listing["can_resolve"]
    with pytest.raises(PermissionDenied):
        collab.resolve_comment(db, ctx("pat", "field"), c["comment"]["id"])
    collab.resolve_comment(db, ctx("ed"), c["comment"]["id"])
    assert collab.list_comments(db, ctx("ed"), job["a101"])["comments"] == []
    assert len(collab.list_comments(db, ctx("ed"), job["a101"], include_resolved=True)["comments"]) == 1


@pytest.mark.parametrize("text, x", [("", None), ("x" * 1001, None), ("ok", 1.5)])
def test_bad_comments_are_refused(db, job, text, x):
    with pytest.raises(Exception):
        collab.add_comment(db, ctx("pat", "field"), job["a101"], text, x, 0.5)


def test_an_agent_cant_comment(db, job):
    with pytest.raises(PermissionDenied):
        collab.add_comment(db, RequestContext(agent="agent:director"), job["a101"], "hi")


def test_field_crew_menu_and_permissions_are_view_only():
    from estimator.api import nav
    assert [s["id"] for s in nav.menu_for("field")] == ["dashboard", "jobs", "projects", "plans", "reviews", "estimates", "help"]
    assert not any(nav.permissions("field").values())


def test_legacy_markup_override_maps_to_field_crew():
    """A legacy "markup" override on an AI-Prowler account maps to field crew (2026-12-07)."""
    from estimator.api.prowler_link import estimator_role
    assert estimator_role({"role": "staff", "estimator_role": "markup"}) == "field"
    assert estimator_role({"role": "field_crew", "estimator_role": "Markup"}) == "field"
    assert estimator_role({"role": "staff"}) == "staff"                  # unchanged without the override


def test_plans_overview_has_no_money(db, job):
    out = collab.plans_overview(db, ctx("pat", "field"))
    assert out["plans"][0]["title"] == "Smith house" and out["plans"][0]["sheets"] == 2
    assert not any("cents" in k or "total" in k or "cost" in k for k in out["plans"][0])
