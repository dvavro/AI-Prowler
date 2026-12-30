"""License Research + Change Watch agents, proposals, the 50-state starter list (2026-12-09). No network, no AI."""

import json

import pytest

from compliance import agencies, ai, check, proposals, research, rules, scheduler, schema, service, watch, web
from compliance.tests.conftest import loc

HOU = "1 Main St, houston, TX 77002"
HARRIS_URL = "https://www.harriscountytx.gov/permits/roofing"
TX_URL = "https://www.tdlr.texas.gov/electricians/elec.htm"
BLOG_URL = "https://www.some-contractor-blog.com/texas-roofing"
HARRIS_PAGE = ("Harris County Engineering. A roofing permit is required for any re-roof of a residential structure in "
               "unincorporated Harris County. Apply online.")
TX_PAGE = ("Texas Department of Licensing and Regulation. A person may not perform electrical work unless the person "
           "holds an appropriate license issued by the department.")


class FakeAI:
    def __init__(self):
        self.answers, self.calls = [], []

    def __call__(self, system, user, web_):
        self.calls.append({"system": system, "user": user, "web": web_})
        a = self.answers.pop(0) if self.answers else {}
        return json.dumps(a), {"input": 1000, "output": 200, "web_searches": 2}, "claude-sonnet-5-5"


@pytest.fixture
def agent(monkeypatch, tmp_path, net):
    fake = FakeAI()
    pages = {HARRIS_URL: HARRIS_PAGE, TX_URL: TX_PAGE, BLOG_URL: "Roofers in Texas do not need a license to do any work."}
    monkeypatch.setattr(ai, "ASK", fake)
    monkeypatch.setattr(ai, "RUN_DB", str(tmp_path / "agent.db"))
    monkeypatch.setattr(web, "FETCH_TEXT", lambda url: (pages[url], "") if url in pages else (None, "HTTP 404"))
    fake.pages = pages
    return fake


@pytest.fixture
def db(conn):
    service.open_db(None).close()       # seed into the same COMPLIANCE_DB_PATH database
    return conn


# -- 50-state starter list ---------------------------------------------------------------------------

def test_starter_list_covers_50_states_and_dc_unverified(db):
    assert len(agencies.STATES) == 51
    n = db.execute("SELECT COUNT(DISTINCT fips) FROM compliance_jurisdictions WHERE level='state'").fetchone()[0]
    assert n == 51
    assert db.execute("SELECT COUNT(*) FROM compliance_agencies WHERE verified=1 OR url IS NOT NULL").fetchone()[0] == 0
    assert agencies.fips_for_code("TX") == "48" and agencies.fips_for_code("district of columbia") == "11"
    tx = agencies.agencies_for(db, "48", "electrical")
    assert tx and all("Plumbing" not in a["name"] for a in tx)
    assert agencies.seed(db)["agencies_added"] == 0          # once


def test_starter_list_never_answers_a_check(db, net):
    r = check.check_trade(db, "roofing", loc(db, HOU), None)
    assert r["license"]["status"] == "unknown" and r["needs_research"] == ["48", "48201", "4835000"]


# -- research queue ----------------------------------------------------------------------------------

def test_unknown_check_queues_each_place_once(db, net):
    r = check.check_trade(db, "roofing", loc(db, HOU), None)
    assert len(service.queue_unknowns(db, r)) == 3
    assert service.queue_unknowns(db, r) == []
    assert {q["jurisdiction_fips"] for q in research.queued(db)} == {"48", "48201", "4835000"}


def test_research_adds_verified_rules_and_proposes_the_rest(db, agent, net):
    research.queue_research(db, ["48201"], "roofing")
    agent.answers.append({
        "license_rules": [{"work_type": "roofing", "license_needed": "none", "source_url": BLOG_URL,
                           "source_quote": "Roofers in Texas do not need a license to do any work."}],
        "permit_rules": [{"work_type": "roofing", "permit_needed": "required", "permit_name": "Re-roof permit",
                          "property_type": "residential", "source_url": HARRIS_URL,
                          "source_quote": "A roofing permit is required for any re-roof of a residential structure"},
                         {"work_type": "painting", "permit_needed": "none", "source_url": HARRIS_URL,
                          "source_quote": "not asked for, so it is ignored by the agent entirely"}],
        "not_found": []})
    out = research.run(db, 5)
    assert out["ran"] == 1 and agent.calls[0]["web"] is True
    assert "Harris County" in agent.calls[0]["user"] or "48201" in agent.calls[0]["user"]
    p = rules.list_rules(db, "permit", jurisdiction_fips="48201")
    assert len(p) == 1 and p[0]["permit_needed"] == "required" and p[0]["status"] == "ai_researched"
    assert rules.list_rules(db, "license", jurisdiction_fips="48201") == []          # blog source: not trusted
    props = proposals.list_proposals(db)
    assert len(props) == 1 and "not an official" in props[0]["reason"]
    assert watch.list_sources(db, "permit")[0]["url"] == HARRIS_URL
    q = research.queued(db, status="done")
    assert q and q[0]["jurisdiction_fips"] == "48201"
    run = db_runs(agent)
    assert run and run[0][1] > 0                                                   # cost recorded


def db_runs(agent):
    import sqlite3
    con = sqlite3.connect(ai.RUN_DB)
    try:
        return con.execute("SELECT summary, cost_usd FROM agent_runs").fetchall()
    finally:
        con.close()


def test_quote_not_on_page_is_never_saved(db, agent):
    research.queue_research(db, ["48"], "electrical")
    agent.answers.append({"license_rules": [{"work_type": "electrical", "license_needed": "required",
                                              "source_url": TX_URL,
                                              "source_quote": "electricians must hold a license from the city clerk office"}]})
    research.run(db)
    assert rules.list_rules(db, "license", jurisdiction_fips="48") == []
    assert "not found on the source page" in proposals.list_proposals(db)[0]["reason"]


def test_stricter_applies_now_looser_waits(db, agent):
    rid = rules.add_license_rule(db, jurisdiction_fips="48", work_type="electrical", license_needed="none",
                                 status="owner_confirmed", effective_from="2020-01-01")
    research.queue_research(db, ["48"], "electrical")
    agent.answers.append({"license_rules": [{"work_type": "electrical", "license_needed": "required",
                                              "license_name": "Electrical contractor", "source_url": TX_URL,
                                              "source_quote": "A person may not perform electrical work unless the "
                                                              "person holds an appropriate license"}]})
    research.run(db)
    cur = rules.list_rules(db, "license", jurisdiction_fips="48", work_type="electrical")
    assert len(cur) == 1 and cur[0]["license_needed"] == "required" and cur[0]["rule_id"] != rid
    assert cur[0]["status"] == "ai_researched"
    # looser now: waits
    db.execute("UPDATE compliance_research_queue SET finished_at='2000-01-01'")
    research.queue_research(db, ["48"], "electrical")
    agent.answers.append({"license_rules": [{"work_type": "electrical", "license_needed": "none",
                                              "source_url": TX_URL,
                                              "source_quote": "Texas Department of Licensing and Regulation. A person "
                                                              "may not perform"}]})
    research.run(db)
    assert rules.list_rules(db, "license", jurisdiction_fips="48", work_type="electrical")[0]["license_needed"] == "required"
    props = proposals.list_proposals(db)
    assert props[0]["action"] == "change"
    proposals.apply(db, props[0]["proposal_id"], actor="owner")
    now = rules.list_rules(db, "license", jurisdiction_fips="48", work_type="electrical")
    assert now[0]["license_needed"] == "none" and now[0]["status"] == "owner_confirmed"


def test_research_never_writes_other_places(db, agent):
    research.queue_research(db, ["48201"], "roofing")
    agent.answers.append({"permit_rules": [{"work_type": "roofing", "permit_needed": "required",
                                            "source_url": HARRIS_URL,
                                            "source_quote": "A roofing permit is required for any re-roof of a "
                                                            "residential structure"}]})
    research.run(db)
    places = {r[0] for r in db.execute("SELECT jurisdiction_fips FROM compliance_permit_rules WHERE created_by=?",
                                       (research.AGENT,))}
    assert places == {"48201"}


def test_not_ready_leaves_the_list_alone(db, monkeypatch):
    monkeypatch.setattr(ai, "ASK", None)
    monkeypatch.setattr(ai, "provider", lambda: "chat_only")
    research.queue_research(db, ["48"], "roofing")
    out = research.run(db)
    assert out["ran"] == 0 and "API key" in out["stopped"]
    assert research.queued(db)[0]["status"] == "queued"


# -- change watch ------------------------------------------------------------------------------------

def test_watch_first_read_free_then_change_applies_stricter(db, agent):
    rid = rules.add_permit_rule(db, jurisdiction_fips="48201", work_type="roofing", permit_needed="none",
                                source_url=HARRIS_URL, effective_from="2020-01-01", status="owner_confirmed")
    agent.pages[HARRIS_URL] = "Harris County. No permit is needed to replace roof shingles on a home."
    r = watch.run(db)
    assert r["checked"] >= 1 and r["changed"] == 0 and agent.calls == []           # first read: no AI
    agent.pages[HARRIS_URL] = HARRIS_PAGE
    db.execute("UPDATE compliance_watch_sources SET last_checked_at='2020-01-01T00:00:00+00:00'")
    agent.answers.append({"changes": [{"rule_id": rid, "verdict": "stricter",
                                       "changes": {"permit_needed": "required", "permit_name": "Re-roof permit"},
                                       "source_quote": "A roofing permit is required for any re-roof of a "
                                                       "residential structure", "summary": "permit now required"}]})
    r = watch.run(db)
    assert r["changed"] == 1 and r["applied"] == 1
    cur = rules.list_rules(db, "permit", jurisdiction_fips="48201")
    assert cur[0]["permit_needed"] == "required" and cur[0]["status"] == "ai_researched"
    assert any("Page changed" in e["summary"] for e in proposals.change_log(db))


def test_watch_looser_change_waits(db, agent):
    rid = rules.add_permit_rule(db, jurisdiction_fips="48201", work_type="roofing", permit_needed="required",
                                source_url=HARRIS_URL, effective_from="2020-01-01")
    watch.run(db)
    agent.pages[HARRIS_URL] = HARRIS_PAGE + " Update: re-roofs under 10 squares no longer need a permit at all here."
    db.execute("UPDATE compliance_watch_sources SET last_checked_at='2020-01-01T00:00:00+00:00'")
    agent.answers.append({"changes": [{"rule_id": rid, "verdict": "looser", "changes": {"permit_needed": "none"},
                                       "source_quote": "re-roofs under 10 squares no longer need a permit at all"}]})
    r = watch.run(db)
    assert r["proposed"] == 1 and rules.list_rules(db, "permit", jurisdiction_fips="48201")[0]["rule_id"] == rid


def test_provider_page_change_is_a_notice(db, agent):
    url = "https://www.thumbtack.com/pro-pricing"
    agent.pages[url] = "Leads cost between $10 and $50."
    watch.add_source(db, "provider", url, label="Thumbtack pricing")
    watch.run(db)
    agent.pages[url] = "Leads now cost between $15 and $80, charged when the customer contacts you."
    db.execute("UPDATE compliance_watch_sources SET last_checked_at='2020-01-01T00:00:00+00:00'")
    agent.answers.append({"important": True, "summary": "Thumbtack raised lead prices."})
    watch.run(db)
    p = proposals.list_proposals(db)
    assert p[0]["kind"] == "notice" and "raised lead prices" in p[0]["reason"]


def test_unreachable_after_30_days(db, agent):
    wid = watch.add_source(db, "law", "https://legis.example.gov/gone", label="bills")
    db.execute("UPDATE compliance_watch_sources SET last_ok_at='2020-01-01T00:00:00+00:00' WHERE watch_id=?", (wid,))
    watch.run(db)
    s = [x for x in watch.list_sources(db) if x["watch_id"] == wid][0]
    assert s["status"] == "unreachable"


# -- quote check + scheduler --------------------------------------------------------------------------

def test_quote_check_needs_real_words():
    assert web.quote_on_page("a  person may NOT perform electrical work unless", TX_PAGE)
    assert not web.quote_on_page("license required", TX_PAGE)                  # too short to prove anything
    assert web.is_official(TX_URL) and not web.is_official(BLOG_URL)


def test_scheduler_runs_once_a_day(db, agent, monkeypatch):
    path = db.execute("PRAGMA database_list").fetchone()[2]
    assert scheduler.start_background() is False                                # never under pytest
    first = scheduler.run_due(path)
    assert "research" in first and "watch" in first
    assert scheduler.run_due(path) == {}
    schema.set_setting(db, "agents:research", "off")
    db.execute("DELETE FROM compliance_meta WHERE key LIKE 'last_run:%'")
    assert "research" not in scheduler.run_due(path)


# -- the known official pages first (2026-12-27) ------------------------------------------------------

STATE_RULE = {"work_type": "electrical", "license_needed": "required", "license_name": "Electrical contractor", "source_url": TX_URL,
              "source_quote": "A person may not perform electrical work unless the person holds an appropriate license"}


def _know(db, agent, monkeypatch):
    db.execute("UPDATE compliance_agencies SET url=?, verified=1 WHERE agency_id=(SELECT MIN(agency_id) FROM compliance_agencies WHERE state_fips='48')", (TX_URL,))
    agent.pages[TX_URL] = TX_PAGE + " About the department and its offices." * 20       # a page of a few words counts as an error page


def test_a_known_page_that_answers_needs_no_search(db, agent, monkeypatch):
    _know(db, agent, monkeypatch)
    research.queue_research(db, ["48"], "electrical")
    agent.answers.append({"license_rules": [STATE_RULE], "not_found": []})
    assert research.run(db, 5)["places"][0]["added"] == 1
    assert [c["web"] for c in agent.calls] == [False] and TX_PAGE[:60] in agent.calls[0]["user"]


def test_only_the_trades_the_pages_leave_open_are_searched(db, agent, monkeypatch):
    _know(db, agent, monkeypatch)
    for t in ("electrical", "roofing"):
        research.queue_research(db, ["48"], t)
    agent.answers += [{"license_rules": [STATE_RULE], "not_found": ["roofing"]},
                      {"license_rules": [{"work_type": "roofing", "license_needed": "none", "source_url": BLOG_URL, "source_quote": "Roofers in Texas do not need a license to do any work."},
                                         {**STATE_RULE, "license_needed": "none"}], "not_found": []}]
    research.run(db, 5)
    assert [c["web"] for c in agent.calls] == [False, True] and "Trades: roofing" in agent.calls[1]["user"]
    got = rules.list_rules(db, "license", jurisdiction_fips="48")
    assert [(r["work_type"], r["license_needed"]) for r in got] == [("electrical", "required")]     # the search doesn't overrule the proven rule


def test_words_that_are_not_on_the_known_page_do_not_count(db, agent, monkeypatch):
    _know(db, agent, monkeypatch)
    research.queue_research(db, ["48"], "electrical")
    agent.answers += [{"license_rules": [{**STATE_RULE, "source_quote": "Nobody needs any license at all for electrical work here"}]}, {"not_found": ["electrical"]}]
    research.run(db, 5)
    assert [c["web"] for c in agent.calls] == [False, True] and rules.list_rules(db, "license", jurisdiction_fips="48") == []


def test_a_draft_ordinance_waits_for_the_owner(db, agent):
    agent.pages[HARRIS_URL] = "Commissioners Court agenda packet. Proposed ordinance. " + HARRIS_PAGE
    research.queue_research(db, ["48201"], "roofing")
    agent.answers.append({"permit_rules": [{"work_type": "roofing", "permit_needed": "required", "source_url": HARRIS_URL,
                                            "source_quote": "A roofing permit is required for any re-roof of a residential structure"}]})
    research.run(db, 5)
    assert rules.list_rules(db, "permit", jurisdiction_fips="48201") == []
    assert "draft or meeting paper" in proposals.list_proposals(db)[0]["reason"]
