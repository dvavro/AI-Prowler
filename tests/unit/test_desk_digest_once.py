"""2026-12-26: "I keep getting emails from the service desk and there are no open tickets": 4 suggestions about closed tickets
were emailed to the whole office every morning for 8 days, the last time after the 🤖 Agent list had let them go."""
import datetime as dt

import pytest

import desk_agent
import desk_agent_store
import desk_db
import desk_rules as r
import desk_scheduler as sch

DAY = dt.datetime(2026, 12, 19, 7, 1).astimezone()


@pytest.fixture
def db(tmp_path, monkeypatch):
    p = str(tmp_path / "tickets.db")
    monkeypatch.setattr(desk_agent_store, "path", lambda: str(tmp_path / "none.db"))
    for m in ("desk_agent_hr_store", "desk_agent_crm_store"):
        monkeypatch.setattr(__import__(m), "path", lambda: str(tmp_path / "none.db"))
    desk_db.init_db(p)
    desk_db.set_setting(p, "agent_enabled", True, edition=r.SOLO)
    desk_agent.ensure_schema(p)
    return p


def suggest(db, ref, stage="learn", days_old=0, kind="ticket"):
    c = desk_agent._conn(db)
    try:
        at = (desk_agent._now() - dt.timedelta(days=days_old)).isoformat()
        c.execute("INSERT INTO agent_queue (kind, ref, stage, status, created_at) VALUES (?, ?, ?, 'done', ?)", (kind, ref, stage, at))
        c.execute("INSERT INTO agent_proposals (item_id, kind, ref, stage, action, payload_json, why, confidence, risk, provider, "
                  "status, created_at) VALUES (1, ?, ?, ?, 'note', '{}', '', 0.9, 'low', 'x', 'pending', ?)", (kind, ref, stage, at))
    finally:
        c.close()


def ticket(db, closed=True):
    t = desk_db.create_ticket(db, title="A thing", kind="internal", edition=r.SOLO)
    tid = t["ticket_id"] if isinstance(t, dict) else t
    if closed:
        c = desk_db.get_connection(db)
        try:
            c.execute("UPDATE tickets SET state = ? WHERE ticket_id = ?", (r.CLOSED, tid))
            c.commit()
        finally:
            c.close()
    return tid


def mornings(db, n, start=0):
    sent = []
    for d in range(start, start + n):
        sch.run_once(db, edition=r.SOLO, now=DAY + dt.timedelta(days=d), send_digest=sent.append)
    return sent


def test_the_same_suggestions_are_emailed_once(db):
    tid = ticket(db)
    suggest(db, tid)
    sent = mornings(db, 5)
    assert len(sent) == 1 and tid in sent[0] and "go away by themselves" in sent[0]
    suggest(db, ticket(db))
    assert len(mornings(db, 3, start=5)) == 1                          # a new one is news again


def test_a_failed_email_is_tried_again_the_next_day(db):
    suggest(db, ticket(db))

    def broken(text):
        raise OSError("no mail")
    sch.run_once(db, edition=r.SOLO, now=DAY, send_digest=broken)
    assert len(mornings(db, 1, start=1)) == 1


def test_expired_ones_are_not_counted(db):
    suggest(db, ticket(db), days_old=8)
    assert desk_agent.status(db)["pending"] == 0 == len(desk_agent.inbox(db))
    suggest(db, ticket(db), days_old=8)
    assert desk_agent.pending_count(db) == 0 and mornings(db, 1) == []


def test_a_closed_ticket_takes_its_suggestions_with_it(db):
    open_one, closed = ticket(db, closed=False), ticket(db)
    suggest(db, open_one, "intake")
    suggest(db, closed, "first_reply")
    suggest(db, closed, "learn")
    assert [(p["ref"], p["stage"]) for p in desk_agent.inbox(db)] == [(closed, "learn"), (open_one, "intake")]


def test_with_tickets_to_report_the_agents_line_is_there_every_day(db):
    desk_db.create_ticket(db, title="Late", kind="internal", edition=r.SOLO, due_resolve_at="2026-01-01T00:00:00+00:00")
    suggest(db, ticket(db))
    sent = mornings(db, 2)
    assert len(sent) == 2 and all("Late" in s and "suggestion(s) waiting" in s for s in sent)


def test_nothing_waiting_no_email(db):
    assert mornings(db, 2) == []
