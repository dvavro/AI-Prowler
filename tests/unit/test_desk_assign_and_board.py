"""Service Desk (2026-12-12, David): tickets assigned on the phone didn't show under My tickets - the Assign box saved
the typed name ("David Vavro") instead of the user id - and board cards wouldn't slide on the phone."""
import sqlite3
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import desk_alerts  # noqa: E402
import desk_db  # noqa: E402

TEAM = [
    {"id": "u-dave", "name": "David Vavro", "role": "owner", "email": "david.vavro1@gmail.com"},
    {"id": "u-mia", "name": "Mia", "role": "manager", "email": "mia@x.com"},
]
OWNER = {"id": "u-dave", "role": "owner"}


@pytest.fixture
def db(tmp_path):
    p = str(tmp_path / "tickets_database" / desk_db.DEFAULT_DB_FILENAME)
    desk_db.init_db(p)
    desk_alerts.reset()
    desk_alerts.configure(team=lambda: TEAM, db_path=lambda: p, background=False,
                          email=lambda *a: True, sms=lambda *a: True)
    yield p
    desk_alerts.reset()


def test_assigning_by_name_or_email_saves_the_user_id(db):
    t = desk_db.create_ticket(db, title="HR app step 1", kind="internal", actor=OWNER, assignee="David Vavro")
    assert t["assignee"] == "u-dave"
    t2 = desk_db.create_ticket(db, title="HR app step 2", kind="internal", actor=OWNER)
    out = desk_db.assign_ticket(db, t2["ticket_id"], "MIA@x.com", actor=OWNER)
    assert out["assignee"] == "u-mia" and out["state"] == "Assigned"
    out = desk_db.assign_ticket(db, t2["ticket_id"], "David Vavro · owner · david.vavro1@gmail.com", actor=OWNER)
    assert out["assignee"] == "u-dave"                                  # the suggestion list's label
    with pytest.raises(desk_db.DeskError, match="no team member named"):
        desk_db.assign_ticket(db, t2["ticket_id"], "Dave V", actor=OWNER)
    mine = [r["ticket_id"] for r in desk_db.my_tickets(db, actor=OWNER)]
    assert set(mine) == {t["ticket_id"], t2["ticket_id"]}


def test_old_tickets_saved_with_a_name_show_under_my_tickets(db):
    t = desk_db.create_ticket(db, title="HR app step 3", kind="internal", actor=OWNER)
    con = sqlite3.connect(db)                                       # how T-0030..T-0032 were saved
    con.execute("UPDATE tickets SET assignee = 'David Vavro', state = 'Assigned' WHERE ticket_id = ?", (t["ticket_id"],))
    con.commit()
    con.close()
    mine = desk_db.my_tickets(db, actor=OWNER)
    assert [r["ticket_id"] for r in mine] == [t["ticket_id"]] and mine[0]["assignee"] == "u-dave"


def test_no_team_configured_keeps_what_was_given(tmp_path):
    p = str(tmp_path / "t" / desk_db.DEFAULT_DB_FILENAME)
    desk_db.init_db(p)
    desk_alerts.reset()
    assert desk_db.resolve_assignee("anyone") == "anyone" and desk_db.repair_assignee_names(p) == 0


def test_desk_page_has_the_team_picker_and_touch_drag():
    html = (ROOT / "desk" / "index.html").read_text(encoding="utf-8")
    for needle in ('<select id="asg">', "function who(id)", "function boardDrag(c)", "function boardMove(t, to)",
                   "addEventListener('pointerdown'", "{ passive: false }", "app.querySelectorAll('.board .tk').forEach(boardDrag)",
                   "press and hold the card"):
        assert needle in html, needle
    assert "c.draggable = true" not in html                         # the old HTML5 drag (no touch) is gone
