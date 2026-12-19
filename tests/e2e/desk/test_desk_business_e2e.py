"""Service Desk E2E — Business edition (server mode), several people at once.

E1  crew files an internal ticket with a camera photo; manager assigns it to
    staff; staff works it to Fixed; manager closes it
E3  manager and staff act on the same ticket at the same moment — the stale
    change is refused, nothing is overwritten
E4  role gates: crew can't see each other's tickets; a private ticket is hidden
    from the manager; crew can't close — same answers from the app and the API
E10 manager drags a card on the board
E12 owner backs up, a ticket is changed, the owner restores that one ticket
"""
import base64
import re

import pytest

pytestmark = pytest.mark.e2e

PNG = base64.b64decode(  # 1x1 PNG
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")


def _me(business, name):
    st, d = business.api("GET", "/desk-api/me", name=name)
    return d["actor"]["id"]


def _filed_id(person):
    person.toast("Filed")
    return re.search(r"T-\d{4,}", person.page.locator("#toast").inner_text()).group(0)


def test_E1_file_with_photo_assign_work_close(business, people, tmp_path):
    staff_id = _me(business, "Sam Staff")
    crew = people(business, "crew", phone=True)
    crew.sign_in("Cris Crew")
    crew.click("#fab")
    crew.page.select_option("#nKind", "internal")
    crew.type("#nTitle", "Pump leaking oil")
    crew.page.select_option("#nPri", "P2")
    crew.click("#nGo")
    tid = _filed_id(crew)
    photo = tmp_path / "pump.png"
    photo.write_bytes(PNG)
    crew.page.set_input_files("#cam", str(photo))
    crew.page.locator("#thumbs img").first.wait_for()

    mgr = people(business, "manager")
    mgr.sign_in("Mia Manager")
    mgr.tab("open")
    mgr.open_ticket(tid)
    mgr.type("#asg", staff_id)
    mgr.click("#asgGo")
    mgr.toast("Saved")

    staff = people(business, "staff", phone=True)
    staff.sign_in("Sam Staff")
    staff.tab("mine")
    staff.open_ticket(tid)
    staff.click("[data-move='In Progress']")
    staff.toast("Saved")
    staff.click("[data-move='Fixed']")
    staff.toast("Saved")

    mgr.tab("open")
    mgr.open_ticket(tid)
    mgr.answer(True)                         # "Close this ticket?"
    mgr.click("[data-move='Closed']")
    mgr.toast("Saved")

    st, d = business.api("GET", f"/desk-api/tickets/{tid}", name="Olive Owner")
    t = d["ticket"]
    assert t["state"] == "Closed" and t["assignee"] == staff_id
    assert [h["to"] for h in t["state_history"]] == ["Open", "Assigned", "In Progress", "Fixed", "Closed"]
    assert t["attachments"][0]["kind"] == "photo" and t["attachments"][0]["thumb_path"]


def test_E3_stale_change_is_refused(business, people):
    staff_id = _me(business, "Sam Staff")
    st, d = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "Hose split",
                                                       "assignee": staff_id}, name="Olive Owner")
    tid = d["ticket"]["ticket_id"]
    mgr = people(business, "manager")
    mgr.sign_in("Mia Manager")
    mgr.tab("open")
    mgr.open_ticket(tid)                     # manager is now looking at version 1
    staff = people(business, "staff", phone=True)
    staff.sign_in("Sam Staff")
    staff.tab("mine")
    staff.open_ticket(tid)
    staff.click("[data-move='In Progress']")
    staff.toast("Saved")
    mgr.answer("waiting on parts")
    mgr.click("[data-move='On Hold']")       # based on the old version
    mgr.toast("Someone else changed this ticket")
    st, d = business.api("GET", f"/desk-api/tickets/{tid}", name="Olive Owner")
    assert d["ticket"]["state"] == "In Progress"          # nothing overwritten


def test_E4_role_gates_match_in_app_and_api(business, people):
    st, d = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "Cris only"},
                         name="Cris Crew")
    mine = d["ticket"]["ticket_id"]
    st, d = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "HR matter",
                                                       "private": True}, name="Olive Owner")
    private = d["ticket"]["ticket_id"]
    dee = people(business, "crew2", phone=True)
    dee.sign_in("Dee Crew")
    dee.tab("open")
    dee.page.wait_for_timeout(800)
    assert dee.page.locator(f"[data-open='{mine}']").count() == 0
    assert business.api("GET", f"/desk-api/tickets/{mine}", name="Dee Crew")[0] == 404
    assert business.api("GET", f"/desk-api/tickets/{private}", name="Mia Manager")[0] == 404
    st, d = business.api("POST", f"/desk-api/tickets/{mine}/state",
                         {"to_state": "Closed", "reason": "done"}, name="Cris Crew")
    assert st == 403
    mgr = people(business, "manager")
    mgr.sign_in("Mia Manager")
    mgr.tab("open")
    mgr.page.locator(f"[data-open='{mine}']").first.wait_for()
    assert mgr.page.locator(f"[data-open='{private}']").count() == 0


def _drag(page, card, target):
    """Drag a board card like a person does: press, move in small steps, release. The board drags with pointer
    events since 2026-12-12 (so phones work); Playwright's one-jump drag_to doesn't drive that reliably."""
    a, b = card.bounding_box(), target.bounding_box()
    page.mouse.move(a["x"] + a["width"] / 2, a["y"] + a["height"] / 2)
    page.mouse.down()
    page.mouse.move(a["x"] + a["width"] / 2 + 12, a["y"] + a["height"] / 2 + 4, steps=3)
    page.mouse.move(b["x"] + b["width"] / 2, b["y"] + min(60, b["height"] / 2), steps=15)
    page.mouse.up()


def test_E10_board_drag(business, people):
    staff_id = _me(business, "Sam Staff")
    st, d = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "Drag me",
                                                       "assignee": staff_id}, name="Olive Owner")
    tid = d["ticket"]["ticket_id"]
    mgr = people(business, "manager")
    mgr.sign_in("Mia Manager")
    mgr.tab("board")
    card = mgr.page.locator(f".col[data-col='Assigned'] [data-open='{tid}']")
    _drag(mgr.page, card, mgr.page.locator(".col[data-col='In Progress']"))
    mgr.toast("In Progress")
    st, d = business.api("GET", f"/desk-api/tickets/{tid}", name="Olive Owner")
    assert d["ticket"]["state"] == "In Progress"


def test_E10b_board_fits_and_drag_to_close(business, people):
    """2026-12-16 (David: "I thought the Service desk I can slide the tickets to close? I don't see it"): on a desktop
    the whole board fits the window, with a Closed column to drop on; closing asks first, like the Closed button."""
    st, d = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "ZTEST close me by dragging",
                                                       "assignee": _me(business, "Sam Staff")}, name="Olive Owner")
    tid = d["ticket"]["ticket_id"]
    o = people(business, "owner")
    o.sign_in("Olive Owner")
    o.tab("board")
    board = o.page.locator(".board")
    board.wait_for()
    o.page.locator(".col[data-col='Closed'] .dropzone", has_text="Drop a card here to close it").wait_for()
    assert o.page.evaluate("(b => b.scrollWidth <= b.clientWidth + 1)(document.querySelector('.board'))"), \
        "on a desktop every column, Closed included, should fit without scrolling sideways"
    closed = o.page.locator(".col[data-col='Closed']").bounding_box()
    assert closed["x"] + closed["width"] <= 1100, "the Closed column should be on the screen"

    card = o.page.locator(f".col[data-col='Assigned'] [data-open='{tid}']")
    o.answer(False)                                                # "Close T-…?" → Cancel: nothing changes
    _drag(o.page, card, o.page.locator(".col[data-col='Closed']"))
    o.page.wait_for_timeout(600)
    assert business.api("GET", f"/desk-api/tickets/{tid}", name="Olive Owner")[1]["ticket"]["state"] == "Assigned"

    o.answer("ZTEST done", True)                                   # a reason if this move asks for one, then OK
    _drag(o.page, card, o.page.locator(".col[data-col='Closed']"))
    o.toast("Closed")
    assert business.api("GET", f"/desk-api/tickets/{tid}", name="Olive Owner")[1]["ticket"]["state"] == "Closed"
    o.page.locator(f".board [data-open='{tid}']").wait_for(state="detached")   # gone from the board


def test_E12_backup_then_restore_one_ticket(solo, people):
    """2026-12-18: on the personal (Solo) install. Since 2026-10-30 a server has no ⚙︎ Settings tab in the app (the
    owner sets Service Desk up in AI-Prowler → 🏢 Small Business), so the app's backup / restore is a Solo thing."""
    st, d = solo.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "Original title"})
    tid = d["ticket"]["ticket_id"]
    owner = people(solo, "owner")
    owner.sign_in()
    owner.tab("settings")
    owner.click("#bkNow")
    owner.toast("Backed up")
    solo.api("POST", f"/desk-api/tickets/{tid}/update", {"fields": {"title": "CHANGED"}})
    owner.tab("settings")
    owner.answer(tid, True)                  # which ticket, then "Replace … ?"
    owner.page.locator("[data-rs]").first.click()
    owner.toast("Restored")
    st, d = solo.api("GET", f"/desk-api/tickets/{tid}")
    assert d["ticket"]["title"] == "Original title"
