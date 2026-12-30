"""Service Desk E2E — server mode, several people closing and reopening tickets
(human mode: every person has their own visible browser).

David 2026-10-28: "check in the server mode with three users contributing to
a ticket closure flow and reopen flow for internal and external customers".

T1  INTERNAL ticket — crew Cris (phone) files it; manager Mia assigns it to
    staff Sam; Sam works it (note, On Hold with a reason, resolution, Fixed);
    Cris has no Close button; Mia closes it. REOPEN: Mia reopens it with a
    reason -> back to Sam; Sam fixes it again; owner Olive closes it.
T2  EXTERNAL (customer) ticket — staff Sam files it for a caller; Mia assigns
    crew Dee (phone); Dee replies to the customer and marks it Fixed; the
    customer says "No, not yet" (reason); Dee fixes it again; the customer
    confirms and rates it. REOPEN: the customer reopens it from the status
    link -> back to Dee; Dee fixes it; Mia closes it.
Both end with the full state history, every reason, and who did each step.

Run: tests\\run_desk_e2e.py -k T     (human mode is the default)
"""
from __future__ import annotations

import re
import time

import pytest

from conftest import TOKEN_OF

pytestmark = pytest.mark.e2e


def _me(server, name):
    return server.api("GET", "/desk-api/me", name=name)[1]["actor"]["id"]


def _t(server, tid):
    st, d = server.api("GET", f"/desk-api/tickets/{tid}", name="Olive Owner")
    assert st == 200, (st, d)
    return d["ticket"]


def _state(server, tid, state, timeout=15):
    end = time.time() + timeout
    while True:
        t = _t(server, tid)
        if t["state"] == state:
            return t
        if time.time() > end:
            raise AssertionError(f"{tid} is {t['state']}, expected {state}")
        time.sleep(0.3)


def _move(person, server, tid, to, reason=None):
    """Press a state button on the open ticket (answering its reason box)."""
    person.page.locator(f"[data-move='{to}']").wait_for()
    if reason is not None:
        person.answer(reason)
    elif to == "Closed":
        person.answer(True)                                  # "Close this ticket?"
    person.click(f"[data-move='{to}']")
    return _state(server, tid, to)


def _filed(p):
    p.toast("Filed")
    return re.search(r"T-\d{4,}", p.page.locator("#toast").inner_text()).group(0)


def test_T0_a_quick_second_press_waits_for_the_first(business, people):
    """2026-12-29: "Fixed" pressed right after "In Progress", before the ticket is drawn again: it was refused as someone else's change."""
    sam = _me(business, "Sam Staff")
    tid = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "ZTEST T0 quick presses", "priority": "P3"}, name="Mia Manager")[1]["ticket"]["ticket_id"]
    t = _t(business, tid)
    assert business.api("POST", f"/desk-api/tickets/{tid}/assign", {"assignee": sam, "expected_version": t["rev"]}, name="Mia Manager")[0] == 200
    s = people(business, "staff Sam")
    s.sign_in("Sam Staff")
    s.tab("mine")
    s.open_ticket(tid)
    s.page.locator("[data-move='In Progress']").wait_for()
    s.page.evaluate("""() => { window.SAID = []; new MutationObserver(() => window.SAID.push(document.querySelector('#toast').textContent))
        .observe(document.querySelector('#toast'), {childList: true, characterData: true, subtree: true});
        const f = window.fetch; window.fetch = async (...a) => { await new Promise(r => setTimeout(r, 700)); return f(...a); }; }""")      # a slow line
    s.click("[data-move='In Progress']")
    s.page.wait_for_timeout(100)
    assert s.page.locator("[data-move]:not([disabled])").count() == 0
    s.click("[data-move='Fixed']")                             # waits until it can be pressed, as a person's second press now has to
    _state(business, tid, "Fixed")
    assert not any("Someone else" in x for x in s.page.evaluate("() => window.SAID"))


def test_T0b_a_late_answer_does_not_take_the_page_back(business, people):
    """2026-12-29: a ticket closed and the Closed tab pressed at once: the ticket, drawn again late, came back over the list."""
    tid = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "ZTEST T0b late answers", "priority": "P3"}, name="Mia Manager")[1]["ticket"]["ticket_id"]
    m = people(business, "manager Mia")
    m.sign_in("Mia Manager")
    m.tab("open")
    m.open_ticket(tid)
    m.page.locator("[data-move='Closed']").wait_for()
    m.page.evaluate("""() => { const f = window.fetch; window.fetch = async (...a) => { const r = await f(...a);
        if (/tickets\\/T-/.test(String(a[0].url || a[0]))) await new Promise(d => setTimeout(d, 900)); return r; }; }""")      # what's about one ticket comes late
    m.answer("ZTEST T0b not needed", True)
    m.click("[data-move='Closed']")
    _state(business, tid, "Closed")
    m.tab("closed")
    m.page.locator(f"[data-open='{tid}']").wait_for()
    m.page.wait_for_timeout(2500)
    assert m.page.locator(f"[data-open='{tid}']").count() == 1 and m.page.locator("#back").count() == 0
    m.open_ticket(tid)                                         # and one pressed, then another tab before it's here
    m.tab("open")
    m.page.wait_for_timeout(1800)
    assert m.page.locator("#back").count() == 0


def test_T0c_the_half_minute_look_leaves_a_ticket_being_written(business, people):
    """2026-12-29: every 30 seconds the app looks for changes. With one, it drew the list over a new ticket somebody was typing, and over Reports."""
    m = people(business, "manager Mia")
    m.sign_in("Mia Manager")
    def something_changes_and_the_app_looks():
        business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "ZTEST T0c from somebody else", "priority": "P3"}, name="Cris Crew")
        m.page.evaluate("() => pollOnce()")
        m.page.wait_for_timeout(1200)
    m.tab("open")
    m.click("#fab")
    m.type("#nTitle", "ZTEST T0c half written")
    something_changes_and_the_app_looks()
    assert m.page.locator("#nTitle").input_value() == "ZTEST T0c half written"
    m.tab("reports")
    m.page.locator("[data-days]").first.wait_for()
    something_changes_and_the_app_looks()
    assert m.page.locator("[data-days]").count() == 3
    m.tab("open")                                              # the list itself still follows
    m.page.locator("[data-open]").first.wait_for()
    n = m.page.locator("[data-open]").count()
    something_changes_and_the_app_looks()
    assert m.page.locator("[data-open]").count() == n + 1


def test_T0d_a_ticket_open_at_sign_out_does_not_leave_the_next_one_blank(business, people):
    tid = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "ZTEST T0d", "priority": "P3"}, name="Mia Manager")[1]["ticket"]["ticket_id"]
    m = people(business, "manager Mia")
    m.sign_in("Mia Manager")
    m.tab("open")
    m.open_ticket(tid)
    m.page.evaluate("() => signOut('Please sign in again.')")
    m.type("#lgName", "Mia Manager")                           # on the same page: signing in by the helper loads it anew
    m.type("#lgTok", TOKEN_OF["Mia Manager"])
    m.click("#lgGo")
    m.page.locator("[data-open]").first.wait_for()


def test_T0e_a_reply_then_a_quick_press_loses_nothing(business, people):
    """2026-12-29: a reply sent and Write resolution pressed at once: refused as "Someone else changed this ticket", and what was typed was gone."""
    tid = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "ZTEST T0e", "priority": "P3"}, name="Mia Manager")[1]["ticket"]["ticket_id"]
    m = people(business, "manager Mia")
    m.sign_in("Mia Manager")
    m.tab("open")
    m.open_ticket(tid)
    m.page.evaluate("""() => { const f = window.fetch; window.fetch = async (...a) => { const r = await f(...a);
        if (/tickets\\/T-/.test(String(a[0].url || a[0]))) await new Promise(d => setTimeout(d, 900)); return r; }; }""")
    m.type("#msg", "ZTEST T0e a note")
    m.answer("ZTEST T0e how it was fixed")
    m.click("#msgGo")
    m.click("#resEdit")
    end = time.time() + 15
    while time.time() < end and business.api("GET", f"/desk-api/tickets/{tid}", name="Mia Manager")[1]["ticket"].get("resolution") != "ZTEST T0e how it was fixed":
        time.sleep(0.3)
    t = business.api("GET", f"/desk-api/tickets/{tid}", name="Mia Manager")[1]["ticket"]
    assert t.get("resolution") == "ZTEST T0e how it was fixed" and len([x for x in t["messages"] if x["body"] == "ZTEST T0e a note"]) == 1


def test_T0f_what_is_typed_while_a_change_is_saved_stays(business, people):
    """2026-12-29: a reply begun while the last change was still being saved was gone when the ticket was drawn again."""
    tid = business.api("POST", "/desk-api/tickets", {"kind": "external", "title": "ZTEST T0f", "contact_name": "ZTEST Ms Vale", "contact_email": "vale@example.test"},
                       name="Mia Manager")[1]["ticket"]["ticket_id"]
    m = people(business, "manager Mia")
    m.sign_in("Mia Manager")
    m.tab("open")
    m.open_ticket(tid)
    m.page.evaluate("""() => { const f = window.fetch; window.fetch = async (...a) => { const r = await f(...a);
        if (/tickets\\/T-/.test(String(a[0].url || a[0]))) await new Promise(d => setTimeout(d, 1500)); return r; }; }""")
    drawn = "() => { document.querySelector('#msg').dataset.old = '1'; }"
    anew = "() => { const e = document.querySelector('#msg'); return e && !e.dataset.old; }"
    m.page.evaluate(drawn)
    m.type("#asg", _me(business, "Sam Staff"))
    m.click("#asgGo")
    m.page.fill("#msg", "ZTEST T0f we come Friday")
    m.page.select_option("#msgVis", "public")
    m.page.focus("#msg")
    m.page.wait_for_function(anew)
    assert m.page.input_value("#msg") == "ZTEST T0f we come Friday" and m.page.input_value("#msgVis") == "public"
    assert m.page.evaluate("() => document.activeElement.id") == "msg"
    m.page.evaluate(drawn)
    m.click("#msgGo")
    m.page.wait_for_function(anew)
    assert m.page.input_value("#msg") == "" and m.page.input_value("#msgVis") == "internal"      # sent: the box is empty, and the next one is internal again
    got = [x for x in business.api("GET", f"/desk-api/tickets/{tid}", name="Mia Manager")[1]["ticket"]["messages"] if x["body"].startswith("ZTEST T0f")]
    assert [(x["body"], x["visibility"]) for x in got] == [("ZTEST T0f we come Friday", "public")]
    other = business.api("POST", "/desk-api/tickets", {"kind": "internal", "title": "ZTEST T0f other", "priority": "P3"}, name="Mia Manager")[1]["ticket"]["ticket_id"]
    m.page.fill("#msg", "ZTEST T0f for the first ticket only")
    m.tab("open")
    m.open_ticket(other)
    assert m.page.input_value("#msg") == ""                    # never carried into another ticket


def test_T1_internal_ticket_three_people_close_and_reopen(business, people):
    sam = _me(business, "Sam Staff")
    cris = people(business, "crew Cris", phone=True)
    cris.sign_in("Cris Crew")
    cris.click("#fab")
    cris.page.select_option("#nKind", "internal")
    cris.type("#nTitle", "ZTEST T1 hydraulic leak on truck 2")
    cris.type("#nDesc", "Drips under the lift when it's raised")
    cris.page.select_option("#nPri", "P2")
    cris.click("#nGo")
    tid = _filed(cris)

    mia = people(business, "manager Mia")
    mia.sign_in("Mia Manager")
    mia.tab("open")
    mia.open_ticket(tid)
    mia.type("#asg", sam)
    mia.click("#asgGo")
    _state(business, tid, "Assigned")

    s = people(business, "staff Sam", phone=True)
    s.sign_in("Sam Staff")
    s.tab("mine")
    s.open_ticket(tid)
    _move(s, business, tid, "In Progress")
    s.page.locator("#msg").wait_for()
    s.type("#msg", "ZTEST T1 hose fitting is cracked")
    s.click("#msgGo")
    s.page.locator(".msg", has_text="ZTEST T1 hose fitting is cracked").wait_for()
    _move(s, business, tid, "On Hold", reason="ZTEST T1 waiting on a -8 JIC fitting")
    _move(s, business, tid, "In Progress")
    s.answer("ZTEST T1 replaced the cracked -8 JIC fitting and topped up the fluid")
    s.click("#resEdit")
    end = time.time() + 15
    while not _t(business, tid).get("resolution") and time.time() < end:
        time.sleep(0.3)
    _move(s, business, tid, "Fixed")

    cris.tab("open")                                          # the person who filed it can look...
    cris.open_ticket(tid)
    assert cris.page.locator("[data-move='Closed']").count() == 0, "crew must not see a Close button"
    assert business.api("POST", f"/desk-api/tickets/{tid}/state", {"to_state": "Closed"},
                        name="Cris Crew")[0] == 403

    mia.tab("open")
    mia.open_ticket(tid)
    _move(mia, business, tid, "Closed")

    # REOPEN: the leak is back
    mia.tab("closed")
    mia.open_ticket(tid)
    t = _move(mia, business, tid, "Assigned", reason="ZTEST T1 leaking again after two days")
    assert t["assignee"] == sam, "a reopen goes back to the person who had it"
    s.tab("mine")
    s.open_ticket(tid)
    _move(s, business, tid, "In Progress")
    _move(s, business, tid, "Fixed")

    olive = people(business, "owner Olive")
    olive.sign_in("Olive Owner")
    olive.tab("open")
    olive.open_ticket(tid)
    t = _move(olive, business, tid, "Closed")

    h = t["state_history"]
    assert [x["to"] for x in h] == ["Open", "Assigned", "In Progress", "On Hold", "In Progress", "Fixed",
                                    "Closed", "Assigned", "In Progress", "Fixed", "Closed"], h
    reasons = {x["to"]: x.get("reason") for x in h if x.get("reason")}
    assert reasons.get("On Hold") == "ZTEST T1 waiting on a -8 JIC fitting"
    assert reasons.get("Assigned") == "ZTEST T1 leaking again after two days"
    by = [x["by"] for x in h]
    assert by[5] == sam and by[6] == _me(business, "Mia Manager") and by[-1] == _me(business, "Olive Owner"), by
    assert any(m["body"] == "ZTEST T1 hose fitting is cracked" for m in t["messages"])
    assert t["resolution"].startswith("ZTEST T1 replaced the cracked")


def test_T2_customer_ticket_three_people_and_the_customer_close_and_reopen(business, people):
    dee = _me(business, "Dee Crew")
    s = people(business, "staff Sam")
    s.sign_in("Sam Staff")
    s.click("#fab")                                           # Sam takes a phone call
    s.page.select_option("#nKind", "external")
    s.type("#nTitle", "ZTEST T2 hard-water spots on the sliders")
    s.type("#nName", "ZTEST Mrs Okafor")
    s.type("#nPhone", "555-010-0502")
    s.type("#nEmail", "okafor@example.test")
    s.click("#nGo")
    tid = _filed(s)

    mia = people(business, "manager Mia")
    mia.sign_in("Mia Manager")
    mia.tab("open")
    mia.open_ticket(tid)
    mia.type("#asg", dee)
    mia.click("#asgGo")
    _state(business, tid, "Assigned")
    st, d = business.api("POST", f"/desk-api/tickets/{tid}/link", {}, name="Mia Manager")
    link = business.base + "/support/" + d["url"].split("/support/", 1)[1]

    d_ = people(business, "crew Dee", phone=True)
    d_.sign_in("Dee Crew")
    d_.tab("mine")
    d_.open_ticket(tid)
    _move(d_, business, tid, "In Progress")
    d_.page.locator("#msg").wait_for()
    d_.type("#msg", "ZTEST T2 We'll be there Thursday at 10 with the spot remover.")
    d_.page.select_option("#msgVis", "public")
    d_.click("#msgGo")
    business.wait_message(lambda m: m["kind"] == "email" and m["to"] == "okafor@example.test"
                          and "Thursday at 10" in m["body"])
    _move(d_, business, tid, "Fixed")

    cust = people(business, "customer", phone=True)
    cust.page.goto(link)
    cust.page.get_by_text("Thursday at 10").first.wait_for()  # the reply is on her page
    cust.answer("ZTEST T2 the left slider still has spots")
    cust.click("#no")
    _state(business, tid, "In Progress")

    d_.tab("mine")
    d_.open_ticket(tid)
    _move(d_, business, tid, "Fixed")
    cust.page.reload()
    cust.click("#yes")
    _state(business, tid, "Closed")
    cust.page.locator("[data-star='5']").click()
    cust.click("#rateGo")
    cust.page.locator("#rateGo").wait_for(state="detached")

    # REOPEN by the customer, from her status link
    cust.page.reload()
    cust.answer("ZTEST T2 the spots came back after the sprinklers")
    cust.click("#reopen")
    t = _state(business, tid, "Assigned")
    assert t["assignee"] == dee, "a reopen goes back to the person who had it"
    d_.tab("mine")
    d_.open_ticket(tid)
    _move(d_, business, tid, "In Progress")
    _move(d_, business, tid, "Fixed")
    mia.tab("open")
    mia.open_ticket(tid)
    t = _move(mia, business, tid, "Closed")

    h = t["state_history"]
    assert [x["to"] for x in h] == ["Open", "Assigned", "In Progress", "Fixed", "In Progress", "Fixed",
                                    "Closed", "Assigned", "In Progress", "Fixed", "Closed"], h
    assert h[4].get("reason") == "ZTEST T2 the left slider still has spots"
    assert h[7].get("reason") == "ZTEST T2 the spots came back after the sprinklers"
    assert h[4]["by"].startswith("contact:") and h[7]["by"].startswith("contact:"), "the customer did those"
    # Her 5 stars were for the first close; the reopen cleared the rating so she
    # rates the final outcome (2026-10-28). The 5 stays in the history.
    assert t["csat_score"] is None
    assert any(e["kind"] == "csat" and e["to_value"] == "5" for e in t["events"])
    cust.page.reload()
    cust.page.locator("[data-star='5']").wait_for()          # asked again after the final close
