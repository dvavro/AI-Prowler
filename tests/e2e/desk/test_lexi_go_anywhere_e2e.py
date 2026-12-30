"""Going places with Lexi in the real running apps (2026-12-26, David: "make double sure with testing that Lexi can go to all tabs in all apps"):
every tab is asked for in her popup by the name that stands on it, from every app the others are opened, her popup stays open or closed, and
nothing is opened that isn't there. The same throwaway AI-Prowler as test_lexi_every_page_e2e.py: nothing of the owner's is read or changed."""
import os
import re
import time

import pytest

from lexi import howto
from test_lexi_every_page_e2e import SHOW_HR, _open_app_here, _person, own, team  # noqa: F401
from test_lexi_show_me_e2e import FAST, OFF, STATE, _ready_for, ready

pytestmark = pytest.mark.e2e
SHOT = os.environ.get("LEXI_SHOT")
BOX = "#lexiWidget .lx-bar textarea"
OPEN = "() => !!document.querySelector('#lexiWidget .lx-panel').getClientRects().length"
_asked = {}


def ask(p, text):
    """Typed in her popup. She takes 30 questions a minute from one person, so no faster than that."""
    mine = _asked.setdefault(p.server.base, [])
    while len([t for t in mine if time.time() - t < 63]) >= 25:
        p.page.wait_for_timeout(1000)
    mine.append(time.time())
    p.page.fill(BOX, text)
    p.page.press(BOX, "Enter")


def enter(p, app, hr=False):
    p.page.goto(f"{p.server.base}/{app}/")
    if app in SHOW_HR and hr:
        p.page.evaluate(SHOW_HR[app])
    p.page.wait_for_selector("#lexiWidget .lx-bubble", state="visible", timeout=30000)
    if not p.page.evaluate(OPEN):
        p.page.click("#lexiWidget .lx-bubble")
    p.page.wait_for_selector(BOX, state="visible")


def someone(people, server, phone=False):
    p = _person(people, server, phone=phone)
    p.ctx.add_init_script(FAST + """window.__pressed = []; document.addEventListener('click', e => { if (!e.target.closest('#lexiWidget,#lexiTour')) window.__pressed.push(e.target); }, true);""")
    enter(p, "jobs")
    ready(p)
    return p


def caption(page, sel):
    """The words that stand on a tab, without its picture and its number."""
    t = page.evaluate("s => { const e = document.querySelector(s); return e ? (e.getAttribute('aria-label') && !e.textContent.trim() ? e.getAttribute('aria-label') : e.textContent) : null; }", sel)
    return None if t is None else re.sub(r"\s+", " ", re.sub(r"[^A-Za-z&/' -]", " ", t)).strip()


def every_tab(p, app):
    wrong, names = [], {}
    for key in howto.PAGES[app]:
        if key in howto._NOT_A_TAB.get(app, ()) or (app, key) in OFF:
            continue
        sel = howto._PRESS[app](key)
        name = names[key] = caption(p.page, sel)
        if not name:
            wrong.append((key, "no such tab on the page", sel))
            continue
        p.page.evaluate("() => { window.__pressed.length = 0; }")
        text = f"go to the {name}" + ("" if name.lower().endswith((" tab", " page")) else " tab")
        ask(p, text)
        try:
            p.page.wait_for_function("s => !(window.LexiTour && LexiTour.running()) && window.__pressed.some(e => e.closest(s) || !e.isConnected)", arg=sel, timeout=15000)
            p.page.wait_for_function("([app, k]) => app === 'estimator' ? location.hash.split('?')[0] === '#/' + k : LexiWidget.page() === k", arg=[app, key], timeout=8000)
        except Exception:
            wrong.append((key, text, p.page.evaluate("() => [LexiWidget.page(), location.hash]"), p.page.evaluate(STATE), p.page.inner_text("#lexiWidget .lx-turns")[-240:]))
            p.page.evaluate("() => window.LexiTour && LexiTour.stop()")
        if not p.page.evaluate(OPEN):
            wrong.append((key, "her popup closed"))
            p.page.click("#lexiWidget .lx-bubble")
    return wrong


@pytest.mark.parametrize("phone", [False, True], ids=["pc", "phone"])
@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "estimator", "remote"])
def test_every_tab_by_the_name_that_stands_on_it(own, people, app, phone):     # noqa: F811
    p = someone(people, own, phone)
    if app != "jobs":
        _ready_for(p, app, own)
        enter(p, app)
    assert every_tab(p, app) == []


@pytest.mark.parametrize("app", ["hr_admin", "hr_portal"])
def test_every_hr_tab_by_the_name_that_stands_on_it(team, people, app):        # noqa: F811
    p = someone(people, team)
    enter(p, app, hr=True)
    assert every_tab(p, app) == []


@pytest.mark.parametrize("sheet", sorted(howto.SHEETS))
def test_every_list_of_the_database_page(own, people, sheet):                  # noqa: F811
    p = someone(people, own)
    enter(p, "crm")                                                                  # from another app, so it is two jumps
    to_app(p, "jobs", f"go to the {howto.SHEETS[sheet][0]} tab in the jobs app")
    p.page.wait_for_function("s => window.LexiWidget && LexiWidget.page() === 'sheet' && !(window.LexiTour && LexiTour.running()) && _activeSheet === s", arg=sheet, timeout=25000)
    assert p.page.evaluate(OPEN)


SAID = {"jobs": "the Jobs app", "crm": "the CRM", "desk": "the Service Desk", "estimator": "the estimate app", "remote": "the Remote app", "hr_admin": "HR Admin", "hr_portal": "the HR portal"}


def to_app(p, app, text):
    """Each app has its own tab (2026-12-28): the one that is open already, else a new one. The page she was asked on stays. p goes along."""
    was, before = p.page, list(p.ctx.pages)
    at = was.url
    there = next((t for t in before if f"/{app}/" in t.url), None)
    ask(p, text)
    if there is None:
        for _ in range(200):
            there = next((t for t in p.ctx.pages if t not in before), None)
            if there:
                break
            was.wait_for_timeout(100)
        assert there, (app, text, was.inner_text("#lexiWidget .lx-turns")[-240:])
    p.page = there
    there.wait_for_url(f"**/{app}/**", timeout=20000)
    was.wait_for_timeout(500)
    assert was.url == at and len(p.ctx.pages) == len(before) + (there not in before), (at, was.url, [t.url for t in p.ctx.pages])


def jump(p, app, text=None):
    to_app(p, app, text or f"go to {SAID[app]}")
    if app in SHOW_HR:
        p.page.evaluate(SHOW_HR[app])
    p.page.wait_for_selector("#lexiWidget .lx-bubble", state="visible", timeout=30000)
    p.page.wait_for_timeout(700)


@pytest.mark.parametrize("phone", [False, True], ids=["pc", "phone"])
def test_from_every_app_to_every_other_and_the_popup_stays_open(own, people, phone):   # noqa: F811
    p = someone(people, own, phone)
    apps = ["jobs", "crm", "desk", "estimator", "remote"]
    for here in apps:
        for there in apps:
            if here == there:
                continue
            enter(p, here)
            jump(p, there, f"go back to {SAID[there]}")
            tab = p.page
            for t in [t for t in p.ctx.pages if t is not tab]:
                t.close()
            assert p.page.evaluate(OPEN), (here, there)
            assert "lexi_pop" not in p.page.url and p.page.is_visible(BOX)
    greeted = p.page.evaluate("() => [...document.querySelectorAll('#lexiWidget .lx-turns > *')].filter(e => e.textContent.includes(\"I'll be your dispatcher\")).length")
    assert greeted <= 1


def test_on_a_server_between_the_hr_apps_and_the_others(team, people):         # noqa: F811
    p = someone(people, team)
    for there in ("hr_admin", "crm", "hr_portal", "jobs", "hr_admin", "estimator"):
        jump(p, there)
        assert p.page.evaluate(OPEN), there


def test_she_goes_there_when_the_sync_is_faster_than_the_answer(own, people):    # noqa: F811
    """2026-12-29: her answer comes back twice, to the question and to the sync every window has. When the sync's copy was first, she said "Here's
    Closed tickets" and stayed where she was: that copy doesn't move the cursor, and the other one was left out as seen already."""
    p = someone(people, own)
    enter(p, "desk")
    p.page.evaluate("""() => { const f = window.fetch; window.fetch = async (...a) => { const r = await f(...a);
        if (String(a[0].url || a[0]).includes('/lexi-api/message')) await new Promise(d => setTimeout(d, 5000)); return r; }; }""")
    ask(p, "go to the Closed tab")
    p.page.locator("#lexiWidget .lx-turns", has_text="Here's Closed tickets").wait_for(timeout=4900)      # the sync's copy is here
    p.page.wait_for_function("() => LexiWidget.page() === 'closed'", timeout=15000)


def test_a_closed_popup_stays_closed(own, people):                             # noqa: F811
    p = someone(people, own)
    p.page.click("#lexiWidget .lx-minimize")
    for app in ("crm", "desk", "estimator", "remote", "jobs"):
        p.page.goto(f"{own.base}/{app}/")
        p.page.wait_for_selector("#lexiWidget .lx-bubble", state="visible", timeout=30000)
        p.page.wait_for_timeout(1200)
        assert not p.page.evaluate(OPEN), app
    p.page.goto(f"{own.base}/jobs/?lexi_show=go:jobs:calendar:&lexi_pop=0")             # she goes there, and it stays closed
    p.page.wait_for_function("() => window.LexiWidget && LexiWidget.page() === 'calendar' && !(window.LexiTour && LexiTour.running())", timeout=20000)
    p.page.wait_for_timeout(1000)
    assert not p.page.evaluate(OPEN)


def test_the_popup_stays_while_she_shows_something_and_covers_nothing(own, people):    # noqa: F811
    p = someone(people, own)
    p.page.evaluate("() => { window.__lexiTourSpeed = 0.5; window.__closed = 0; setInterval(() => { if (!(" + OPEN + ")()) window.__closed++; }, 30); }")
    ask(p, "how do I add a new customer")
    p.page.wait_for_function("() => window.LexiTour && LexiTour.running()")
    seen, over, end = set(), [], time.time() + 60
    look = ("""() => { const r = document.querySelector('.lt-ring'); if (!r || !r.classList.contains('lt-on')) return null; const a = r.getBoundingClientRect();
          const hit = e => { const b = document.querySelector(e).getBoundingClientRect(); return b.width && b.left < Math.min(a.right, a.left + 320) && b.right > a.left && b.top < Math.min(a.bottom, a.top + 90) && b.bottom > a.top; };
          return {step: LexiTour.step(), covered: hit('#lexiWidget .lx-panel') || hit('#lexiWidget .lx-bubble')}; }""")
    while time.time() < end and len(seen) < 8:
        s = p.page.evaluate(look)
        if s and s["step"] not in seen:
            seen.add(s["step"])
            for _ in range(12):                                 # her popup slides out of the way: on a busy PC that takes a moment
                if not (s and s["covered"] and s["step"] == max(seen)):
                    break
                p.page.wait_for_timeout(60)
                s = p.page.evaluate(look)
            if s and s["covered"]:
                over.append(s["step"])
            if SHOT and s and s["step"] in (1, 5, 7):
                p.page.screenshot(path=os.path.join(SHOT, f"go_beside_{s['step']}.jpg"), type="jpeg", quality=70)
        p.page.wait_for_timeout(50)
    assert over == [] and len(seen) == 8 and p.page.evaluate("() => window.__closed") == 0


def test_the_ring_lights_up_where_her_hand_is(own, people):                    # noqa: F811
    """2026-12-29: it lit up for a moment round what she had shown before, and moved to the new place a frame later."""
    p = someone(people, own)
    p.page.evaluate("""() => { window.__lexiTourSpeed = 0.05; window.__lit = [];
        new MutationObserver(l => l.forEach(m => { const r = m.target; if (!r.classList || !r.classList.contains('lt-ring') || !r.classList.contains('lt-on')) return;
          const a = r.getBoundingClientRect(), one = { step: LexiTour.step(), was: [a.left, a.top] }; window.__lit.push(one);
          requestAnimationFrame(() => requestAnimationFrame(() => { const b = r.getBoundingClientRect(); if (b.width) one.is = [b.left, b.top]; })); }))
          .observe(document.documentElement, { subtree: true, attributes: true, attributeFilter: ['class'] }); }""")
    ask(p, "how do I add a new customer")
    p.page.wait_for_function("() => window.LexiTour && LexiTour.running()")
    p.page.wait_for_function("() => window.__lit.length >= 5", timeout=40000)
    p.page.wait_for_timeout(300)
    lit = [x for x in p.page.evaluate("() => window.__lit") if x.get("is")]
    assert len(lit) >= 4 and [x for x in lit if abs(x["was"][0] - x["is"][0]) > 12 or abs(x["was"][1] - x["is"][1]) > 12] == []


def test_the_tab_first_then_the_question(own, people):                         # noqa: F811
    p = someone(people, own)
    _ready_for(p, "crm", own)
    enter(p, "crm")
    sent = []
    p.page.on("request", lambda r: sent.append(r.post_data_json or {}) if r.url.endswith("/lexi-api/message") else None)
    ask(p, "go to the customers tab, then what do I do next?")
    p.page.locator("#lexiWidget .lx-next-title").wait_for(timeout=20000)
    assert p.page.evaluate("() => LexiWidget.page()") == "customers"
    assert len(sent) == 2 and "then" in sent[1] and "text" not in sent[1] and sent[1]["location"]["screen"] == "customers"
    assert "Customers" in p.page.inner_text("#lexiWidget .lx-next-title") + p.page.inner_text("#lexiWidget .lx-turns")
    to_app(p, "jobs", "go back to the jobs app and tell me what to do next on this page")     # another app: the rest is done there
    p.page.wait_for_function("() => document.querySelector('#lexiWidget .lx-turns') && document.querySelector('#lexiWidget .lx-turns').textContent.includes('the Jobs page')", timeout=25000)
    assert "lexi_then" not in p.page.url and p.page.evaluate(OPEN)


def test_what_is_not_here_is_not_opened(own, people):                          # noqa: F811
    p = someone(people, own)
    went = []
    p.page.on("framenavigated", lambda f: went.append(f.url))
    p.page.context.on("page", lambda pg: went.append("new page"))
    for text in ("go to the HR apps", "go to the employee app", "open HR admin", "take me to payroll"):
        ask(p, text)
        p.page.wait_for_function("() => [...document.querySelectorAll('#lexiWidget .lx-turns > *')].pop().textContent.includes('stay right here')", timeout=15000)
        p.page.wait_for_timeout(500)
        p.page.evaluate("() => { const e = [...document.querySelectorAll('#lexiWidget .lx-turns > *')].pop(); e.textContent = 'seen'; }")
    p.page.evaluate("() => { const a = document.createElement('a'); a.href = '/hr_admin/?lexi_open=employee:app'; a.textContent = 'x'; a.id = 'hrLink'; document.querySelector('#lexiWidget .lx-card').append(a); a.click(); }")
    p.page.wait_for_timeout(800)
    assert went == [] and "/jobs/" in p.page.url
