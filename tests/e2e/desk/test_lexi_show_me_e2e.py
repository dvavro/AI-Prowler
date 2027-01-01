"""Lexi's "Show me" in the real running apps (2026-12-26): her cursor goes through every walk-through of lexi/howto.py and every "take me to ...",
each step finds its place on the page, and nothing is ever saved. The same throwaway AI-Prowler as test_lexi_every_page_e2e.py: nothing of the
owner's is read or changed."""
import os
import re
import time

import pytest

from lexi import app_pages, howto
from test_lexi_every_page_e2e import SHOW_HR, _open_app, _open_app_here, _person, own, team  # noqa: F401

pytestmark = pytest.mark.e2e
FAST = "window.__lexiTourSpeed = 0.03;"
SAVES = re.compile(r"^(create|update|delete|email|text|send|log|pause|add|approve|record|apply|rename|manage)_")
SHOT = os.environ.get("LEXI_SHOT")
STATE = """() => { const T = window.LexiTour, b = document.querySelector('#lexiTour');
  if (!T || !T.running()) return null;
  const q = s => b.querySelector(s), r = q('.lt-ring').getBoundingClientRect(), on = q('.lt-ring').classList.contains('lt-on');
  const x = r.left + r.width / 2, y = r.top + Math.min(r.height / 2, 40), hit = on && document.elementFromPoint(x, y);
  return {step: T.step(), on, say: q('.lt-say').textContent, note: q('.lt-note').textContent, stuck: q('.lt-stop').textContent === 'Close', x, y,
          under: !!hit && (b.contains(hit) || !!hit.closest('#lexiWidget')), by: hit ? hit.tagName + '.' + hit.className : '', stop: (e => { const c = e.getBoundingClientRect(); const h = document.elementFromPoint(c.left + c.width / 2, c.top + c.height / 2);
             return h === e || 'under ' + (h ? h.outerHTML.slice(0, 200) : 'nothing'); })(q('.lt-stop')),
          arrow: q('path').getBBox().width > 15,
          inside: x > 0 && y > 0 && x < innerWidth && y < innerHeight,
          next: q('.lt-next').style.display === 'none' ? '' : q('.lt-next').textContent}; }"""

# every step she got to, also one that lasts only a moment at this speed
WATCH = "window.__seen = {}; (function look() { try { const s = (" + STATE + ")(); if (s && s.on) { const h = window.__seen[s.step] = window.__seen[s.step] || s; "\
        "h.frames = (h.frames || 0) + 1; h.inside = h.inside || s.inside; h.under = h.under && s.under; if (s.stop === true) h.stop = true; } } catch (e) {} requestAnimationFrame(look); })();"


@pytest.fixture
def jobs(own, people):                                    # noqa: F811
    """The owner in the Jobs app, with one customer, one job and mileage on; what the page asks the server is written down."""
    def make(phone=False, fast=True):
        p = _person(people, own, phone=phone)
        p.asked = []
        p.page.on("request", lambda r: p.asked.append((r.post_data_json or {}).get("tool", "")) if r.method == "POST" and "json" in (r.headers.get("content-type") or "")
                  and "/lexi-api/" not in r.url else None)
        p.ctx.add_init_script(WATCH)
        if fast:
            p.ctx.add_init_script(FAST)
        _open_app(p, "jobs")
        seed(p)
        p.asked.clear()
        return p
    return make


_seeded = set()


def seed(p):
    if p.server.base in _seeded:
        return
    _seeded.add(p.server.base)
    out = p.page.evaluate("""async () => { const out = [], day = new Date(Date.now() + 864e5).toLocaleDateString('en-US', {month: '2-digit', day: '2-digit', year: 'numeric'});
      out.push(await mcpCall('create_customer', {updates: {'First Name': 'Zed', 'Last Name': 'Ztest', 'City': 'Edgewater', 'Status Active/Inactive': 'Active', 'Email': 'zed@example.com', 'Phone': '386-555-0101'}}));
      const id = out[0].match(/CUST-[\\w-]+/)[0];
      out.push(await mcpCall('create_job', {updates: {'CustomerID': id, 'Customer Name / Company': 'Zed Ztest', 'Service Date': day, 'Start Time': '9:00 AM', 'Service Type': 'Windows', 'Quote Amount ($)': '150', 'Job Status': 'Scheduled'}}));
      out.push(await mcpCall('mileage_settings', {action: 'set_enabled', enabled: true}).catch(e => String(e)));
      return out; }""")
    print(out)
    assert "JOB-" in out[1], out


def _pick(page):
    page.locator("#crmPickQ").press_sequentially("Zed", delay=20)
    page.locator("#crmPickList button").first.click()


# where the person's part is more than one tap
ACTS = {"#crmPickQ": _pick, "#quick-module": lambda page: page.select_option("#quick-module", index=1)}


def walk(p, steps, limit=90):
    """Goes along until she is finished: waits for her, and does the person's own part (tapping the job, not the saving). The steps she showed."""
    page, pressed, end = p.page, set(), time.time() + limit
    page.wait_for_function("() => window.LexiTour && LexiTour.running()", timeout=20000)
    while time.time() < end:
        s = page.evaluate(STATE)
        if s is None:
            seen = {int(k): v for k, v in page.evaluate("() => window.__seen").items()}
            for n, v in seen.items():
                assert v["say"] == steps[n]["say"] and v["inside"] and v["stop"] is True and v["arrow"] and not v["under"], f"covered or off the page: {n} {v}"
                assert not (steps[n]["do"] == "press" and v["note"]), ("she wouldn't press it", n, v)
            return sorted(seen)
        n = s["step"]
        if s["stuck"]:
            pytest.fail(f"stuck at {n + 1}: {s['say']} | {steps[n]['at']} | {page.evaluate('() => document.body.innerText.slice(0, 300)')}")
        if s["on"] and steps[n]["do"] == "you" and n not in pressed:
            page.wait_for_timeout(150)
            s = page.evaluate(STATE)
            pressed.add(n)
            if n == len(steps) - 1:
                assert s["next"] == "Done"
                page.click("#lexiTour .lt-next")
            elif steps[n]["at"] in ACTS:
                ACTS[steps[n]["at"]](page)
            else:
                page.mouse.click(s["x"], s["y"])
        page.wait_for_timeout(40)
    pytest.fail(f"never finished; last seen {page.evaluate(STATE)}; at the point: "
                + str(page.evaluate("p => document.elementsFromPoint(p.x, p.y).slice(0, 8).map(e => e.outerHTML.slice(0, 90)).join(' | ')", page.evaluate(STATE) or {"x": 1, "y": 1})))


def ready(p, mode="printed"):
    """Past the very first question, "printed, voice or both?"."""
    assert p.page.evaluate("""async mode => { const t = JSON.parse(localStorage.getItem('lexi_auth')).token;
      const r = await fetch('/lexi-api/settings', {method: 'POST', headers: {'Content-Type': 'application/json', Authorization: 'Bearer ' + t}, body: JSON.stringify({patch: {mode}})});
      return r.status; }""", mode) == 200
    p.page.reload()
    _open_app_here(p)


def show(p, tid):
    p.page.goto(f"{p.server.base}/jobs/?lexi_show={tid}")
    return walk(p, howto.find_tour({"role": "owner", "mode": "personal"}, tid)[0]["steps"])


def nothing_saved(p):
    assert [t for t in p.asked if t and SAVES.search(t)] == []


@pytest.mark.parametrize("phone", [False, True], ids=["pc", "phone"])
@pytest.mark.parametrize("gid", sorted(howto.JOBS))
def test_every_walk_through(jobs, gid, phone):
    p = jobs(phone)
    seen = show(p, gid)
    steps = howto.JOBS[gid]["steps"]
    skipped = [i for i in range(len(steps)) if i not in seen]
    assert [i for i in skipped if not steps[i].get("skip")] == [], (seen, len(steps))
    nothing_saved(p)


# ---- the other apps (2026-12-26) ----
CHANGES = re.compile(r"(?:^|_)(?:add|save|create|delete|send|update|new|file|assign|move)(?:_|$)", re.I)


def _others(only, phones=(False, True)):
    return [pytest.param(app, gid, phone, id=f"{gid}-{'phone' if phone else 'pc'}") for app in only for gid in sorted(howto.APPS[app]) for phone in phones]


def _ready_for(p, app, server):
    """One customer, one ticket and one project to walk with."""
    if app == "crm" and (server.base, "crm") not in _seeded:
        _seeded.add((server.base, "crm"))
        _open_app(p, "crm")
        out = p.page.evaluate("crmApi('customer_new', {first_name: 'Zedda', last_name: 'Ztest', phone: '386-555-0177', city: 'Edgewater', force: true}).catch(e => ({error: String(e)}))")
        assert out.get("customer_id"), out
        p.page.evaluate("crmApi('sales_setup', {setup: 'home_services'})")
        made = p.page.evaluate("""async () => [await crmApi('lead_create', {name: 'Zoe Ztest', phone: '386-555-0188', interest: 'windows'}).catch(e => ({error: String(e)})),
          await crmApi('deal_create', {title: 'ZTEST spring cleaning', value: '400', customer_id: '%s'}).catch(e => ({error: String(e)}))]""" % out["customer_id"])
        assert not [m for m in made if m.get("error")], made
    if app == "desk" and (server.base, "desk") not in _seeded:
        _seeded.add((server.base, "desk"))
        st, d = server.api("POST", "/desk-api/tickets", {"title": "ZTEST streaky windows", "description": "x", "kind": "internal"}, name="Olive Owner")
        assert st in (200, 201), d
    if app == "estimator" and (server.base, "est") not in _seeded:
        _seeded.add((server.base, "est"))
        p.page.goto(server.base + "/estimator/#/projects")
        p.page.fill("#new-title", "ZTEST Garcia house")
        p.page.check("[data-trade=painting]")
        p.page.click("#new-create")
        p.page.wait_for_selector("#project-plans")


@pytest.mark.parametrize("app,gid,phone", _others(["crm", "desk", "estimator", "remote"]) + _others(["hr_admin"], (False,)) + _others(["hr_portal"]))
def test_every_walk_through_of_the_other_apps(own, team, people, app, gid, phone):     # noqa: F811
    g = howto.GUIDES[gid]
    server = team if g["server"] else own
    p = _person(people, server, phone=phone)
    _ready_for(p, app, server)
    p.ctx.add_init_script(WATCH + FAST)
    done = []
    p.page.on("request", lambda r: done.append(f"{r.method} {r.url.split('?')[0].split(server.base)[-1]} {(r.post_data or '')[:120]}") if r.method != "GET" else None)
    p.page.goto(f"{server.base}/{app}/?lexi_show={gid}")
    if app in SHOW_HR:
        p.page.evaluate(SHOW_HR[app])
    seen = walk(p, g["steps"])
    assert [i for i in range(len(g["steps"])) if i not in seen and not g["steps"][i]["skip"]] == [], seen
    saved = []
    for d in done:
        body = d.split(" ", 2)[2]
        what = re.search(r'"(?:action|tool|op)"\s*:\s*"([a-z_]+)"', body)
        if "/lexi-api/" not in d and (d.startswith(("PUT", "DELETE", "PATCH")) or (what and CHANGES.search(what[1]))):
            saved.append(d)
    assert saved == []


def test_asked_in_words(jobs):
    """The owner's own example, from the question to the form."""
    p = jobs()
    ready(p)
    page = p.page
    page.fill("#lexiWidget .lx-bar textarea", "How do I add a new customer?")
    page.keyboard.press("Enter")
    page.locator("#lexiWidget .lx-card").get_by_role("button", name="Just explain").wait_for()       # showing is the standard way, these stay beside it
    assert page.locator("#lexiWidget .lx-card").get_by_role("button", name="Do it for me").is_visible()
    assert walk(p, howto.JOBS["add_customer"]["steps"]) == list(range(8))
    assert page.is_visible("#lexiWidget .lx-panel")                                  # her popup was open and it still is
    assert page.is_visible("#jobFormSaveBtn")                                        # the form is left open for the person
    nothing_saved(p)


def test_do_it_for_me_saves_after_approve(jobs):
    p = jobs()
    ready(p)
    page = p.page

    def say(text):
        page.fill("#lexiWidget .lx-bar textarea", text)
        page.keyboard.press("Enter")

    def card(text):
        page.locator("#lexiWidget .lx-card", has_text=text).wait_for()
    say("How do I add a new customer?")
    page.locator("#lexiWidget .lx-card").get_by_role("button", name="Do it for me").click()
    card("What's the customer's name?")
    say("Ztest Bakery")
    card("company or a person")
    page.locator("#lexiWidget .lx-card").get_by_role("button", name="Company").click()
    card("phone number")
    say("386 555 0199")
    card("email")
    page.locator("#lexiWidget .lx-card").get_by_role("button", name="Skip").click()
    card("street")
    if SHOT:
        page.wait_for_timeout(3500)
        page.screenshot(path=os.path.join(SHOT, "choice_form.jpg"), type="jpeg", quality=70)
    say("1 Main St")
    card("city")
    say("Edgewater FL 32132")
    ok = page.locator("#lexiWidget").get_by_role("button", name="Approve")
    ok.wait_for()
    if SHOT:
        page.wait_for_timeout(3500)
        page.screenshot(path=os.path.join(SHOT, "choice_approve.jpg"), type="jpeg", quality=70)
    assert "Ztest Bakery" not in page.evaluate("() => mcpCall('read_job_spreadsheet', {sheet_name: 'Customers'})")
    ok.click()
    page.locator("#lexiWidget").get_by_text("The customer is added").first.wait_for()
    got = page.evaluate("() => mcpCall('read_job_spreadsheet', {sheet_name: 'Customers'})")
    assert "Ztest Bakery" in got and "386-555-0199" in got and "32132" in got


def test_how_it_looks(jobs):
    """Pictures at her own speed, for a look at them (LEXI_SHOT)."""
    if not SHOT:
        pytest.skip("pictures only")
    for phone in (False, True):
        p = jobs(phone, fast=False)
        for tid in ("add_customer", "move_job", "route", "trip", "go:jobs:sheet:Invoices"):
            p.page.goto(f"{p.server.base}/jobs/?lexi_show={tid}")
            last, end = -1, time.time() + 60
            while time.time() < end:
                s = p.page.evaluate(STATE)
                if s and s["on"] and s["step"] != last:
                    last = s["step"]
                    p.page.wait_for_timeout(250)
                    p.page.screenshot(path=os.path.join(SHOT, f"{'phone' if phone else 'pc'}_{tid.replace(':', '-')}_{last + 1}.jpg"), type="jpeg", quality=60)
                    if s["next"] in ("", "Done") and not tid.startswith("go:"):
                        if s["next"]:
                            break
                        p.page.mouse.click(s["x"], s["y"])
                elif s is None and last >= 0:
                    break
                p.page.wait_for_timeout(60)


def test_how_the_other_apps_look(own, team, people):     # noqa: F811
    """Pictures of a few walk-throughs in the other apps (LEXI_SHOT)."""
    if not SHOT:
        pytest.skip("pictures only")
    for app, gid, phone in (("crm", "crm_note", False), ("crm", "crm_board", True), ("desk", "desk_booking", False), ("estimator", "est_markup", False),
                            ("estimator", "est_plans", True)):
        p = _person(people, own, phone=phone)
        _ready_for(p, app, own)
        p.page.goto(f"{own.base}/{app}/?lexi_show={gid}")
        last, end, steps = -1, time.time() + 60, howto.GUIDES[gid]["steps"]
        while time.time() < end:
            s = p.page.evaluate(STATE)
            if s and s["on"] and s["step"] != last:
                last = s["step"]
                p.page.wait_for_timeout(250)
                p.page.screenshot(path=os.path.join(SHOT, f"app_{gid}_{'phone' if phone else 'pc'}_{last + 1}.jpg"), type="jpeg", quality=60)
                if last == len(steps) - 1:
                    break
                if steps[last]["do"] == "you":
                    s = p.page.evaluate(STATE)
                    ACTS.get(steps[last]["at"], lambda page: page.mouse.click(s["x"], s["y"]))(p.page)
            p.page.wait_for_timeout(60)
        assert last >= 0, (gid, s)


def test_a_tab_that_jumps_away_is_fetched_back(own, people):     # noqa: F811
    """The app draws its row of tabs anew while her hand is on the way (seen in the CRM on a phone): she brings the tab back and presses it."""
    p = _person(people, own, phone=True)
    _ready_for(p, "crm", own)
    p.ctx.add_init_script(WATCH)
    p.page.goto(f"{own.base}/crm/?lexi_show=crm_board")
    p.page.wait_for_function("() => window.LexiTour && LexiTour.running()", timeout=20000)
    p.page.evaluate("""() => { let n = 0; const t = setInterval(() => { document.querySelectorAll('*').forEach(e => { if (e.scrollLeft > 60) { e.scrollLeft = 0; window.__jumped = ++n; } }); if (n > 1) clearInterval(t); }, 60); }""")
    assert walk(p, howto.GUIDES["crm_board"]["steps"]) == [0, 1, 2]                   # and each of them was on the screen
    assert p.page.evaluate("() => window.__jumped") == 2


def begin(p, tid="add_customer"):
    p.page.goto(f"{p.server.base}/jobs/?lexi_show={tid}")
    p.page.wait_for_function("() => window.LexiTour && LexiTour.running()", timeout=20000)


def at(p, n):
    p.page.wait_for_function("n => LexiTour.step() === n && document.querySelector('.lt-ring').classList.contains('lt-on')", arg=n, timeout=20000)


def test_pause_back_next_stop(jobs):
    p = jobs(fast=False)
    page = p.page
    page.add_init_script("window.__lexiTourSpeed = 0.35")
    begin(p)
    at(p, 4)
    page.click("#lexiTour .lt-pause")
    page.wait_for_timeout(3000)
    assert page.evaluate("() => LexiTour.step()") == 4 and "Paused" in page.inner_text(".lt-note")
    page.click("#lexiTour .lt-back")
    at(p, 3)
    page.click("#lexiTour .lt-pause")
    page.click("#lexiTour .lt-back")                                                # to + Add: the form closes, and she opens it again
    at(p, 2)
    page.wait_for_selector("#jobFormSaveBtn", state="visible")
    at(p, 3)
    page.click("#lexiTour .lt-next")
    at(p, 4)
    page.click("#lexiTour .lt-stop")
    assert page.is_visible("#lexiWidget .lx-bubble") and not page.is_visible("#lexiTour") and page.evaluate("() => LexiTour.running()") is False
    nothing_saved(p)


def test_touching_the_page_pauses_her_and_typing_is_kept(jobs):
    p = jobs(fast=False)
    page = p.page
    page.add_init_script("window.__lexiTourSpeed = 0.35")
    begin(p)
    at(p, 3)
    box = page.locator('#jfGenericInputs [data-col-name^="Company Name"]')
    box.click()
    box.type("Mine")
    page.wait_for_timeout(2500)
    assert page.evaluate("() => LexiTour.step()") == 3 and "using the page" in page.inner_text(".lt-note")
    page.click("#lexiTour .lt-back")
    page.wait_for_timeout(1200)
    assert box.input_value() == "Mine" and "won't close it" in page.inner_text(".lt-note")
    page.click("#lexiTour .lt-pause")                                                # Go on
    at(p, 4)
    assert box.input_value() == "Mine"


def test_she_never_presses_a_button_that_saves(jobs):
    """Even if a step said so."""
    p = jobs()
    page = p.page
    begin(p)
    page.evaluate("() => LexiTour.stop()")
    page.evaluate("""() => { window.hit = 0; const b = document.createElement('button'); b.id = 'zSave'; b.textContent = 'Save'; b.onclick = () => window.hit++;
      b.style.cssText = 'position:fixed;left:200px;top:200px;z-index:9999'; document.body.append(b);
      LexiTour.start({title: 'x', steps: [{do: 'press', at: '#zSave', say: 'Press it.', wait: ''}, {do: 'look', at: '#zSave', say: 'y.'}], close: []},
        {root: document.querySelector('#lexiWidget'), bubble: document.querySelector('.lx-bubble'), speak() {}, hush() {}, talking: () => false, over() {}}); }""")
    page.locator(".lt-note", has_text="yours to press").wait_for()
    page.wait_for_timeout(600)
    assert page.evaluate("() => window.hit") == 0


def test_her_voice(jobs):
    """She finishes her sentence before the first step, says each step, waits until it is said, and is quiet on "take me to ..."."""
    p = jobs()
    page = p.page
    begin(p)
    page.evaluate("() => LexiTour.stop()")
    page.evaluate("""() => { window.log = []; let until = Date.now() + 900;
      const host = {root: document.querySelector('#lexiWidget'), bubble: document.querySelector('.lx-bubble'), talking: () => Date.now() < until, over: h => log.push('over ' + h),
        hush: () => log.push(Date.now() < until ? 'cut off' : 'hush'), speak: t => { log.push(t); until = Date.now() + 500; }};
      const step = (n, say) => ({do: 'look', at: `[data-testid=nav-${n}]`, say, wait: ''});
      window.again = auto => LexiTour.start({title: 'x', auto, close: [], steps: [step('jobs', 'One.'), step('route', 'Two.')].map(s => auto ? {...s, do: 'press'} : s)}, host);
      again(false); }""")
    page.wait_for_function("() => log.includes('over done')", timeout=20000)
    assert page.evaluate("() => log") == ["hush", "One.", "hush", "Two.", "over done"]
    page.evaluate("() => { log.length = 0; again(true); }")
    page.wait_for_function("() => log.includes('over auto')", timeout=20000)
    assert page.evaluate("() => log") == ["over auto"]


def test_with_sound_on_but_not_allowed_yet_the_popup_stays_away(jobs):
    """Opened from another app the browser lets nothing sound before a tap; then her popup must not open over the form."""
    p = jobs()
    ready(p, "both")
    p.page.click("#lexiWidget .lx-minimize")                                         # closed before, so closed there
    p.page.goto(f"{p.server.base}/jobs/?lexi_show=add_customer")
    p.page.wait_for_function("() => window.LexiTour && LexiTour.running()", timeout=20000)
    seen = p.page.evaluate("""() => new Promise(ok => { let open = 0; const t = setInterval(() => { if (document.querySelector('#lexiWidget .lx-panel').getClientRects().length) open++;
      if (LexiTour.step() >= 5 || !LexiTour.running()) { clearInterval(t); ok(open); } }, 40); })""")
    assert seen == 0


# ---- take me to ... ----
OPENED = "() => LexiWidget.page()"
OFF = {("desk", "bookings"), ("desk", "agent"), ("desk", "calls"), ("hr_portal", "my-team")}      # tabs that show only once there is something in them


def go_everywhere(p, app):
    wrong = []
    for key in app_pages.PAGES[app]:
        if key in howto._NOT_A_TAB.get(app, ()) or (app, key) in OFF:
            continue
        tour = howto.place_tour({"app": app, "key": key, "sheet": ""})
        p.page.evaluate("""t => LexiTour.start(t, {root: document.querySelector('#lexiWidget'), bubble: document.querySelector('.lx-bubble'), speak() {}, hush() {},
          talking: () => false, over() {}})""", tour)
        try:
            p.page.wait_for_function("k => !LexiTour.running() && LexiWidget.page() === k", arg=key, timeout=12000)
        except Exception:
            wrong.append((key, p.page.evaluate(OPENED), p.page.evaluate(STATE)))
            p.page.evaluate("() => LexiTour.stop()")
    return wrong


def _cursor(p):
    p.page.evaluate(FAST)
    p.page.evaluate("""() => window.LexiTour || new Promise((ok, no) => { const s = document.createElement('script'); s.src = '/lexi/tour.js'; s.onload = ok; s.onerror = no;
      document.head.append(s); })""")


@pytest.mark.parametrize("phone", [False, True], ids=["pc", "phone"])
@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "remote"])
def test_take_me_to_every_page(own, people, app, phone):   # noqa: F811
    p = _person(people, own, phone=phone)
    _open_app(p, app)
    if app == "jobs":
        seed(p)
        p.page.reload()
        _open_app_here(p)
    _cursor(p)
    assert go_everywhere(p, app) == []


@pytest.mark.parametrize("phone", [False, True], ids=["pc", "phone"])
def test_take_me_to_every_estimator_screen(own, people, phone):    # noqa: F811
    p = _person(people, own, phone=phone)
    p.page.goto(own.base + "/estimator/")
    p.page.wait_for_selector("#app", state="visible", timeout=30000)
    p.page.wait_for_selector("#lexiWidget .lx-bubble", state="visible", timeout=30000)
    _cursor(p)
    wrong = []
    for key in howto.ESTIMATOR:
        p.page.evaluate("""t => LexiTour.start(t, {root: document.querySelector('#lexiWidget'), bubble: document.querySelector('.lx-bubble'), speak() {}, hush() {},
          talking: () => false, over() {}})""", howto.place_tour({"app": "estimator", "key": key, "sheet": ""}))
        try:
            p.page.wait_for_function("k => !LexiTour.running() && location.hash.split('?')[0] === '#/' + k", arg=key, timeout=12000)
        except Exception:
            wrong.append((key, p.page.evaluate("() => location.hash"), p.page.evaluate(STATE)))
            p.page.evaluate("() => LexiTour.stop()")
    assert wrong == []


@pytest.mark.parametrize("app", ["hr_admin", "hr_portal"])
def test_take_me_to_every_hr_page(team, people, app):      # noqa: F811
    p = _person(people, team)
    p.page.goto(f"{team.base}/{app}/")
    p.page.evaluate(SHOW_HR[app])
    _open_app_here(p)
    _cursor(p)
    assert go_everywhere(p, app) == []


def test_from_another_app(own, people):                    # noqa: F811
    """Asked in the CRM: the Jobs app opens and she goes to the Customers tab there."""
    p = _person(people, own)
    p.ctx.add_init_script(FAST)
    _open_app(p, "crm")
    ready(p)
    p.page.fill("#lexiWidget .lx-bar textarea", "take me to the customers tab in the jobs app")
    with p.ctx.expect_page(timeout=20000) as got:                  # its own tab (2026-12-28)
        p.page.keyboard.press("Enter")
    crm, p.page = p.page, got.value
    p.page.wait_for_url("**/jobs/**", timeout=20000)
    p.page.wait_for_function("() => window.LexiTour && !LexiTour.running() && _activeSheet === 'Customers'", timeout=25000)
    assert "/crm/" in crm.url
    assert "lexi_show" not in p.page.url


def test_crew_on_a_phone(team, people):                    # noqa: F811
    p = _person(people, team, "Cris Crew", phone=True)
    p.ctx.add_init_script(WATCH)
    p.ctx.add_init_script(FAST)
    _open_app(p, "jobs")
    ready(p)
    p.page.fill("#lexiWidget .lx-bar textarea", "how do I add a customer")
    p.page.keyboard.press("Enter")
    p.page.locator("#lexiWidget").get_by_text("Only the office can").first.wait_for()
    p.page.goto(f"{team.base}/jobs/?lexi_show=clock")
    assert walk(p, howto.JOBS["clock"]["steps"]) == [0, 1, 2, 3]
