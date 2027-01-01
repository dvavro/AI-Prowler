"""Lexi on every page of every running app (2026-12-25, David: "make sure that Lexi can operate in all of the AI Prowler apps ... the what's
next on each page in each app"). A throwaway AI-Prowler, personal and team, with its own home folder, so nothing of David's is read or
changed. Each page is opened the way a person opens it, "What do I do next?" is pressed, and her answer must be about that page. Every
"Show me" must find its button there; one that only shows later (after something is picked) is listed in LATER."""
import json
import os
import time
from pathlib import Path

import pytest

from conftest import SOLO_TOKEN, TOKEN_OF, _start, _stop, http
from lexi import app_pages

pytestmark = pytest.mark.e2e
OPEN = {
    "jobs": "k => { const b = document.querySelector('[data-testid=nav-' + k + ']'); showScreen(k, b); if (k === 'estimates' && window.estimatesOpen) estimatesOpen(); }",
    "crm": "k => crmShow(k)",
    "desk": "k => document.querySelector(\".tab[data-filter='\" + k + \"']\").click()",
    "remote": "k => switchTab(k)",
    "hr_admin": "k => navTo(k, document.querySelector('.sidebar-item[data-tab=' + k + ']'))",
    "hr_portal": "k => navigate(document.querySelector(\"[data-page='\" + k + \"']\"), k, k)",
}
NOT_TABS = {"jobs": {"jobform"}, "crm": {"customer"}, "desk": {"ticket", "new", "call", "agent", "calls", "bookings"}}
# buttons that come only once there is something to press them for
LATER = {("jobs", "clock", "#clockOutBtn"), ("jobs", "profile", "[data-testid=profile-signout]"), ("jobs", "photos", "#uploadBtn"),
         ("jobs", "mileage", "#miStartBtn"), ("jobs", "mileage", "[data-testid=mi-add]"),          # mileage tracking is off until it's wanted
         ("crm", "sales", "[data-testid=crm-board-open]"), ("crm", "bids", "[data-testid=crg-bids-wizard]")}


def _home(tmp_path_factory, name):
    """Its own home folder; the search model is found where it already is."""
    home = tmp_path_factory.mktemp(name)
    (home / ".ai-prowler").mkdir()
    real = Path.home()
    return {"USERPROFILE": str(home), "HOME": str(home), "HF_HOME": os.environ.get("HF_HOME") or str(real / ".cache" / "huggingface"),
            "LEXI_MANUAL_PREWARM": "0"}


@pytest.fixture(scope="module")
def own(tmp_path_factory):
    s = _start("solo", tmp_path_factory, also_on=("crm", "job_tracker"), extra_env=_home(tmp_path_factory, "lexi_solo"))
    yield s
    _stop(s)


@pytest.fixture(scope="module")
def team(tmp_path_factory):
    s = _start("business", tmp_path_factory, also_on=("crm", "job_tracker", "hr"), extra_env=_home(tmp_path_factory, "lexi_team"))
    yield s
    _stop(s)


def _tokens(server, name):
    if server.kind == "solo":
        return {"jobs": SOLO_TOKEN, "crm": SOLO_TOKEN, "lexi": SOLO_TOKEN}
    out = {}
    for app, path in (("jobs", "/pwa-login"), ("crm", "/crm-login"), ("lexi", "/lexi-login")):
        st, d = http("POST", server.base + path, {"name": name, "token": TOKEN_OF[name]})
        assert st == 200 and d.get("access_token"), (path, st, d)
        out[app] = d["access_token"]
    return out


def _person(people, server, name="Olive Owner", phone=False, lexi=True):
    """Signed in everywhere, as after a normal day. lexi=False: only in the apps, never in Lexi's own page."""
    p = people(server, name, phone)
    tok = _tokens(server, name)
    role = {"Olive Owner": "owner", "Mia Manager": "manager", "Sam Staff": "staff"}.get(name, "field_crew")
    mode = "server" if server.kind == "business" else "personal"
    keep = {"ap_auth": {"mode": mode, "token": tok["jobs"], "access_token": tok["jobs"], "userName": name, "userRole": role},
            "crm_auth": {"mode": mode, "token": tok["crm"], "access_token": tok["crm"], "userName": name, "userRole": role}}
    if lexi:
        keep["lexi_auth"] = {"token": tok["lexi"], "name": name, "role": role}
    if mode == "server":
        keep["hr_admin_token"] = keep["hr_portal_lexi"] = tok["lexi"]
    desk = server.api_token(name)
    p.ctx.add_init_script(f"""(() => {{ const k = {json.dumps(keep)}; for (const n in k) localStorage.setItem(n, typeof k[n] === 'string' ? k[n] : JSON.stringify(k[n]));
      sessionStorage.setItem('desk_token', {json.dumps(desk)}); sessionStorage.setItem('ap_remote', JSON.stringify({{token: {json.dumps(tok["jobs"])}}})); }})()""")
    return p


def _open_app(p, app):
    p.page.goto(f"{p.server.base}/{app}/")
    p.page.wait_for_selector("#lexiWidget .lx-bubble", state="visible", timeout=30000)
    if not p.page.is_visible("#lexiWidget .lx-panel"):
        p.page.click("#lexiWidget .lx-bubble")
    p.page.wait_for_selector("#lexiWidget .lx-whatnext", state="visible")


_asked = []


def _ask(p):
    """Press the button; her answer's card. Lexi takes 30 questions a minute from one person, so go no faster than that."""
    page = p.page
    while len([t for t in _asked if time.time() - t < 62]) >= 28:
        page.wait_for_timeout(1000)
    _asked.append(time.time())
    page.evaluate("() => { const c = document.querySelector('#lexiWidget .lx-next-title'); if (c) c.remove(); }")
    page.evaluate("() => document.querySelector('#lexiWidget .lx-whatnext').click()")
    page.wait_for_selector("#lexiWidget .lx-next-title", timeout=20000)
    return page.evaluate("() => [...document.querySelectorAll('#lexiWidget .lx-turn, #lexiWidget .lx-turns > *')].map(e => e.textContent).pop()")


def _missing(page, app, key):
    """The steps whose button isn't on the page. Pages draw themselves after reading their data, so look for a few seconds."""
    want = [s["show"] for s in app_pages.PAGES[app][key]["steps"] if s["show"]]
    gone = want
    for _ in range(16):
        gone = page.evaluate("ss => ss.filter(s => ![...document.querySelectorAll(s)].some(e => !e.closest('#lexiWidget') && e.getClientRects().length))", want)
        if not gone:
            break
        page.wait_for_timeout(300)
    return [g for g in gone if (app, key, g) not in LATER]


def _walk(p, app, keys):
    wrong = []
    for key in keys:
        try:
            p.page.evaluate(OPEN[app], key)
        except Exception as e:
            wrong.append((key, "didn't open", str(e)[:120]))
            continue
        p.page.wait_for_timeout(400)
        now = p.page.evaluate("() => LexiWidget.page()")
        if now != key:
            wrong.append((key, "she thinks it is", now))
            continue
        gone = _missing(p.page, app, key)
        if gone:
            wrong.append((key, "not on the page", gone, p.page.evaluate("() => document.body.innerText.slice(0, 260)")))
        said = _ask(p)
        if app_pages.PAGES[app][key]["label"] not in said:
            wrong.append((key, "she said", said[:160]))
    return wrong


def _tabs(app):
    return [k for k in app_pages.PAGES[app] if k not in NOT_TABS.get(app, set())]


@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "remote"])
def test_owner_personal_every_page(own, people, app):
    p = _person(people, own)
    _open_app(p, app)
    assert _walk(p, app, _tabs(app)) == []


@pytest.mark.parametrize("app", ["jobs", "crm", "desk"])
def test_owner_team_every_page(team, people, app):
    p = _person(people, team)
    _open_app(p, app)
    assert _walk(p, app, _tabs(app)) == []


def test_show_me_lights_up_the_real_button(own, people):
    p = _person(people, own)
    _open_app(p, "jobs")
    p.page.evaluate(OPEN["jobs"], "photos")
    _ask(p)
    p.page.locator("#lexiWidget .lx-next button", has_text="Show me").first.click()
    p.page.wait_for_function("() => { const r = document.querySelector('.lt-ring'), a = document.querySelector('#photoJobSelect').getBoundingClientRect(); "
                             "if (!r || !r.classList.contains('lt-on')) return false; const b = r.getBoundingClientRect(); return Math.abs(b.left + 4 - a.left) < 2 && Math.abs(b.top + 4 - a.top) < 2; }")
    assert p.page.is_visible("#lexiWidget .lx-panel")                                # her cursor and the ring, and the popup stays


def test_a_ticket_and_a_new_ticket(own, people):
    st, d = own.api("POST", "/desk-api/tickets", {"title": "ZTEST Lexi help", "description": "x"})
    p = _person(people, own)
    _open_app(p, "desk")
    p.page.evaluate("() => document.querySelector('#fab').click()")
    p.page.wait_for_function("() => LexiWidget.page() === 'new'")
    assert _missing(p.page, "desk", "new") == [] and "a new ticket" in _ask(p)


def test_a_crew_member_on_a_phone(team, people):
    """His own pages with his own steps; the office's pages say so."""
    p = _person(people, team, "Cris Crew", phone=True)
    _open_app(p, "jobs")
    for key in ("jobs", "route", "clock", "photos"):
        p.page.evaluate(OPEN["jobs"], key)
        said = _ask(p)
        assert app_pages.PAGES["jobs"][key]["label"] in said and "+ Add" not in said and "Email it to the crew" not in said, said


def test_she_is_there_without_ever_opening_her_own_page(own, people):
    for app in ("jobs", "crm", "desk", "remote"):
        p = _person(people, own, lexi=False)
        _open_app(p, app)
        assert "You're on" in _ask(p), app


# ---- the HR apps (team server only) ----
SHOW_HR = {"hr_admin": "() => { document.getElementById('auth-screen').style.display = 'none'; document.getElementById('app').style.display = 'flex'; "
                       "document.getElementById('setup-wizard').style.display = 'none'; }",       # the first-time Company Setup lies over a new company's pages
           "hr_portal": "() => { document.getElementById('login-screen').style.display = 'none'; document.getElementById('app').classList.add('visible'); }"}


@pytest.mark.parametrize("app", ["hr_admin", "hr_portal"])
def test_hr_every_page(team, people, app):
    """The pages themselves; their HR data needs an HR sign-in, which tests/hr_e2e covers."""
    p = _person(people, team)
    p.page.goto(f"{team.base}/{app}/")
    p.page.evaluate(SHOW_HR[app])
    _open_app_here(p)
    assert _walk(p, app, _tabs(app)) == []


def _open_app_here(p):
    p.page.wait_for_selector("#lexiWidget .lx-bubble", state="visible", timeout=30000)
    if not p.page.is_visible("#lexiWidget .lx-panel"):
        p.page.click("#lexiWidget .lx-bubble")
    p.page.wait_for_selector("#lexiWidget .lx-whatnext", state="visible")


def test_an_employee_signed_in_only_to_the_hr_portal_has_lexi_too(team, people):
    p = people(team, "Cris Crew", phone=True)
    st, d = http("POST", team.base + "/lexi-login", {"name": "Cris Crew", "token": TOKEN_OF["Cris Crew"]})      # what the portal's sign-in does
    assert st == 200
    p.ctx.add_init_script(f"localStorage.setItem('hr_portal_lexi', {json.dumps(d['access_token'])})")
    p.page.goto(team.base + "/hr_portal/")
    p.page.evaluate(SHOW_HR["hr_portal"])
    _open_app_here(p)
    p.page.evaluate(OPEN["hr_portal"], "pto")
    assert "PTO & Time Off" in _ask(p)


# ---- the same Lexi everywhere (David, 2026-12-25: "Look and feel of lexi should be the same everywhere, please check that") ----
LOOK = r"""() => {
  const root = document.querySelector('#lexiWidget'), out = {}, n = {};
  const props = ['fontFamily', 'fontSize', 'fontWeight', 'fontStyle', 'lineHeight', 'letterSpacing', 'wordSpacing', 'textTransform', 'textAlign', 'textDecorationLine', 'textShadow',
    'color', 'backgroundColor', 'backgroundImage', 'borderTopWidth', 'borderTopStyle', 'borderTopColor', 'borderBottomWidth', 'borderTopLeftRadius', 'paddingTop', 'paddingLeft', 'paddingBottom',
    'marginTop', 'marginLeft', 'marginBottom', 'minHeight', 'minWidth', 'maxWidth', 'display', 'boxSizing', 'boxShadow', 'opacity', 'cursor', 'whiteSpace', 'transform', 'filter', 'appearance',
    'flexGrow', 'float', 'position', 'zIndex', 'width', 'height'];
  for (const e of [root, ...root.querySelectorAll('*')]) {
    if (e.closest('.lx-stage') || e.closest('.lx-turns > *') || e.closest('.lx-card > *') || e.closest('.lx-mic') || !e.getClientRects().length) continue;
    const c = getComputedStyle(e), name = (e.className || e.id || e.tagName).toString().replace(/ lx-hidden/, '') + (e.dataset.size || e.dataset.mode || '');
    n[name] = (n[name] || 0) + 1;
    for (const p of props) if (p !== 'height' || !e.matches('.lx-turns')) out[name + '#' + n[name] + ' ' + p] = c[p];   // as long as what was said
  }
  const b = root.querySelector('.lx-bubble').getBoundingClientRect(), q = root.querySelector('.lx-panel').getBoundingClientRect();
  out['her place, from the right and the top'] = [Math.round(document.documentElement.clientWidth - b.right), Math.round(b.top)];
  out['the popup beside her'] = [Math.round(q.right - b.right), Math.round(q.top - b.bottom), Math.round(q.width)];
  return out; }"""
EVERY = ["jobs", "crm", "desk", "estimator", "hr_admin", "hr_portal", "remote", "window"]


def _the_app(people, own, team, app):
    p = _person(people, own if app == "remote" else team)
    p.page.set_viewport_size({"width": 1200, "height": 800})
    if app == "window":                                                          # the one inside the AI-Prowler window
        p.page.goto(f"{p.server.base}/lexi/window.html?w=abc&tab=home")
        p.page.add_style_tag(content="html{background:#dcdad5}")
    else:
        p.page.goto(f"{p.server.base}/{app}/")
        if app in SHOW_HR:
            p.page.evaluate(SHOW_HR[app])
    _open_app_here(p)
    p.page.wait_for_timeout(1500)
    p.page.mouse.move(600, 780)
    p.page.evaluate("() => { document.activeElement.blur(); [...document.querySelectorAll('#lexiWidget .lx-caption')].forEach(e => e.textContent = 'x'); }")
    return p


def test_she_looks_and_works_the_same_everywhere(own, team, people):
    looks, wrong = {}, []
    for app in EVERY:
        p = _the_app(people, own, team, app)
        page = p.page
        looks[app] = page.evaluate(LOOK)
        if os.environ.get("LEXI_SHOT"):
            page.screenshot(path=os.path.join(os.environ["LEXI_SHOT"], f"same_{app}.jpg"), type="jpeg", quality=65)
        # dragged, the popup goes with her, and she remembers where she was left
        b = page.locator(".lx-bubble").bounding_box()
        page.mouse.move(b["x"] + 32, b["y"] + 32)
        page.mouse.down()
        page.mouse.move(b["x"] - 300, b["y"] + 332, steps=8)
        page.mouse.up()
        now, panel = page.locator(".lx-bubble").bounding_box(), page.locator(".lx-panel").bounding_box()
        if abs(now["x"] - (b["x"] - 332)) > 2 or abs(now["y"] - (b["y"] + 300)) > 2:
            wrong.append((app, "didn't follow the mouse", b, now))
        gap = max(now["y"] - panel["y"] - panel["height"], panel["y"] - now["y"] - now["height"])          # over or under her
        if not (-1 <= gap < 12 and panel["x"] <= now["x"] + 1 and panel["x"] + panel["width"] >= now["x"] + 63):
            wrong.append((app, "the popup came loose", now, panel))
        page.click(".lx-minimize")
        if page.is_visible(".lx-panel") or not page.is_visible(".lx-bubble"):
            wrong.append((app, "minimize"))
        page.click(".lx-bubble")
        page.wait_for_selector(".lx-whatnext", state="visible")
        page.click(".lx-menu")
        page.click(".lx-sizes [data-size='2']")
        if page.locator(".lx-bubble").bounding_box()["width"] != 128:
            wrong.append((app, "2X"))
        page.click(".lx-sizes [data-size='1']")
    same = looks["estimator"]
    for app in EVERY:
        for k in sorted(set(same) | set(looks[app])):
            if looks[app].get(k) != same.get(k):
                wrong.append((app, k, looks[app].get(k), "in the Estimator", same.get(k)))
    assert wrong == []


# ---- personal asks for the password only; a server asks who you are (David, 2026-12-24) ----
ASKS = {"jobs": ("#authName", "#authCode"), "crm": ("#authName", "#authCode"), "desk": ("#lgName", "#lgTok"), "estimator": ("#login-user", "#login-pass"),
        "lexi": ("#loginName", "#loginToken")}


@pytest.mark.parametrize("app", sorted(ASKS))
@pytest.mark.parametrize("kind", ["personal", "server"])
def test_each_app_asks_the_right_way(own, team, people, app, kind):
    """On a phone, through Remote Access, not signed in anywhere."""
    p = people(own if kind == "personal" else team, "phone", phone=True)
    p.ctx.set_extra_http_headers({"cf-connecting-ip": "203.0.113.9"})
    p.page.goto(f"{p.server.base}/{app}/")
    name, word = ASKS[app]
    p.page.wait_for_selector(word, state="visible", timeout=30000)
    p.page.wait_for_timeout(800)
    assert p.page.is_visible(name) is (kind == "server")


@pytest.mark.parametrize("kind", ["personal", "server"])
def test_from_lexi_to_the_estimator_without_another_password(own, team, people, kind):
    """What David did: his phone, signed in to Lexi only, "open the estimator"."""
    srv = own if kind == "personal" else team
    p = people(srv, "phone", phone=True)
    p.ctx.set_extra_http_headers({"cf-connecting-ip": "203.0.113.9"})
    tok = _tokens(srv, "Olive Owner")["lexi"]
    p.ctx.add_init_script(f"localStorage.setItem('lexi_auth', {json.dumps(json.dumps({'token': tok, 'name': 'Olive Owner', 'role': 'owner'}))})")
    p.page.goto(srv.base + "/estimator/")
    p.page.wait_for_selector("#app", state="visible", timeout=30000)
    assert not p.page.is_visible("#login") and p.page.url.startswith(srv.base)


# ---- on a server she is the person signed in to this app (David, 2026-12-24: "it should be user aware") ----
def test_on_a_shared_tablet_she_is_the_person_using_the_app(team, people):
    """The owner used Lexi on it this morning; now a crew member opens Jobs. She must be the crew member's: his role, his work."""
    p = people(team, "shared tablet")
    crew, owner = _tokens(team, "Cris Crew"), _tokens(team, "Olive Owner")
    p.page.goto(team.base + "/jobs/")
    p.page.evaluate("""([c, o]) => {
      localStorage.setItem('ap_auth', JSON.stringify({mode: 'server', access_token: c, userName: 'Cris Crew', userRole: 'field_crew'}));
      localStorage.setItem('lexi_auth', JSON.stringify({token: o, name: 'Olive Owner', role: 'owner'}));
      localStorage.setItem('crm_auth', JSON.stringify({mode: 'server', access_token: o, userName: 'Olive Owner', userRole: 'owner'})); }""",
                    [crew["jobs"], owner["lexi"]])
    _open_app(p, "jobs")
    said = _ask(p)
    assert "Tap a job to open it" in said and "+ Add" not in said, said                 # the crew's steps, not the owner's
    # He hands it back and the owner signs in to Jobs: she becomes the owner's, and nothing of his is left on her panel
    p.page.evaluate("o => localStorage.setItem('ap_auth', JSON.stringify({mode: 'server', access_token: o, userName: 'Olive Owner', userRole: 'owner'}))",
                    owner["jobs"])
    p.page.wait_for_function("() => !document.querySelector('#lexiWidget .lx-panel').getClientRects().length", timeout=20000)
    p.page.wait_for_function("() => document.querySelector('#lexiWidget').style.display === ''", timeout=20000)
    _open_app_here(p)
    assert "+ Add" in _ask(p)


@pytest.mark.parametrize("app", ["jobs", "crm", "desk", "hr_admin", "hr_portal"])
def test_nobody_signed_in_to_the_app_no_lexi(team, people, app):
    """Someone else's sign-in to another app doesn't bring her up at a server app's sign-in page."""
    p = people(team, "shared tablet")
    p.page.goto(f"{team.base}/{app}/")
    p.page.evaluate("o => localStorage.setItem('lexi_auth', JSON.stringify({token: o, name: 'Olive Owner', role: 'owner', mode: 'server'}))",
                    _tokens(team, "Olive Owner")["lexi"])
    p.page.reload()
    p.page.wait_for_timeout(3500)
    assert not p.page.is_visible("#lexiWidget .lx-bubble")


def test_roles_are_read_from_the_server_each_time(team):
    """The page can't claim a role: what counts is the server's user list, and a change there counts at once."""
    users = json.loads((team.state / "users.json").read_text(encoding="utf-8"))
    tok = _tokens(team, "Sam Staff")["lexi"]

    def ask():
        st, d = http("POST", team.base + "/lexi-api/surface", {"action": "register", "app": "jobs", "client_surface_id": "r1", "role": "owner",
                                                               "location": {"app": "jobs", "screen": "reports"}}, token=tok)
        assert st == 200, d
        st, d = http("POST", team.base + "/lexi-api/message", {"surface_id": d["surface_id"], "text": "what do I do next", "role": "owner",
                                                               "location": {"app": "jobs", "screen": "reports"}}, token=tok)
        return st, json.dumps(d, ensure_ascii=False)
    assert "This page is for the office" in ask()[1]                                    # reports: managers and the owner
    rec = users["users"][TOKEN_OF["Sam Staff"]]
    try:
        rec["role"] = "manager"
        (team.state / "users.json").write_text(json.dumps(users, indent=2), encoding="utf-8")
        time.sleep(1.5)
        assert "Start with AR Aging" in ask()[1]
        rec["status"] = "suspended"
        (team.state / "users.json").write_text(json.dumps(users, indent=2), encoding="utf-8")
        time.sleep(1.5)
        assert http("POST", team.base + "/lexi-api/message", {"text": "hello"}, token=tok)[0] == 401
    finally:
        rec.update(role="staff", status="active")
        (team.state / "users.json").write_text(json.dumps(users, indent=2), encoding="utf-8")
