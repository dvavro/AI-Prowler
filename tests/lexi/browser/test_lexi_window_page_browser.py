"""Lexi's page inside the AI-Prowler window (web/window.html, 2026-12-25): the apps' own floating Lexi, and what the page tells the program."""
import json

from helpers import wait

from lexi import gui_bridge, gui_lexi

ROOT = "#lexiWidget "


def _open(page, monkeypatch, tmp_path, more="", tab="settings"):
    monkeypatch.setenv("LEXI_GUI_QUEUE_PATH", str(tmp_path / "gui_q.json"))
    gui_bridge.report_tab(tab)
    page.set_viewport_size({"width": 1000, "height": 720})
    page.goto(page.base + f"/lexi/window.html?w=abc&tab={tab}{more}")


def _signed_in(page, monkeypatch, tmp_path, more="", tab="settings"):
    """As after a click in a personal AI-Prowler: the one-time code is swapped for a key by a stand-in for the program's way in."""
    from conftest import TOKEN
    page.route("**/lexi-local", lambda r: r.fulfill(status=200, content_type="application/json", body=json.dumps({"ok": True, "key": TOKEN})))
    page.add_init_script("localStorage.removeItem('lexi_auth')")
    _open(page, monkeypatch, tmp_path, "&own=1" + more + "#k=abc-1", tab)
    page.wait_for_selector(ROOT + ".lx-whatnext", state="visible")
    page.wait_for_function("() => document.title.includes('|open|')")


def _told(page):
    return gui_lexi.read_title(page.title(), "abc")


def test_a_click_shows_the_apps_own_lexi_with_the_popup_open(page, monkeypatch, tmp_path):
    _signed_in(page, monkeypatch, tmp_path, "&bg=dcdad5")
    t = _told(page)
    assert t["state"] == "open" and t["inner"] == (1000, 720) and t["at"] is None and "#k" not in page.url
    b, p = page.locator(ROOT + ".lx-bubble").bounding_box(), page.locator(ROOT + ".lx-panel").bounding_box()
    assert t["boxes"][0][:4] == (b["x"], b["y"], 64, 64) and (b["x"], b["y"]) == (926, 62)               # as her still picture
    assert abs(t["boxes"][1][0] - p["x"]) < 1 and abs(t["boxes"][1][3] - p["height"]) < 1
    assert page.evaluate("getComputedStyle(document.documentElement).backgroundColor") == "rgb(220, 218, 213)"
    page.click(ROOT + ".lx-minimize")
    page.wait_for_function("() => document.title.includes('|small|')")
    assert len(_told(page)["boxes"]) == 1


def test_she_is_where_and_as_large_as_she_was_left(page, monkeypatch, tmp_path):
    _signed_in(page, monkeypatch, tmp_path, "&x=300&y=400&size=2")
    t = _told(page)
    assert t["at"] == (300, 400) and t["size"] == 2 and t["boxes"][0][:4] == (302, 402, 128, 128)
    page.mouse.move(360, 460)
    page.mouse.down()
    page.mouse.move(500, 200, steps=6)
    page.mouse.up()
    page.wait_for_timeout(200)
    t = _told(page)
    assert t["at"] == (440, 140) and t["boxes"][0][:2] == (442, 142)


def test_a_drag_that_ends_unseen_does_not_stick_to_the_mouse(page, monkeypatch, tmp_path):
    _signed_in(page, monkeypatch, tmp_path, "&x=300&y=400")
    page.mouse.move(334, 434)
    page.mouse.down()
    page.mouse.move(434, 334, steps=5)
    page.evaluate("""() => { const b = document.querySelector('.lx-bubble');
      b.dispatchEvent(new PointerEvent('pointermove', {pointerType: 'mouse', buttons: 0, clientX: 700, clientY: 700, bubbles: true})); }""")
    page.mouse.move(600, 600, steps=3)
    page.mouse.up()
    page.wait_for_timeout(200)
    assert _told(page)["at"] == (400, 300) and _told(page)["state"] == "open"


def test_what_do_i_do_next_and_show_me(page, monkeypatch, tmp_path):
    _signed_in(page, monkeypatch, tmp_path)
    page.click(ROOT + ".lx-whatnext")
    page.wait_for_function("() => document.querySelector('.lx-turns').textContent.includes('Settings tab')", polling=200)
    gui_bridge.claim()
    before = _told(page)["boxes"][0]
    page.locator(ROOT + ".lx-next button", has_text="Show me").first.click()
    wait_for(page, lambda: _queued())
    got = gui_bridge.claim()
    assert len(got) == 1 and got[0]["tab"] == "settings" and got[0]["show"] == "@email"
    gui_bridge.report_spot([700, 300, 100, 30])                      # under her popup: she moves aside, and comes back
    wait_for(page, lambda: _told(page)["boxes"][0] != before)
    x, y, wide, high = _told(page)["boxes"][1][:4]
    assert y > 330 or y + high < 300 or x > 800 or x + wide < 700
    wait_for(page, lambda: _told(page)["boxes"][0] == before, 9000)


def test_a_walk_through_of_the_window(page, monkeypatch, tmp_path):
    """Her popup stays open, she keeps off the button that is lit until the end, and is back where she was after it."""
    _signed_in(page, monkeypatch, tmp_path)
    before = _told(page)["boxes"][0]
    page.fill(ROOT + "textarea", "How do I add a folder?")
    page.press(ROOT + "textarea", "Enter")
    page.locator(ROOT + ".lx-card").get_by_role("button", name="Just explain").wait_for()
    assert [c["id"] for c in gui_bridge.claim()] == ["win_index"]
    spot = [before[0] + 10, before[1] + 10, 40, 20]
    gui_bridge.report_tour("win_index", 1, "Press Add Folder and pick the folder.", box=spot)
    wait_for(page, lambda: _told(page)["boxes"][0] != before)
    page.wait_for_timeout(7500)                                      # longer than an ordinary "look here"
    assert _told(page)["state"] == "open"
    for x, y, wide, high in (b[:4] for b in _told(page)["boxes"]):
        assert x + wide < spot[0] or y > spot[1] + 20 or x > spot[0] + 40 or y + high < spot[1]
    gui_bridge.report_tour("win_index", 1, "", over="done")
    wait_for(page, lambda: _told(page)["state"] == "open" and _told(page)["boxes"][0] == before)


def _queued():
    return gui_bridge._load(gui_bridge.queue_path())


def wait_for(page, ok, ms=5000):
    for _ in range(ms // 100):
        if ok():
            return
        page.wait_for_timeout(100)
    assert ok()


def test_apps_open_in_the_ordinary_browser_and_she_stays(page, monkeypatch, tmp_path):
    _signed_in(page, monkeypatch, tmp_path)
    page.evaluate("() => { window.__opened = []; window.open = (u, t) => { window.__opened.push([u, t]); return null; }; }")
    page.fill(ROOT + "textarea", "Open the CRM")
    page.press(ROOT + "textarea", "Enter")
    wait(page, "() => window.__opened.length")
    assert page.evaluate("() => window.__opened[0]") == ["/crm/?lexi_pop=1", "_blank"] and "window.html" in page.url
    page.click(ROOT + ".lx-menu")
    page.locator(ROOT + "a", has_text="Open full Lexi").click()
    assert page.evaluate("() => window.__opened.pop()") == ["/lexi/?desk=1&tab=settings", "_blank"]


def test_take_me_there_after_an_answer_goes_to_the_tab_not_to_the_browser(page, monkeypatch, tmp_path, lexi_server):
    """2026-12-28: asked in the AI-Prowler window what Links & Analysis is for, "Take me there" opened her web page in the browser."""
    from lexi import manual
    _signed_in(page, monkeypatch, tmp_path)
    page.evaluate("() => { window.__opened = []; window.open = (u, t) => { window.__opened.push([u, t]); return null; }; }")
    monkeypatch.setattr(manual, "relevant_chunks", lambda *a: [{"section": "12. Quick Links Tab", "body": "It opens your AI chats.", "similarity": 0.6}])
    page.fill(ROOT + "textarea", "How does the links and analysis tab work?")
    page.press(ROOT + "textarea", "Enter")
    there = page.locator(ROOT + "button", has_text="Take me there")
    there.wait_for()
    assert page.locator(ROOT + ".lx-card a").count() == 0 and page.locator(ROOT + ".lx-card button", has_text="Open").count() == 0
    gui_bridge.claim()
    there.click()
    wait(page, "() => document.querySelector('#lexiWidget').innerText.includes(\"Here's the Links & Analysis tab\")")
    assert [c["tab"] for c in gui_bridge.claim()] == ["links & analysis"] and page.evaluate("window.__opened") == []


def test_the_intent_is_asked_right_away(page, monkeypatch, tmp_path):
    _signed_in(page, monkeypatch, tmp_path, "&intent=next")
    page.wait_for_function("() => document.querySelector('.lx-turns').textContent.includes('What do I do next')", polling=200)


def test_when_ai_prowler_is_gone_her_page_goes_too(page, monkeypatch, tmp_path):
    page.route("**/lexi-local", lambda r: r.fulfill(status=401, content_type="application/json", body='{"ok": false}'))
    page.add_init_script("window.close = () => {}; localStorage.removeItem('lexi_auth')")
    _open(page, monkeypatch, tmp_path, "&own=1#k=used")
    page.wait_for_function("() => document.title.includes('|gone|')")
    assert all("401" in x for x in page.problems)
    page.problems.clear()                                            # the refused code was the point


def test_on_a_company_server_each_person_signs_in_there(page, monkeypatch, tmp_path):
    """In the same place, in the look of her popup; then she is that person, with that person's role."""
    from conftest import TOKEN
    page.add_init_script("if (!sessionStorage.kept) { localStorage.removeItem('lexi_auth'); sessionStorage.kept = '1'; }")
    sent = []

    def login(route):
        sent.append(json.loads(route.request.post_data))
        good = sent[-1]["token"] == "right"
        route.fulfill(status=200, content_type="application/json", body=json.dumps(
            {"ok": True, "access_token": TOKEN, "name": "Sam", "role": "field_crew"} if good else {"ok": False, "error": "Name or password not recognized."}))
    page.route("**/lexi-login", login)
    _open(page, monkeypatch, tmp_path)
    page.wait_for_selector("#signin", state="visible")
    page.wait_for_function("() => document.title.includes('|open|')")
    assert _told(page)["boxes"][0][:4] == (926, 62, 64, 64) and len(_told(page)["boxes"]) == 2
    page.fill("#who", "Sam")
    page.fill("#pass", "wrong")
    page.click("#signin button")
    page.wait_for_function("() => document.querySelector('#wrong').textContent.includes('not recognized')")
    page.fill("#pass", "right")
    page.press("#pass", "Enter")
    page.wait_for_selector(ROOT + ".lx-whatnext", state="visible")
    assert page.locator("#signin").count() == 0 and sent[-1] == {"name": "Sam", "token": "right"}
    assert json.loads(page.evaluate("() => localStorage.getItem('lexi_auth')"))["name"] == "Sam"
