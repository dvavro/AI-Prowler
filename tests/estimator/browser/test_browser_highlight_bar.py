"""The bars over the satellite map and a photo (2026-12-29, the owner: "the header on the top does not scroll if it doesn't fit on the screen"). Whatever
the screen, every button can be reached and the picture keeps most of it. The map is a stand-in."""
import pytest
from test_browser_job_pictures import open_map, quick, shot, world  # noqa: F401
from test_browser_sign_in import _lexi

SIZES = [(320, 568), (390, 844), (844, 390), (667, 375), (768, 1024), (1024, 600), (1280, 720)]
REACH = """() => { const out = [], H = innerHeight, W = innerWidth;
  const bars = [...document.querySelectorAll('#jm .jm-bar')], stage = document.querySelector('#jm-stage').getBoundingClientRect();
  for (const e of document.querySelectorAll('#jm .jm-bar button, #jm .jm-bar a, #jm .jm-bar input, #jm .jm-bar select')) {
    if (!e.getClientRects().length || getComputedStyle(e).visibility === 'hidden') continue;
    let r = e.getBoundingClientRect();
    const box = e.closest('.jm-bar'); const was = box.scrollLeft;
    box.scrollLeft += r.left - box.getBoundingClientRect().left - 48; r = e.getBoundingClientRect();
    const x = r.left + r.width / 2, y = r.top + r.height / 2, hit = x >= 0 && x <= W && y >= 0 && y <= H && document.elementFromPoint(x, y);
    if (!hit || !(e === hit || e.contains(hit))) out.push([e.id || e.dataset.tool || e.textContent, Math.round(r.left), Math.round(r.top)]);
    box.scrollLeft = was; }
  return {missing: out, stage: Math.round(stage.height), bars: bars.map(b => [Math.round(b.getBoundingClientRect().height), b.scrollWidth, b.clientWidth])}; }"""


@pytest.mark.parametrize("w,h", SIZES)
def test_every_button_of_the_map_can_be_reached(phone, db, world, w, h):      # noqa: F811
    quick(phone)
    phone.set_viewport_size({"width": w, "height": h})
    open_map(phone)
    got = phone.evaluate(REACH)
    shot(phone, f"bar_{w}x{h}")
    print(w, h, got)
    assert got["missing"] == []
    assert got["stage"] >= 0.45 * h, got


MORE = "() => ['back', 'on'].map(w => !document.querySelector('.jm-slide:nth-child(2) > .jm-more.' + w).hidden)"
LEFT = "() => document.querySelector('.jm-tools').scrollLeft"


def test_an_arrow_shows_where_there_is_more(phone, db, world):      # noqa: F811
    quick(phone)
    open_map(phone)
    assert phone.evaluate(MORE) == [False, True]
    for _ in range(12):
        if phone.evaluate(MORE) == [True, False]:
            break
        phone.click(".jm-slide:nth-child(2) > .jm-more.on")
        phone.wait_for_timeout(500)
    assert phone.evaluate(MORE) == [True, False]
    phone.click("#jm-clear")                                                    # the last one is in reach
    shot(phone, "bar_at_the_end")
    phone.click(".jm-slide:nth-child(2) > .jm-more.back")
    phone.wait_for_timeout(500)
    assert phone.evaluate(MORE)[1]


def test_a_finger_slides_it(phone, db, world):      # noqa: F811
    """A real swipe, sent to the browser as a phone's screen does."""
    quick(phone)
    open_map(phone)
    b = phone.locator(".jm-tools").bounding_box()
    c = phone.context.new_cdp_session(phone)
    y = b["y"] + b["height"] / 2
    c.send("Input.dispatchTouchEvent", {"type": "touchStart", "touchPoints": [{"x": 250, "y": y}]})
    for i in range(1, 16):
        c.send("Input.dispatchTouchEvent", {"type": "touchMove", "touchPoints": [{"x": 250 - i * 14, "y": y}]})
        phone.wait_for_timeout(16)
    c.send("Input.dispatchTouchEvent", {"type": "touchEnd", "touchPoints": []})
    phone.wait_for_timeout(500)
    assert phone.evaluate(LEFT) > 120


def test_the_mouse_wheel_slides_it_in_a_small_window(page, db, world):      # noqa: F811
    page.set_viewport_size({"width": 800, "height": 700})
    quick(page)
    open_map(page)
    b = page.locator(".jm-tools").bounding_box()
    page.mouse.move(b["x"] + 200, b["y"] + b["height"] / 2)
    page.mouse.wheel(0, 300)
    page.wait_for_timeout(300)
    assert page.evaluate(LEFT) > 200


def test_a_large_window_shows_all_tools_without_arrows(page, db, world):      # noqa: F811
    quick(page)
    open_map(page)
    assert page.evaluate(MORE) == [False, False] and page.is_visible("#jm-clear")


SIZE = "() => [visualViewport.scale, ...[...document.querySelectorAll('#jm .jm-bar button, .jm-zoom button')].filter(b => b.getClientRects().length).map(b => Math.round(b.getBoundingClientRect().height))]"
VIEW = "() => document.querySelector('meta[name=viewport]').content"


def test_plus_and_minus_change_the_map_and_not_the_buttons(phone, db, world):      # noqa: F811
    """The owner: + and - made the buttons on the top larger. An iPhone takes two quick taps on + for a double tap and enlarges the page."""
    quick(phone)
    before = phone.evaluate(VIEW)
    open_map(phone)
    was, pic = phone.evaluate(SIZE), "() => document.querySelector('#jm-canvas').toDataURL().length + document.querySelector('#jm-canvas').toDataURL().slice(-4000)"
    seen = phone.evaluate(pic)
    b = phone.locator("#jm-in").bounding_box()
    for _ in range(4):
        phone.touchscreen.tap(b["x"] + b["width"] / 2, b["y"] + b["height"] / 2)
    phone.wait_for_timeout(600)
    assert phone.evaluate(SIZE) == was and phone.evaluate(pic) != seen
    # what tells an iPhone to leave the page alone: on every button, and two fingers on the bars
    assert phone.evaluate("() => [...document.querySelectorAll('#jm button, #jm select')].filter(b => !['manipulation', 'none', 'pan-x'].includes(getComputedStyle(b).touchAction)).length") == 0
    assert phone.evaluate("() => { const e = new Event('gesturestart', {bubbles: true, cancelable: true}); document.querySelector('#jm-in').dispatchEvent(e); return e.defaultPrevented; }")
    assert "maximum-scale=1" in phone.evaluate(VIEW)
    phone.evaluate("() => document.getElementById('jm-cancel').click()")
    phone.wait_for_selector("#jm", state="detached")
    assert phone.evaluate(VIEW) == before                                       # elsewhere people may still enlarge the page


@pytest.mark.parametrize("w,h", [(390, 844), (844, 390)])
def test_lexi_is_not_on_the_tools(phone, db, world, w, h):      # noqa: F811
    _lexi(phone, {"t"})
    phone.add_init_script("localStorage.setItem('lexi_auth', JSON.stringify({token: 't', name: 'Owner', mode: 'personal'}))")
    phone.set_viewport_size({"width": w, "height": h})
    quick(phone)
    phone.wait_for_selector("#lexiWidget .lx-bubble", state="visible")
    was = phone.locator("#lexiWidget .lx-bubble").bounding_box()
    open_map(phone)
    phone.wait_for_timeout(300)
    b, stage = phone.locator("#lexiWidget .lx-bubble").bounding_box(), phone.locator("#jm-stage").bounding_box()
    shot(phone, f"bar_lexi_{w}")
    assert b["y"] >= stage["y"] and b["y"] + b["height"] <= h                   # over the map, in the window, off the bars
    z = phone.locator("#jm-out").bounding_box()
    assert b["y"] >= z["y"] + z["height"]
    phone.evaluate("() => document.getElementById('jm-cancel').click()")
    phone.wait_for_selector("#jm", state="detached")
    assert abs(phone.locator("#lexiWidget .lx-bubble").bounding_box()["y"] - was["y"]) < 4          # back in her corner
