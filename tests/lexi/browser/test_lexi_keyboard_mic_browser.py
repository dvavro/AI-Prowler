"""The microphone of the phone's own keyboard works as in Claude chat (2026-12-29, the owner: "I can just re-hit the mic key on my phone and it doesn't
send it, it just stops ... black round circle with an up arrow to the very bottom right of the text box"): it only writes, the arrow sends."""
import os

import pytest
from test_lexi_browser import _open_panel
from test_lexi_one_window import PHONE
from test_lexi_side_transcript import _open_widget

PUT = """([s, value, data]) => { const b = document.querySelector(s); b.focus(); b.value = value;
  b.dispatchEvent(new InputEvent('input', {data, inputType: 'insertText', bubbles: true})); }"""


@pytest.fixture(params=["page", "widget"])
def lexi(request, page):
    page.set_viewport_size({"width": 390, "height": 760})
    page.context.route("**/favicon.ico", lambda r: r.fulfill(status=204, body=""))
    page.context.add_init_script("Object.defineProperty(navigator, 'userAgent', {get: () => '%s'})" % PHONE)
    (_open_panel if request.param == "page" else _open_widget)(page)
    w = "#lexiWidget "
    page.box, page.arrow, page.bar, page.talk = ("#textInput", "#sendBtn", "#composer", "#talkBtn") if request.param == "page" else \
        (w + "textarea", w + ".lx-send", w + ".lx-bar", w + ".lx-talk")
    page.where, page.sent = request.param, []
    page.on("request", lambda r: page.sent.append(r.post_data_json.get("text")) if r.url.endswith("/lexi-api/message") else None)
    return page


def talk(page, text, before=""):
    words = text.split()
    for i in range(1, len(words) + 1):
        page.evaluate(PUT, [page.box, before + " ".join(words[:i]), " ".join(words[:i])])
        page.wait_for_timeout(80)


def test_stopping_the_microphone_sends_nothing_and_the_arrow_sends(lexi):
    talk(lexi, "help me with")
    lexi.wait_for_timeout(5000)                                                 # the microphone is off
    assert lexi.sent == [] and lexi.input_value(lexi.box) == "help me with"
    talk(lexi, "this please", before="help me with ")                           # and on again
    lexi.evaluate("() => document.activeElement.blur()")                        # the check mark only closes the keyboard
    lexi.wait_for_timeout(4000)
    assert lexi.sent == [] and lexi.input_value(lexi.box) == "help me with this please"
    lexi.click(lexi.arrow)
    lexi.wait_for_timeout(800)
    assert lexi.sent == ["help me with this please"] and lexi.input_value(lexi.box) == ""


def test_the_arrow_is_round_black_and_at_the_bottom_right(lexi):
    if lexi.locator(lexi.talk).is_visible():
        assert not lexi.locator(lexi.arrow).is_visible()                        # empty: Talk is there, as before
    talk(lexi, "help")
    a, bar, box = (lexi.locator(s).bounding_box() for s in (lexi.arrow, lexi.bar, lexi.box))
    if os.environ.get("LEXI_LOOK_DIR"):
        lexi.screenshot(path=os.path.join(os.environ["LEXI_LOOK_DIR"], f"arrow_{lexi.where}.png"))
    assert abs(a["width"] - a["height"]) < 1 and a["width"] >= 44
    assert bar["x"] + bar["width"] - a["x"] - a["width"] < 16 and bar["y"] + bar["height"] - a["y"] - a["height"] < 16 and a["y"] >= box["y"] + box["height"] - 1
    look = lexi.evaluate("s => { const e = document.querySelector(s), c = getComputedStyle(e); return [c.backgroundColor, c.borderTopLeftRadius, e.getAttribute('aria-label'), e.textContent.trim()]; }", lexi.arrow)
    assert look == ["rgb(17, 17, 17)", "50%", "Send", ""]


def test_the_send_key_still_sends(lexi):
    lexi.click(lexi.box)
    lexi.keyboard.type("help")
    lexi.keyboard.press("Enter")
    lexi.wait_for_timeout(800)
    assert lexi.sent == ["help"]


# ---- the box grows, and shrinks again ("Ok but will it shrink down after you hit the send button") ----
LONG = "I need you to look at the Smith job for tomorrow morning and tell me which crew is going, then check what they still owe us from the last time " \
       "and write it down in a note on that job so that everybody can see it before they leave"


def tall(page):
    return page.locator(page.box).bounding_box()["height"]


def test_it_grows_while_talking_and_is_one_line_again_after_sending(lexi):
    lexi.wait_for_function("() => window.LexiStage && LexiStage.growBox")
    lexi.click(lexi.box)
    lexi.wait_for_timeout(700)
    one = tall(lexi)
    assert one == 44
    seen = []
    for part in (LONG[:60], LONG[:130], LONG):
        lexi.evaluate(PUT, [lexi.box, part, part])
        seen.append(tall(lexi))
    assert one < seen[0] < seen[1] < seen[2] <= 212, seen
    if os.environ.get("LEXI_LOOK_DIR"):
        lexi.screenshot(path=os.path.join(os.environ["LEXI_LOOK_DIR"], f"grow_{lexi.where}.png"))
    a, bar = lexi.locator(lexi.arrow).bounding_box(), lexi.locator(lexi.bar).bounding_box()
    assert bar["y"] + bar["height"] - a["y"] - a["height"] < 16 and bar["y"] + bar["height"] <= 760            # the arrow stays at the bottom right
    lexi.click(lexi.arrow)
    lexi.wait_for_function("s => document.querySelector(s).value === ''", arg=lexi.box)
    assert tall(lexi) == one
    lexi.wait_for_timeout(800)
    assert lexi.sent == [LONG]


def test_it_shrinks_when_text_is_taken_out(lexi):
    lexi.wait_for_function("() => window.LexiStage && LexiStage.growBox")
    lexi.click(lexi.box)
    lexi.wait_for_timeout(700)
    lexi.fill(lexi.box, LONG)
    big = tall(lexi)
    lexi.fill(lexi.box, "short")
    assert big > 100 and tall(lexi) == 44


def test_very_long_it_stops_growing_and_scrolls_to_the_newest_words(lexi):
    lexi.wait_for_function("() => window.LexiStage && LexiStage.growBox")
    lexi.click(lexi.box)
    lexi.wait_for_timeout(700)
    text = " ".join([LONG] * 5)
    lexi.evaluate(PUT, [lexi.box, text, text])
    assert 100 < tall(lexi) <= 212
    assert lexi.evaluate("s => { const b = document.querySelector(s); return b.scrollHeight - b.scrollTop - b.clientHeight; }", lexi.box) < 3
    assert lexi.locator(lexi.arrow).bounding_box()["y"] < 760


def test_shift_enter_is_a_new_line_and_enter_sends_it_once(lexi):
    turns = "#transcript .turn.user" if lexi.where == "page" else "#lexiWidget .lx-user"
    lexi.wait_for_function("() => window.LexiStage && LexiStage.growBox")
    lexi.click(lexi.box)
    lexi.wait_for_timeout(700)
    lexi.keyboard.type("help")
    lexi.keyboard.press("Shift+Enter")
    lexi.keyboard.type("me")
    assert lexi.sent == [] and tall(lexi) == 68
    lexi.keyboard.press("Enter")
    lexi.wait_for_timeout(2500)
    assert lexi.sent == ["help\nme"] and tall(lexi) == 44 and lexi.locator(turns).count() == 1


def test_the_newest_words_of_hers_stay_in_view(lexi):
    if lexi.where != "page":
        pytest.skip("the same code")
    lexi.evaluate("() => { for (let i = 0; i < 30; i++) addTurn('lexi', 'line ' + i); toEnd(); }")
    lexi.wait_for_timeout(500)
    lexi.click(lexi.box)
    lexi.fill(lexi.box, LONG)
    lexi.wait_for_timeout(1200)
    assert lexi.evaluate("() => { const t = document.getElementById('transcript'); return t.scrollHeight - t.scrollTop - t.clientHeight; }") < 30
