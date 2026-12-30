"""The conversation moves down by itself, at Lexi's speed. David, 2026-12-25: "it stayed still as Lexi added words, and those words fell
off the view"; 2026-12-26: "slow the scroll down as the same speed as lexi so the user can read as it being made, in this way the user does
not have to scroll up to read it unless he wants to"."""
import os

import pytest

from test_lexi_browser import _open_panel
from test_lexi_side_transcript import _open_widget

W = "#lexiWidget "
# open, the column that scrolls, where the turns are, a card, one of her turns
PAGE = (_open_panel, "#transcript", "#transcript", "#transcript .confirm", "#transcript .turn.lexi")
WIDGET = (_open_widget, W + ".lx-scroll", W + ".lx-turns", W + ".lx-card", W + ".lx-turn.lx-lexi")
EVERY = pytest.mark.parametrize("at,size", [(PAGE, (393, 760)), (PAGE, (375, 560)), (PAGE, (1280, 800)), (WIDGET, (393, 760)), (WIDGET, (1280, 800))],
                                ids=["app-phone", "app-small-phone", "app-pc", "widget-phone", "widget-pc"])
SHORT = "The Smith job is on Tuesday."
LONG = "The Smith job is on Tuesday at nine. " * 60
TOP = "s => document.querySelector(s).scrollTop"
END = "s => { const b = document.querySelector(s); return b.scrollHeight - b.clientHeight - b.scrollTop < 3 && b.getBoundingClientRect().bottom <= innerHeight; }"
# where the start of her newest words is, in parts of the column: 0 its top, 1 its bottom
START = "([s, t]) => { const b = document.querySelector(s).getBoundingClientRect(), n = [...document.querySelectorAll(t)].pop().getBoundingClientRect(); return (n.top - b.top) / b.height; }"


def _start(page, at, size):
    page.set_viewport_size({"width": size[0], "height": size[1]})
    at[0](page)
    return page.server.session


def _say(page, s, at, text, role="lexi", wait=700):
    s._emit("transcript", role=role, text=text)
    page.locator(at[2]).get_by_text(text[:12]).first.wait_for()
    page.wait_for_timeout(wait)


def _look(page, name):
    if os.environ.get("LEXI_LOOK_DIR"):
        page.screenshot(path=os.path.join(os.environ["LEXI_LOOK_DIR"], name + ".png"))


@EVERY
def test_a_short_answer_and_its_card_are_on_the_screen_at_once(page, at, size, request):
    s = _start(page, at, size)
    for i in range(9):
        _say(page, s, at, "Answer %d. %s" % (i, SHORT))
        assert page.evaluate(END, at[1]), i
    s.create_pending(tool="x", summary="Save image.jpg to the folder Work.")
    ok = page.locator(at[3]).get_by_role("button", name="Approve")
    ok.wait_for()
    page.wait_for_function(END, arg=at[1], timeout=6000)
    b, col = ok.bounding_box(), page.locator(at[1]).bounding_box()
    assert col["y"] <= b["y"] and b["y"] + b["height"] <= col["y"] + col["height"] + 1            # it can be tapped as it is
    _look(page, "newest_" + request.node.callspec.id)


@EVERY
def test_a_long_answer_starts_at_its_first_words_and_goes_down_slowly(page, at, size, request):
    s = _start(page, at, size)
    for i in range(6):
        _say(page, s, at, "Answer %d. %s" % (i, SHORT), wait=100)
    _say(page, s, at, "Newest. " + LONG, wait=900)
    where = page.evaluate(START, [at[1], at[4]])
    assert 0 <= where < 0.75, where                                     # its first line can be read, no scrolling up
    _look(page, "long_" + request.node.callspec.id)
    seen = []
    for _ in range(8):
        seen.append(page.evaluate(TOP, at[1]))
        page.wait_for_timeout(500)
    h = page.locator(at[1]).bounding_box()["height"]
    assert all(b >= a - 1 and b - a < h * 0.25 for a, b in zip(seen, seen[1:])) and seen[-1] > seen[0] + 10, seen
    assert not page.evaluate(END, at[1])


@EVERY
def test_the_persons_own_words_show_at_once(page, at, size):
    s = _start(page, at, size)
    _say(page, s, at, "Newest. " + LONG)
    _say(page, s, at, "What about Friday?", role="user", wait=60)
    assert page.evaluate(END, at[1])


@EVERY
def test_reading_back_is_left_alone_until_the_next_turn(page, at, size):
    s = _start(page, at, size)
    _say(page, s, at, "First. " + LONG)
    _say(page, s, at, "And the next one?", role="user")
    _say(page, s, at, "Second. " + LONG)
    page.evaluate("s => { document.querySelector(s).scrollTop = 0; }", at[1])
    page.wait_for_timeout(1500)
    assert page.evaluate(TOP, at[1]) == 0
    _say(page, s, at, "Newest one. " + LONG, wait=1200)
    assert 0 <= page.evaluate(START, [at[1], at[4]]) < 0.75


@EVERY
def test_someone_who_reads_ahead_is_never_pulled_back(page, at, size):
    s = _start(page, at, size)
    _say(page, s, at, "Newest. " + LONG)
    page.evaluate("s => { const b = document.querySelector(s); b.scrollTop = b.scrollHeight; }", at[1])
    page.wait_for_timeout(1200)
    assert page.evaluate(END, at[1])


def test_stop_stops_the_page_too(page):
    s = _start(page, PAGE, (393, 760))
    _say(page, s, PAGE, "Newest. " + LONG, wait=1500)
    page.evaluate("() => document.getElementById('stopBtn').click()")
    was = page.evaluate(TOP, "#transcript")
    page.wait_for_timeout(1200)
    assert abs(page.evaluate(TOP, "#transcript") - was) < 2


def test_missed_words_are_not_read_out_slowly_later(page):
    s = _start(page, PAGE, (393, 760))
    page.evaluate("() => { catchUp = true; }")
    _say(page, s, PAGE, "Newest. " + LONG, wait=60)
    page.wait_for_function(END, arg="#transcript", timeout=3000)


BARE = """() => {
  document.body.insertAdjacentHTML('beforeend', '<div id="b" style="position:fixed;top:0;left:0;z-index:99;height:300px;width:320px;overflow-y:auto;font:16px/24px sans-serif"></div>');
  const b = document.getElementById('b');
  window.busy = true; window.f = LexiStage.createFollow(b, {blocks: () => [...b.children], busy: () => window.busy, rate: () => 1, still: () => %s});
  window.add = t => { const d = document.createElement('div'); d.textContent = t; b.appendChild(d); return d; };
}"""
SAID = ["Number %d is a sentence about window washing that she says aloud, with some words in it." % i for i in range(30)]
# is this sentence on the screen now?
SEEN = """t => { const d = document.querySelector('#b').lastElementChild, n = d.firstChild, i = n.data.indexOf(t), r = document.createRange();
  r.setStart(n, i); r.setEnd(n, i + t.length); const c = r.getBoundingClientRect(), b = document.querySelector('#b').getBoundingClientRect();
  return c.top >= b.top - 1 && c.bottom <= b.bottom + 1; }"""


@pytest.mark.parametrize("still", ["false", "true"])
def test_it_goes_with_her_voice(page, still):
    """It waits while her voice is being made, shows each sentence as she says it, and stays when she pauses."""
    _open_panel(page)
    page.evaluate(BARE % still)
    page.evaluate("t => f.hers(add(t))", " ".join(SAID))
    page.wait_for_timeout(700)
    assert page.evaluate(TOP, "#b") == 0                                # nothing said yet
    for i in (0, 1, 2, 12, 25):
        page.evaluate("t => f.saying(t, 0.6)", SAID[i])
        page.wait_for_timeout(1100)
        assert page.evaluate(SEEN, SAID[i]), i
    was = page.evaluate(TOP, "#b")
    page.wait_for_timeout(600)
    assert abs(page.evaluate(TOP, "#b") - was) < 2 and not page.evaluate(SEEN, SAID[29])
    page.evaluate("() => { window.busy = false; f.kick(); }")           # she is done: on to the end
    page.wait_for_function(END, arg="#b", timeout=25000)


def test_other_words_than_the_printed_ones_go_at_reading_speed(page):
    _open_panel(page)
    page.evaluate(BARE % "false")
    page.evaluate("t => { f.hers(add(t)); f.saying('Here is the whole list for you.', 5); }", " ".join(SAID))
    page.wait_for_timeout(9000)
    assert 5 < page.evaluate(TOP, "#b") < 300
