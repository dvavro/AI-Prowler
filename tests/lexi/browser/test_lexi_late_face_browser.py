"""Her face when the pictures come too late for a whole line (2026-12-28: "when Lexi is talking, she stops lip sync"). On a laptop card her face is
drawn slower than she talks while her voice is being made too; the line then showed her still photo from start to end. Now her face moves for as much of
it as there are pictures for. The stream is a stand-in that sends plain coloured pictures at a chosen speed: the colour says which one is on screen."""
import base64
import json

from test_lexi_browser import _open_panel, _wait
from test_lexi_live_face_browser import _AUDIO_T, _RED, _face_setup, _jpegs
from test_lexi_voice_pack_browser import _greet_then_ask

_STREAM = """(() => { const J = %s, SPEED = %s, DELAY = %s, real = window.fetch;
  window.__faces = 0; window.__left = 0;
  window.fetch = function (u, o) {
    if (String(u).indexOf('/lexi-api/face') < 0) return real.apply(this, arguments);
    window.__faces++;
    const bytes = b => Uint8Array.from(atob(b), c => c.charCodeAt(0));
    const h = new DataView(new ArrayBuffer(18));
    'LXF1'.split('').forEach((c, i) => h.setUint8(i, c.charCodeAt(0)));
    [25, J.length, 0, 300, 540, 600, 960].forEach((v, i) => h.setUint16(4 + 2 * i, v, true));
    let stop = false;
    if (o && o.signal) o.signal.addEventListener('abort', () => { stop = true; window.__left++; });
    const body = new ReadableStream({ start(c) {
      c.enqueue(new Uint8Array(h.buffer));
      const t0 = performance.now(); let n = 0;
      (function more() {
        if (stop) { try { c.error(new Error('left')); } catch (e) {} return; }
        const due = Math.min(J.length, Math.floor(((performance.now() - t0) / 1000 - DELAY) * SPEED));
        for (; n < due; n++) { const p = bytes(J[n]), l = new DataView(new ArrayBuffer(4)); l.setUint32(0, p.length, true);
          c.enqueue(new Uint8Array(l.buffer)); c.enqueue(p); }
        if (n >= J.length) c.close(); else setTimeout(more, 15);
      })(); } });
    return Promise.resolve(new Response(body, { status: 200, headers: { 'Content-Type': 'application/octet-stream' } }));
  }; })()"""


def _talk(page, speed, delay, seconds=4.0):
    """The first line of her answer, as (second of the sound, picture on screen: -1 is her photo)."""
    _face_setup(page, seconds=seconds)
    pics = [base64.b64encode(j).decode() for j in _jpegs(int(seconds * 25))]
    page.add_init_script(_STREAM % (json.dumps(pics), speed, delay))
    _greet_then_ask(page)
    _wait(page, "() => (" + _AUDIO_T + ")() > 0", timeout=15000)
    seen, last = [], 0
    for _ in range(200):
        f, t = page.evaluate("() => [(" + _RED + ")(), (" + _AUDIO_T + ")()]")
        if t < last:
            break
        seen.append((t, f))
        last = t
        page.wait_for_timeout(40)
    return seen


def test_too_slow_for_the_whole_line_her_lips_move_until_the_pictures_run_out(page):
    seen = _talk(page, speed=8, delay=0)
    moving = [(t, f) for t, f in seen if f is not None and f >= 0]
    assert moving and moving[0][0] < 0.5 and moving[-1][0] > 1.2, seen            # from the first word, for a good while
    assert all(-0.1 < t - f / 25 < 0.5 for t, f in moving if t > 0.15), moving    # in step with the sound; a hitch holds the picture a moment, no more
    late = [f for t, f in seen if t > moving[-1][0] + 0.5]
    assert late and set(late) <= {-1, None}, seen                                 # then her photo, not a mouth left open
    assert seen[-1][0] > 3                                                        # and she talked on


def test_pictures_that_come_late_but_fast_join_in_the_middle(page):
    seen = _talk(page, speed=60, delay=4.4)
    moving = [(t, f) for t, f in seen if f is not None and f >= 0]
    assert moving and moving[0][0] > 0.3 and moving[-1][0] > 3, seen
    assert all(abs(f / 25 - t) < 0.25 for t, f in moving if t > moving[0][0] + 0.2), moving       # first it melts in: mixed colours


def test_pictures_that_can_never_catch_up_are_let_go_for_the_next_line(page):
    seen = _talk(page, speed=6, delay=4.2)
    assert all(f in (-1, None) for _, f in seen), seen
    assert page.evaluate("() => window.__left") >= 1


def test_when_the_picture_may_move(page):
    _open_panel(page)
    may = lambda *a: page.evaluate("a => LexiStage.faceMoves(...a)", list(a))      # noqa: E731  (moving, second, got, total, fps, speed)
    assert may(False, 2, 100, 100, 25, 5)                      # all here
    assert not may(False, 0, 5, 100, 25, 50)                   # too few to start
    assert may(False, 0, 25, 200, 25, 21)                      # a second in hand, nearly as fast as she talks: lasts six
    assert not may(False, 0, 12, 200, 25, 5)                   # would stop again in half a second
    assert may(False, 3.6, 100, 101, 25, 5)                    # but near the end that is enough
    assert may(True, 1, 25, 200, 25, 5) and may(True, 1.3, 25, 200, 25, 5)        # moving: a short hitch only holds the picture
    assert not may(True, 1.4, 25, 200, 25, 5)                                     # a third of a second without one ends it
    late = lambda *a: page.evaluate("a => LexiStage.faceTooLate(...a)", list(a))   # noqa: E731  (second, got, total, fps)
    assert not late(0, 0, 100, 25) and not late(1, 0, 200, 25)                    # the card gets faster once her voice is made: wait for it
    assert late(1.5, 0, 100, 25) and late(3.5, 60, 100, 25)                       # less than a second would be left
    assert not late(3.9, 100, 100, 25)


def test_the_next_sentence_starts_on_its_own_clock(page):
    """The sound player is one for every sentence and shows the last one's time until the new sound is in. Taken for the new line's, its pictures
    seemed hopelessly late and were thrown away: seen on the real card, 2026-12-28, six of eight sentences with still lips."""
    _face_setup(page, seconds=2.0)
    page.add_init_script(_STREAM % (json.dumps([base64.b64encode(j).decode() for j in _jpegs(50)]), 26, 0))
    _greet_then_ask(page)
    _wait(page, "() => (" + _AUDIO_T + ")() > 0", timeout=15000)
    page.evaluate("""() => { window.__lines = {}; const red = %s, t = %s;
      setInterval(() => { const s = t(); if (s < 0.3 || s > 1.6) return; const l = window.__lines[lexiAudioEl.src] = window.__lines[lexiAudioEl.src] || [0, 0];
        l[red() >= 0 ? 0 : 1]++; }, 30); }""" % (_RED, _AUDIO_T))
    _wait(page, "() => Object.values(window.__lines).filter(l => l[0] + l[1] > 15).length >= 2", timeout=30000)
    lines = page.evaluate("() => Object.values(window.__lines).filter(l => l[0] + l[1] > 15)")
    assert all(moving > still * 5 for moving, still in lines), lines
