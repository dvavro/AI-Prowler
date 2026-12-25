"""The page stays put while plan files are added one by one, and their sheets' pictures appear (2026-12-23, David: "after each file
upload the screen go to the top of the page ... this way the user can see the files load 1 by 1 and thumb nails appear").

    run_tests_estimator.bat browser -k still_page [--human]
"""
import threading

import pytest

from e2e_helpers import CTX, _pdf
from estimator import plan_engine
from estimator.drawing_model import engine
from estimator.estimating import service

WATCH = """() => { window.__moves = []; window.__view = document.querySelector('#main .view'); const m = document.getElementById('main');
  const at = document.querySelector('#upload-box').getBoundingClientRect().top; let off = 0, row = null; window.__rows = [];
  const c = new MessageChannel();                       // right after a frame is painted: what the person really saw
  c.port1.onmessage = () => { const b = document.querySelector('#upload-box'), t = b ? b.getBoundingClientRect().top : null;
    const li = document.querySelector('#plan-uploads li');           // and the first file's row, from when it shows
    if (li) { const y = li.getBoundingClientRect().top; if (row === null) row = y; if (Math.abs(y - row) > 2) window.__rows.push([Math.round(performance.now()), y, row]); }
    // twice running: once can be a change made since the paint, put right before the next one
    if (t === null || Math.abs(t - at) > 2) { if (++off > 1) window.__moves.push([Math.round(performance.now()), t, m.scrollTop]); } else off = 0; };
  (function look() { c.port2.postMessage(0); requestAnimationFrame(look); })(); }"""


@pytest.fixture
def steps(monkeypatch):
    """The real reader, let go one file at a time."""
    gate = threading.Semaphore(0)

    def read(path, kind, info):
        gate.acquire(timeout=60)
        return plan_engine.process(path, kind, info)
    monkeypatch.setattr(engine, "RUN_INLINE", False)
    old = engine._engine
    engine.register_engine("steps", read)
    yield gate
    for _ in range(20):
        gate.release()
    if getattr(engine.start, "last_thread", None):
        engine.start.last_thread.join(60)
    engine._engine = old


@pytest.fixture
def job(page, db):
    est = service.create_estimate(db, CTX, "Austin school")["id"]
    db.commit()
    page.set_viewport_size({"width": 1300, "height": 700})
    page.goto(page.base + f"#/projects/{est}?go=plans")
    page.wait_for_selector("#upload-box")
    page.wait_for_function("() => !document.querySelector('#director-panel').innerText.includes('looking at')")
    page.wait_for_timeout(1200)                                              # the smooth scroll of ?go=plans
    return est


def upload(page, tmp_path, names):
    page.set_input_files("#plan-file", [str(_pdf(tmp_path / f"{n}.pdf", 2, n)) for n in names])
    page.click("#plan-upload")
    page.wait_for_selector("#plan-uploads li")


def done(page, n):
    page.wait_for_function("n => document.querySelectorAll('#plan-uploads li[data-state=done]').length === n", arg=n, timeout=30000)


def test_nothing_jumps_while_files_load_one_by_one(page, tmp_path, steps, job):
    page.evaluate("() => document.querySelector('#upload-box').scrollIntoView({block: 'start'})")
    page.wait_for_timeout(200)
    start = page.evaluate("() => document.getElementById('main').scrollTop")
    assert start > 100
    page.evaluate(WATCH)
    upload(page, tmp_path, ["civil", "storm", "roof"])
    for n in (1, 2, 3):
        steps.release()
        done(page, n)
        page.wait_for_function("n => document.querySelectorAll('#plan-uploads .plan-ups-pics .dg-card').length === n", arg=2 * n)
        page.wait_for_function("n => [...document.querySelectorAll('#plan-uploads .plan-ups-pics img')].filter(i => i.naturalWidth > 0).length >= 1")
    page.wait_for_timeout(3500)                                              # live updates and the Director's own look
    assert page.evaluate("() => window.__moves") == []                      # it never moved on the screen
    assert len(page.evaluate("() => window.__rows")) <= 1
    assert page.evaluate("() => window.__view === document.querySelector('#main .view')")      # never drawn from scratch
    assert page.evaluate("() => document.getElementById('main').scrollTop") > start            # though the page grew above it
    assert page.locator("#plans tbody tr").count() == 3 and page.locator("#drawing-gallery .dg-card").count() == 6
    assert page.inner_text("#tile-plan-sets .num") == "3"
    assert page.locator("#plan-replaces option").count() == 4 and page.is_visible("#plan-replaces")
    page.click("#plan-uploads .plan-ups-pics .dg-card")
    page.wait_for_selector("#drawing-viewer")
    page.keyboard.press("Escape")


def test_the_person_can_scroll_meanwhile(page, tmp_path, steps, job):
    page.evaluate("() => document.querySelector('#upload-box').scrollIntoView({block: 'start'})")
    upload(page, tmp_path, ["a", "b", "c"])
    page.evaluate("() => { document.getElementById('main').scrollTop = 0; }")            # up, to watch the pictures
    page.wait_for_timeout(300)
    for n in (1, 2):
        steps.release()
        done(page, n)
    page.wait_for_function("() => document.querySelectorAll('#drawing-gallery .dg-card').length === 4")
    page.wait_for_timeout(2000)
    assert page.evaluate("() => document.getElementById('main').scrollTop") == 0
    pics = page.evaluate("() => { window.__pic = document.querySelector('#drawing-gallery .dg-card'); return !!window.__pic; }")
    assert pics
    page.mouse.move(700, 400)
    page.mouse.wheel(0, 260)
    page.wait_for_timeout(400)
    y = page.evaluate("() => document.getElementById('main').scrollTop")
    assert y > 100
    steps.release()
    done(page, 3)
    page.wait_for_function("() => document.querySelectorAll('#drawing-gallery .dg-card').length === 6")
    assert page.evaluate("() => window.__pic.isConnected")                                # the pictures already there didn't blink


def test_any_page_drawn_again_keeps_its_place(page, db, job):
    page.evaluate("() => { document.getElementById('main').scrollTop = 350; }")
    y = page.evaluate("() => document.getElementById('main').scrollTop")
    assert y > 200
    page.evaluate("() => { window.__v = document.querySelector('#main .view'); route(); }")            # what a live update does
    page.wait_for_function("() => document.querySelector('#main .view') !== window.__v && document.querySelector('#upload-box')")
    page.wait_for_timeout(2500)
    assert abs(page.evaluate("() => document.getElementById('main').scrollTop") - y) <= 2
    page.evaluate("() => { location.hash = '#/projects'; }")                                            # another page starts at its top
    page.wait_for_selector("#new-project")
    assert page.evaluate("() => document.getElementById('main').scrollTop") == 0


def test_growing_at_the_very_moment_of_a_scroll_doesnt_make_it_creep(page, tmp_path, steps, job):
    """On David's PC the page crept 14 px: a scroll was noticed just after something above had grown."""
    page.evaluate("() => document.querySelector('#upload-box').scrollIntoView({block: 'start'})")
    upload(page, tmp_path, ["a", "b"])
    page.wait_for_timeout(500)
    moved = page.evaluate("""async () => { const m = document.getElementById('main'), b = document.querySelector('#upload-box');
      const frame = () => new Promise(r => requestAnimationFrame(() => setTimeout(r, 0)));
      const pad = document.createElement('div'); document.querySelector('#main .view').prepend(pad);
      await frame(); await frame();
      const at = b.getBoundingClientRect().top; let user = 0;
      for (let i = 1; i <= 12; i++) {
        if (i % 3 === 0) { const y = m.scrollTop; m.scrollTop += 5; user += m.scrollTop - y; }           // the person scrolls a little
        pad.style.height = 14 * i + 'px';                            // and the page above grows in the same frame
        m.dispatchEvent(new Event('scroll'));
        await frame(); await frame();
      }
      return b.getBoundingClientRect().top - (at - user); }""")
    assert abs(moved) <= 1.5, moved
    steps.release()
    steps.release()
