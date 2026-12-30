"""Shared helpers + timing collector for the Lexi creative E2E suite.

Timing: every ask()/voice scenario records first-feedback, transcript,
answer, speech-start and total milliseconds. conftest writes the
p50/max table to TIMING_REPORT.md at session end. Budgets are generous
(headless CI on David's PC) but deterministic help/pending must stay
fast -- a model round-trip sneaking into those paths blows the budget.
"""
import statistics
import time

TIMING = []          # list of dicts, one per measured scenario
# Composite scenarios (whole multi-step flows, not one ask).
BUDGET_OVERRIDES = {
    "operate-rapid-fire": 15000, "pending-panel-widget": 20000,
    "open-record": 10000, "open-app": 10000,
    "voice-empty": 15000, "voice-long-interrupt": 20000,
    "voice-duplicate-busy": 15000, "voice-denied": 10000,
    "operate-home-open-slow-list-tools": 20000,
    "manual-home-open-cold": 20000,
    "video-sequence": 30000, "video-minimize-tap": 20000,
    "video-widget-switch": 20000,
}
BUDGETS = {          # scenario prefix -> max total ms
    "help": 4000, "pending": 5000, "summary": 5000, "setup": 5000,
    "where": 4000, "open": 5000, "manual": 6000, "operate": 6000,
    "voice": 8000, "video": 12000, "default": 10000,
}


def record(scenario, **ms):
    row = {"scenario": scenario}
    row.update({k: (round(v) if v is not None else None)
                for k, v in ms.items()})
    TIMING.append(row)
    budget = BUDGET_OVERRIDES.get(scenario) or next(
        (v for k, v in BUDGETS.items()
         if scenario.startswith(k)), BUDGETS["default"])
    total = row.get("total_ms")
    assert total is None or total <= budget, \
        f"{scenario} took {total}ms > budget {budget}ms"
    return row


def timing_table():
    by = {}
    for r in TIMING:
        by.setdefault(r["scenario"], []).append(r)
    lines = ["| Scenario | n | first-feedback p50/max ms | "
             "transcript p50/max ms | answer p50/max ms | "
             "speech-start p50/max ms | total p50/max ms |",
             "|---|---:|---:|---:|---:|---:|---:|"]
    for name in sorted(by):
        rows = by[name]

        def cell(key):
            vals = [r[key] for r in rows if r.get(key) is not None]
            if not vals:
                return "-"
            return f"{round(statistics.median(vals))}/{max(vals)}"
        lines.append(
            f"| {name} | {len(rows)} | {cell('first_feedback_ms')} | "
            f"{cell('transcript_ms')} | {cell('answer_ms')} | "
            f"{cell('speech_start_ms')} | {cell('total_ms')} |")
    return "\n".join(lines)


def wait(page, js, timeout=15000):
    page.wait_for_function(js, timeout=timeout)


def state(page):
    return page.inner_text("#stateLabel").strip()


def transcript(page):
    return page.inner_text("#transcript")


def cards_text(page):
    try:
        return "\n".join(page.locator("#transcript .card").all_inner_texts())
    except Exception:
        return ""


def hear_visible(page):
    # Rect-based, not offsetParent (2026-12-20: the hear button is
    # a small inline button in the stage area - no popup).
    return page.evaluate("""() => { const b =
      document.getElementById('hearBtn');
      if (!b || b.classList.contains('hidden')) return false;
      const r = b.getBoundingClientRect();
      return r.width > 0 && r.height > 0 &&
             getComputedStyle(b).display !== 'none' &&
             getComputedStyle(b).visibility !== 'hidden'; }""")


def modal_state(page):
    """2026-12-20 popup removal: there must be NO modal/dim/
    blocking card on either surface - no #hearOverlay, no
    .lx-hear-overlay, no visible aria-modal element at all."""
    return page.evaluate("""() => {
      const modals = Array.from(
        document.querySelectorAll('[aria-modal="true"]')).filter(
          el => { const r = el.getBoundingClientRect();
                  return r.width > 0 && r.height > 0 &&
                    getComputedStyle(el).display !== 'none' &&
                    getComputedStyle(el).visibility !== 'hidden'; });
      return {
        hearOverlay: !!document.getElementById('hearOverlay'),
        widgetOverlay: !!document.querySelector('.lx-hear-overlay'),
        visibleModals: modals.length,
        cornerTag: (document.elementFromPoint(10, 10) || {})
                     .tagName || '',
      }; }""")


def assert_no_modal(page):
    st = modal_state(page)
    assert not st["hearOverlay"], st
    assert not st["widgetOverlay"], st
    assert st["visibleModals"] == 0, st
    return st


def hear_box(page):
    """Inline Hear Lexi button geometry vs the viewport (panel
    #hearBtn or widget .lx-hear): a person must see it at panel
    size without scrolling - selector auto-scroll proves nothing."""
    return page.evaluate("""() => {
      const b = document.getElementById('hearBtn') ||
                document.querySelector('#lexiWidget .lx-hear');
      if (!b) return null;
      const r = b.getBoundingClientRect();
      return {x: r.x, y: r.y, width: r.width, height: r.height,
              vw: window.innerWidth, vh: window.innerHeight,
              hidden: b.classList.contains('hidden') ||
                      b.classList.contains('lx-hidden'),
              label: b.getAttribute('aria-label') || '',
              text: b.textContent.trim(),
              inViewport: r.width > 0 && r.height > 0 &&
                r.x >= 0 && r.y >= 0 &&
                r.x + r.width <= window.innerWidth + 1 &&
                r.y + r.height <= window.innerHeight + 1};
    }""")


def finish_greeting(page):
    """Wait for the greeting to be offered/playing, Tap if blocked,
    fast-forward the clip, and settle at Idle/Text only. (Blocked
    autoplay sits at Idle with Tap visible -- returning then races
    the first ask against the greeting replay.)"""
    try:
        wait(page, """() => {
          const b = document.getElementById('hearBtn');
          const hear = b && !b.classList.contains('hidden');
          const st = (document.getElementById('stateLabel') || {})
                       .textContent || '';
          const turns = document.querySelectorAll(
            '#transcript .turn').length;
          const playing = Array.from(
            document.querySelectorAll('video')).some(v =>
            (v.getAttribute('src') || '').includes('greeting') &&
            !v.paused && v.currentTime > 0.05);
          return turns > 0 && (hear || playing ||
                               st === 'Text only');
        }""", timeout=9000)
    except Exception:
        pass
    if hear_visible(page):
        page.click("#hearBtn")
    # Fast-forward ONCE (repeated seeking to duration-0.2 prevents
    # the clip from ever ending), then settle at Idle.
    sought = False
    for _ in range(80):
        if not sought:
            sought = page.evaluate("""() => { const v = Array.from(
                document.querySelectorAll('video')).find(v =>
                (v.getAttribute('src') || '').includes('greeting') &&
                !v.paused && v.currentTime > 0.05);
              if (v && isFinite(v.duration) && v.duration > 0.5) {
                v.currentTime = v.duration - 0.2; return true; }
              return false; }""")
        if state(page) in ("Idle", "Text only") and \
                not hear_visible(page):
            page.wait_for_timeout(300)
            if state(page) in ("Idle", "Text only") and \
                    not hear_visible(page):
                return
        page.wait_for_timeout(150)


def open_panel(page):
    page.goto(page.base + "/lexi/")
    finish_greeting(page)
    return page


def _snapshot(page):
    return page.evaluate("""() => ({
      state: (document.getElementById('stateLabel') || {}).textContent || '',
      caption: (document.getElementById('caption') || {}).textContent || '',
      transcript: (document.getElementById('transcript') || {})
                    .innerText || '',
      cards: [...document.querySelectorAll('#transcript .card')].map(e => e.innerText).join('\\n'),
      tts: window.__tts ? window.__tts.speak : 0,
      ttsStart: window.__tts ? (window.__tts.starts || []).length : 0,
      plays: window.__plays ? window.__plays.length : 0,
      mic: !!(document.getElementById('micIndicator') &&
              document.getElementById('micIndicator')
                .classList.contains('on')),
    })""")


def ask(page, text, expect=None, scenario="ask", timeout=20.0):
    """Type + send; measure feedback/answer/speech/total. Returns
    (snapshot, timing row). expect: substring in transcript+cards."""
    base = _snapshot(page)
    t0 = time.perf_counter()
    page.fill("#textInput", text)
    page.click("#sendBtn")
    first = answer = speech = None
    deadline = t0 + timeout
    snap = base
    while time.perf_counter() < deadline:
        snap = _snapshot(page)
        now = (time.perf_counter() - t0) * 1000
        if first is None and (snap["state"].startswith("Thinking")
                              or text[:40] in snap["transcript"]):
            first = now
        if speech is None and (snap["tts"] > base["tts"]
                               or snap["plays"] > base["plays"]):
            speech = now
        if expect and answer is None and \
                expect in snap["transcript"] + snap["cards"]:
            answer = now
        settled = snap["state"].strip() in (
            "Idle", "Text only", "Needs you", "Offline")
        if expect and answer is not None and settled:
            break
        if not expect and settled and first is not None and \
                snap["transcript"] != base["transcript"]:
            answer = answer or now
            break
        time.sleep(0.02)
    total = (time.perf_counter() - t0) * 1000
    row = record(scenario, first_feedback_ms=first,
                 transcript_ms=answer, answer_ms=answer,
                 speech_start_ms=speech, total_ms=total)
    if expect:
        assert expect in snap["transcript"] + snap["cards"], \
            f"{scenario}: {expect!r} not in transcript/cards:\n" \
            f"{snap['transcript'][-1500:]}\n---cards---\n{snap['cards']}"
    return snap, row


def click_card_button(page, label):
    page.click(f"#transcript .card button:has-text(\"{label}\")")


def stage_sample(page):
    """One video-smoothness sample: layers, opacities, visibility."""
    return page.evaluate("""() => {
      const box = document.getElementById('avatarBox');
      const layers = box ? Array.from(box.querySelectorAll(
        'video,img,canvas')).map(el => ({
          tag: el.tagName,
          src: (el.getAttribute('src') || '').split('/').pop(),
          opacity: parseFloat(getComputedStyle(el).opacity || '0'),
          paused: el.paused === undefined ? null : el.paused,
          ready: el.readyState === undefined ? null : el.readyState,
          natural: el.naturalWidth || 0,
          w: el.getBoundingClientRect().width,
          h: el.getBoundingClientRect().height,
        })) : [];
      const visible = layers.filter(l => l.opacity > 0.05 && l.w > 10);
      return {
        state: (document.getElementById('stateLabel') || {})
                 .textContent || '',
        caption: (document.getElementById('caption') || {})
                   .textContent || '',
        boxVisible: !!box && box.getBoundingClientRect().width > 10 &&
                    getComputedStyle(box).display !== 'none',
        layers: layers, visibleCount: visible.length,
        maxOpacity: visible.length ?
          Math.max(...visible.map(l => l.opacity)) : 0,
        homePresent: layers.some(l => l.tag === 'IMG' &&
          (l.src.includes('home') || l.src.includes('portrait'))),
        portraitVisible: visible.some(l =>
          l.src.includes('portrait') && l.opacity > 0.5),
        anyVideoPlaying: layers.some(l => l.tag === 'VIDEO' &&
          l.paused === false),
      }; }""")


def assert_stage_never_blank(samples, allow_portrait=False):
    for s in samples:
        assert s["boxVisible"], s
        assert s["visibleCount"] >= 1 and s["maxOpacity"] > 0.3, \
            f"blank/black stage sample: {s}"
        assert s["homePresent"], f"home-pose layer missing: {s}"
        if not allow_portrait:
            assert not s["portraitVisible"], \
                f"portrait flash sample: {s}"
