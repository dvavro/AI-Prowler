"""Serial speech queue E2E (2026-12-19 greeting+briefing overlap).

David heard the greeting clip and the end-of-day briefing spoken at
the same time. Root cause: there was no serial queue for normal
lines -- a server batch (greeting clip + setup/briefing, or morning
clip + summary TTS) was handled synchronously event by event, each
speak() cancelling only TTS (panel) or truncating the clip (widget),
so clip+TTS and clip+clip overlapped or cut each other off.

These tests assert on the unified __audio timeline (conftest):
unmuted clip playing->ended/pause and TTS start->end/cancel
intervals, epoch-stamped so panel+widget pages merge. Zero overlap
(25ms tolerance), exact sequence, each line once, ended reasons.
Sandbox only, stubbed TTS, real clips, no paid API.
"""
import time
from datetime import datetime, timedelta

import helpers as H

TOL_MS = 25


def _intervals(page):
    return page.evaluate("() => window.__audio.intervals")


def _labels(intervals):
    out = []
    for iv in intervals:
        if iv["kind"] == "clip":
            out.append("clip:" + iv["label"].replace("lexi-", "")
                       .replace(".mp4", ""))
        else:
            out.append("tts")
    return out


def _assert_no_overlap(intervals, tol=TOL_MS):
    ivs = sorted(intervals, key=lambda i: i["epochStart"])
    for iv in ivs:
        assert iv["epochEnd"] is not None, f"interval never ended: {iv}"
        assert iv["endReason"] in ("ended", "pause", "cancel"), iv
    for prev, nxt in zip(ivs, ivs[1:]):
        overlap = prev["epochEnd"] - nxt["epochStart"]
        assert overlap <= tol, (
            f"audio overlap {overlap}ms > {tol}ms: {prev} vs {nxt}\n"
            f"all: {ivs}")
    return ivs


def _seed_briefing(server, kind, **extra):
    """Opt-in briefing due now, seeded with relative times so the
    test passes at any wall-clock time. Morning due: morning time
    just passed, evening still ahead. EOD due: evening just passed
    (morning period then expires, so only the wrap fires)."""
    now = datetime.now()

    def hhmm(dt):
        return dt.strftime("%H:%M")

    if kind == "morning":
        morning = hhmm(max(now - timedelta(minutes=5),
                           now.replace(hour=0, minute=0)))
        evening = hhmm(min(now + timedelta(minutes=90),
                           now.replace(hour=23, minute=59)))
        if evening <= morning:  # last minutes of the day
            morning, evening = "00:00", "23:59"
    else:
        evening = hhmm(max(now - timedelta(minutes=5),
                           now.replace(hour=0, minute=1)))
        morning = "00:00"
    server.set_settings(briefing_opt_in=True,
                        briefing_morning_time=morning,
                        briefing_evening_time=evening,
                        quiet_hours=None, **extra)


def _drain(page, timeout=30.0, min_intervals=1):
    """Fast-forward each unmuted clip once it is playing and wait
    for the queue to settle at Idle with no open interval."""
    deadline = time.time() + timeout
    while time.time() < deadline:
        page.evaluate("""() => {
          const v = Array.from(document.querySelectorAll('video'))
            .find(v => !v.muted && !v.paused &&
                       isFinite(v.duration) && v.duration > 1 &&
                       v.currentTime < v.duration - 1);
          if (v) v.currentTime = v.duration - 0.15;
        }""")
        if len(_intervals(page)) < min_intervals:
            page.wait_for_timeout(150)
            continue
        settled = page.evaluate("""() => {
          const st = (document.getElementById('stateLabel') || {})
                       .textContent.trim();
          const hear = document.getElementById('hearBtn');
          const hearOn = hear && !hear.classList.contains('hidden');
          const open = window.__audio.intervals.some(
            i => i.epochEnd === null);
          return (st === 'Idle' || st === 'Text only') &&
                 !hearOn && !open;
        }""")
        if settled:
            page.wait_for_timeout(400)
            if page.evaluate(
                    "() => window.__audio.intervals.every("
                    "i => i.epochEnd !== null)"):
                return
        page.wait_for_timeout(150)
    raise AssertionError(
        f"speech never drained; state={H.state(page)!r} "
        f"intervals={_intervals(page)}")


def _open(page):
    page.goto(page.base + "/lexi/")


def test_greeting_then_eod_briefing_serial_autoplay(autoplay_page):
    page = autoplay_page
    _seed_briefing(page.server, "eod")
    _open(page)
    _drain(page, min_intervals=2)
    ivs = _assert_no_overlap(_intervals(page))
    assert _labels(ivs) == ["clip:greeting", "tts"], ivs
    assert ivs[0]["endReason"] == "ended", ivs
    assert ivs[1]["endReason"] == "ended", ivs
    assert page.inner_text("#transcript").count(
        "dispatcher here at AI-Prowler") == 1


def test_greeting_morning_clip_then_summary_tts_serial(autoplay_page):
    page = autoplay_page
    _seed_briefing(page.server, "morning")
    _open(page)
    _drain(page, min_intervals=3)
    ivs = _assert_no_overlap(_intervals(page))
    assert _labels(ivs) == ["clip:greeting", "clip:morning-briefing",
                            "tts"], ivs
    assert [i["endReason"] for i in ivs] == ["ended"] * 3, ivs


def test_blocked_autoplay_all_queue_behind_tap_serial(page):
    _seed_briefing(page.server, "morning")
    _open(page)
    H.wait(page, "() => { const b = document.getElementById('hearBtn');"
                 " return b && !b.classList.contains('hidden'); }")
    page.wait_for_timeout(1200)  # whole batch arrives while blocked
    H.assert_no_modal(page)  # held queue, greeting page visible
    assert _intervals(page) == [], _intervals(page)
    assert page.evaluate("() => window.__tts.speak") == 0
    assert H.state(page) != "Speaking"
    page.click("#hearBtn")
    _drain(page, min_intervals=3)
    ivs = _assert_no_overlap(_intervals(page))
    assert _labels(ivs) == ["clip:greeting", "clip:morning-briefing",
                            "tts"], ivs
    assert [i["endReason"] for i in ivs] == ["ended"] * 3, ivs


def test_tap_then_ask_supersedes_without_overlap(page):
    _open(page)
    H.wait(page, "() => { const b = document.getElementById('hearBtn');"
                 " return b && !b.classList.contains('hidden'); }")
    page.click("#hearBtn")
    H.wait(page, "() => window.__audio.intervals.some("
                 "i => i.kind === 'clip' && i.epochEnd === null)")
    page.fill("#textInput", "what's pending")
    page.click("#sendBtn")
    _drain(page, min_intervals=2)
    ivs = _assert_no_overlap(_intervals(page))
    assert _labels(ivs) == ["clip:greeting", "tts"], ivs
    # The ask superseded the greeting (pause), the answer ran once.
    assert ivs[0]["endReason"] == "pause", ivs
    assert ivs[1]["endReason"] == "ended", ivs


def test_rapid_queued_answers_preserve_order(page):
    H.open_panel(page)
    page.evaluate("() => { window.__tts.delayMs = 900; }")
    page.server.provider_delay = 0.8
    try:
        page.fill("#textInput", "what is the weather")
        page.click("#sendBtn")
        # Second ask while the first is in flight: queued, not lost,
        # and its answer must speak after the first answer.
        page.fill("#textInput", "what's pending")
        page.click("#sendBtn")
        _drain(page, min_intervals=3)
    finally:
        page.server.provider_delay = 0.0
    ivs = [i for i in _intervals(page) if i["kind"] == "tts"]
    _assert_no_overlap(_intervals(page))
    assert len(ivs) == 2, ivs
    assert "sunny" in ivs[0]["label"].lower(), ivs
    assert ivs[0]["epochEnd"] <= ivs[1]["epochStart"] + TOL_MS, ivs
    assert [i["endReason"] for i in ivs] == ["ended", "ended"], ivs


def test_clip_to_tts_morning_briefing_ask(page):
    H.open_panel(page)
    before = len(_intervals(page))
    page.fill("#textInput", "morning briefing")
    page.click("#sendBtn")
    _drain(page, min_intervals=before + 2)
    ivs = _assert_no_overlap(_intervals(page)[before:])
    assert _labels(ivs) == ["clip:morning-briefing", "tts"], ivs
    assert [i["endReason"] for i in ivs] == ["ended", "ended"], ivs


def test_tts_to_clip_queued_behind(page):
    H.open_panel(page)
    page.evaluate("() => { window.__tts.delayMs = 1200; }")
    before = len(_intervals(page))
    page.fill("#textInput", "what's pending")
    page.click("#sendBtn")
    H.wait(page, "() => window.__audio.intervals.some("
                 "i => i.kind === 'tts' && i.epochEnd === null)")
    # Offline line is a canned clip arriving mid-TTS: it must queue
    # behind the spoken answer, never talk over it.
    page.evaluate("() => window.dispatchEvent(new Event('offline'))")
    _drain(page, min_intervals=before + 2)
    ivs = _assert_no_overlap(_intervals(page)[before:])
    assert _labels(ivs) == ["tts", "clip:offline-line"], ivs
    assert [i["endReason"] for i in ivs] == ["ended", "ended"], ivs


def test_stale_lease_snapshot_never_cuts_own_reply(page):
    """2026-12-20 live test (David's PC): while the panel waited on a
    slow answer, its routine heartbeats queued behind the frozen server,
    then all landed 18 ms after the answer started speaking, saying a
    CRM widget held the voice. The panel stopped its own answer, the
    widget stayed silent for it (targeted elsewhere): never spoken.
    Now the panel reclaims the voice when its own reply starts, and a
    'lease lost' from a request SENT before that claim is ignored.
    (A genuine switch after the claim still stops it: see
    test_panel_widget_merged_one_speaker.)"""
    H.open_panel(page)
    page.evaluate("() => { window.__tts.delayMs = 2500; }")
    held, hold = [], {"on": True}

    def handle(route):
        body = route.request.post_data or ""
        if hold["on"] and '"heartbeat"' in body and \
                '"interaction":false' in body:
            held.append(route)        # reply held: request sent BEFORE
        else:
            route.continue_()
    page.route("**/lexi-api/surface", handle)
    try:
        page.evaluate("() => heartbeat(false)")
        H.wait(page, "() => true")
        deadline = time.time() + 10
        while not held and time.time() < deadline:
            page.wait_for_timeout(100)
        assert held, "no routine heartbeat was sent"
        before = len(_intervals(page))
        page.fill("#textInput", "what's pending")
        page.click("#sendBtn")
        H.wait(page, "() => window.__audio.intervals.some("
                     "i => i.kind === 'tts' && i.epochEnd === null)")
        hold["on"] = False
        for route in held:            # stale replies land mid-answer
            resp = route.fetch()
            data = resp.json()
            data["snapshot"]["can_speak"] = False
            data["snapshot"]["voice_holder"] = "widget:crm:someoneelse"
            route.fulfill(response=resp, json=data)
        _drain(page, min_intervals=before + 1)
        ivs = [i for i in _intervals(page)[before:] if i["kind"] == "tts"]
        assert ivs and ivs[0]["endReason"] == "ended", ivs
    finally:
        page.unroute("**/lexi-api/surface")


def test_question_shows_at_once_and_only_once(page):
    """2026-12-20 live test: for a 25 s answer only "Thinking... Ns"
    showed; the asker's own question appeared when the answer did.
    Now it shows the moment it is sent, and the server's copy replaces
    it (one "You" turn, never two)."""
    H.open_panel(page)
    held, hold = [], {"on": True}

    def handle(route):
        if hold["on"]:
            held.append(route)        # answer held back: Lexi still working
        else:
            route.continue_()
    page.route("**/lexi-api/message", handle)
    try:
        page.fill("#textInput", "what's pending")
        page.click("#sendBtn")
        H.wait(page, "() => Array.from(document.querySelectorAll("
                     "'#transcript .turn.user')).some("
                     "d => d.textContent.includes(\"what's pending\"))")
        assert held, "message never sent"
        hold["on"] = False
        for route in held:
            route.continue_()
        H.wait(page, "() => !document.querySelector("
                     "'#transcript .turn.user.pending')")
        n = page.evaluate("() => Array.from(document.querySelectorAll("
                          "'#transcript .turn.user')).filter("
                          "d => d.textContent.includes(\"what's pending\"))"
                          ".length")
        assert n == 1, n
    finally:
        page.unroute("**/lexi-api/message")


def test_panel_widget_merged_one_speaker(page):
    H.open_panel(page)
    page.evaluate("() => { window.__tts.delayMs = 6000; }")
    page.fill("#textInput", "what's pending")
    page.click("#sendBtn")
    H.wait(page, "() => window.__audio.intervals.some("
                 "i => i.kind === 'tts' && i.epochEnd === null)")
    # Widget surface opens (no gesture: expand programmatically) and
    # greets; it claims the lease, so the panel must stop speaking
    # and the widget greeting waits behind Hear Lexi. Merged timeline:
    # zero overlap, exactly one speaker at a time.
    widget = page.context.new_page()
    widget.goto(page.base + "/crm")
    H.wait(widget, "() => !!window.LexiWidget")
    widget.evaluate("() => window.LexiWidget.expand()")
    H.wait(widget, """() => { const b =
        document.querySelector('.lx-hear');
        return b && !b.classList.contains('lx-hidden'); }""",
           timeout=15000)
    # Panel learns of the lease loss on its poll and stops.
    H.wait(page, "() => window.__audio.intervals.every("
                 "i => i.epochEnd !== null)", timeout=15000)
    assert _intervals(widget) == [], _intervals(widget)
    H.assert_no_modal(widget)
    widget.click(".lx-hear")
    deadline = time.time() + 30
    while time.time() < deadline:
        widget.evaluate("""() => {
          const v = Array.from(document.querySelectorAll('video'))
            .find(v => !v.muted && !v.paused &&
                       isFinite(v.duration) && v.duration > 1 &&
                       v.currentTime < v.duration - 1);
          if (v) v.currentTime = v.duration - 0.15;
        }""")
        if widget.evaluate(
                "() => window.__audio.intervals.length >= 1 && "
                "window.__audio.intervals.every("
                "i => i.epochEnd !== null)"):
            break
        widget.wait_for_timeout(150)
    merged = _intervals(page) + _intervals(widget)
    ivs = _assert_no_overlap(merged)
    labels = _labels(ivs)
    assert labels.count("clip:greeting") == 2, ivs  # panel, then widget
    assert labels[-1] == "clip:greeting", ivs
    widget.close()


def test_printed_briefing_silent(page):
    _seed_briefing(page.server, "eod", mode="printed")
    _open(page)
    H.wait(page, "() => document.querySelectorAll("
                 "'#transcript .turn').length >= 2")
    page.wait_for_timeout(1500)
    assert _intervals(page) == [], _intervals(page)
    assert page.evaluate("() => window.__tts.speak") == 0
    assert H.state(page) == "Text only"


def test_queue_priority_and_stale_callbacks(page):
    """Shared queue unit behaviour in the real browser: priority
    (confirmation) jumps the queue but never interrupts the current
    line; duplicate seq never requeues; stop drops current+queue
    and stale done callbacks are ignored."""
    _open(page)
    result = page.evaluate("""() => {
      const played = [], dones = {};
      const q = window.LexiStage.createSpeechQueue({
        play: (item, done) => { played.push(item.text);
                                dones[item.text] = done; },
        stopCurrent: () => {},
        onCurrent: () => {}, onBlocked: () => {}, onIdle: () => {},
      });
      q.enqueue({text: 'a', seq: 1});
      q.enqueue({text: 'b', seq: 2});
      q.enqueue({text: 'confirm', seq: 3, priority: true});
      q.enqueue({text: 'b-again', seq: 2});  // duplicate seq
      const afterEnqueue = played.slice();
      dones['a']('ended');                    // -> confirm (priority)
      const afterA = played.slice();
      dones['a']('ended');                    // stale: ignored
      dones['confirm']('ended');              // -> b
      const afterConfirm = played.slice();
      q.stop();                               // drops b
      dones['b']('ended');                    // stale: ignored
      q.enqueue({text: 'c', seq: 4});         // queue still usable
      return {afterEnqueue, afterA, afterConfirm,
              final: played, busy: q.isBusy()};
    }""")
    assert result["afterEnqueue"] == ["a"], result
    assert result["afterA"] == ["a", "confirm"], result
    assert result["afterConfirm"] == ["a", "confirm", "b"], result
    assert result["final"] == ["a", "confirm", "b", "c"], result
