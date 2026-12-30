"""Live Lexi in the real page (2026-12-22). The face stream is faked with plain coloured
pictures (no GPU): frame colour tells which frame is on screen, so the test can check that the
picture follows the SOUND's clock, that a line without a face shows the still photo, and that
Stop ends it."""
import io
import json
import struct

from PIL import Image

from test_lexi_browser import _open_panel, _wait
from test_lexi_voice_pack_browser import _greet_then_ask, _setup

FACE = {"installed": True, "enabled": True, "ready": True, "starting": False, "memory_mb": 4100, "error": ""}


def _jpegs(n):
    """n pictures whose red goes up by 2 each frame."""
    out = []
    for i in range(n):
        b = io.BytesIO()
        Image.new("RGB", (54, 60), (20 + i * 2, 0, 200)).save(b, "JPEG", quality=95)
        out.append(b.getvalue())
    return out


def _face_setup(page, seconds=2.0, status=200):
    asked = []
    calls = _setup(page, seconds=seconds)
    made = {}

    def add_face(route):
        # _setup's inject answers first; then her face status is added
        resp = route.fetch()
        try:
            obj = json.loads(resp.body())
        except Exception:
            route.fulfill(response=resp)
            return
        if isinstance(obj, dict):
            obj["voice_pack"] = {"installed": True, "ready": True, "starting": False, "device": "cuda",
                                 "version": "test", "memory": {"gpu_mb": 3412, "ram_mb": 1840, "gpu_exact": False},
                                 "face": FACE}
        route.fulfill(response=resp, body=json.dumps(obj),
                      headers={**resp.headers, "content-type": "application/json"})

    def face(route):
        asked.append(json.loads(route.request.post_data or "{}"))
        if status != 200:
            route.fulfill(status=status, content_type="application/json", body='{"ok":false}')
            return
        body = struct.pack("<4s7H", b"LXF1", 25, len(made["jpg"]), 0, 300, 540, 600, 960)
        body += b"".join(struct.pack("<I", len(j)) + j for j in made["jpg"])
        route.fulfill(status=200, body=body, headers={"Content-Type": "application/octet-stream"})

    page.route("**/lexi-api/session", add_face)
    page.route("**/lexi-api/surface", add_face)
    page.route("**/lexi-api/settings", add_face)
    page.route("**/lexi-api/voice-pack", add_face)
    page.route("**/lexi-api/face", face)
    made["jpg"] = _jpegs(int(seconds * 25))
    return calls, asked


_RED = """() => { const c = [...document.querySelectorAll('canvas')].find(c => c.width === 540 && c.height === 960);
  if (!c) return null; const d = c.getContext('2d').getImageData(270, 600, 1, 1).data;
  return d[2] > 150 && d[1] < 60 ? Math.round((d[0] - 20) / 2) : -1; }"""
_AUDIO_T = "() => { const a = lexiAudioEl; return a && !a.paused ? a.currentTime : -1; }"


def test_her_face_moves_with_the_sound_and_ends_on_the_still(page):
    calls, asked = _face_setup(page, seconds=3.0)
    _greet_then_ask(page)
    _wait(page, "() => (" + _RED + ")() > 5")
    seen = []
    for _ in range(12):
        f, t = page.evaluate("() => [(" + _RED + ")(), (" + _AUDIO_T + ")()]")
        if f is not None and f >= 0 and t > 0:
            seen.append((f, t))
        page.wait_for_timeout(110)
    assert len(seen) >= 6, seen
    assert all(abs(f / 25 - t) < 0.2 for f, t in seen), seen           # in step with her voice
    assert [f for f, _ in seen][:4] == sorted(f for f, _ in seen[:4])
    assert asked[0]["text"] == calls[0] and asked[0]["device_class"] == "browser"
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'", timeout=20000)
    assert page.evaluate("() => window.__tts.speak") == 0


def test_no_face_for_a_line_shows_the_still_photo_and_she_still_talks(page):
    calls, asked = _face_setup(page, seconds=1.2, status=503)
    _greet_then_ask(page)
    _wait(page, "() => window.__audios.some(a => a.currentTime > 0.1 || a.ended)")
    assert page.evaluate("() => (" + _RED + ")()") in (None, -1)
    assert len(asked) >= 1
    _wait(page, "() => document.getElementById('stateLabel').textContent.trim() === 'Idle'", timeout=20000)
    expected = [p for p in page.problems if "status of 503" in p]      # Chrome's own note on the fake 503
    page.problems[:] = [p for p in page.problems if p not in expected]


def test_stop_ends_the_moving_face(page):
    _face_setup(page, seconds=3.0)
    _greet_then_ask(page)
    _wait(page, "() => (" + _RED + ")() > 5")
    page.evaluate("() => document.getElementById('stopBtn').click()")
    a = page.evaluate("() => (" + _RED + ")()")
    page.wait_for_timeout(500)
    assert page.evaluate("() => (" + _RED + ")()") in (a, -1)            # nothing draws any more
    assert page.evaluate("() => window.__audios.every(a => a.paused)")
    assert page.evaluate("() => openFaces.length") == 0


def test_a_line_starts_moving_only_if_the_pictures_will_keep_up(page):
    _open_panel(page)
    plan = lambda *a: page.evaluate("a => { const v = LexiStage.facePlan(...a); return v === Infinity ? 999 : v; }",  # noqa: E731
                                    list(a))
    assert plan(100, 100, 25, 5) == 0                    # everything is here
    assert plan(3, 100, 25, 50) == 999                   # too early to tell
    assert plan(10, 100, 25, 50) == 0                    # twice as fast as she talks
    assert plan(10, 200, 25, 12) > 6                     # half speed: a long wait -> still photo
    assert 0 < plan(20, 140, 25, 22) < 2                 # nearly: a short wait is enough
