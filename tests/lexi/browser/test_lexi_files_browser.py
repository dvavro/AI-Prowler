"""The paper clip: a photo or file to ask Lexi about, on her full page, in the widget of every app and at phone size (David, 2026-12-25).
Set LEXI_LOOK_DIR to also save pictures."""
import io
import os

import pytest

from test_lexi_browser import _open_panel, _wait
from test_lexi_side_transcript import _open_widget

pytest.importorskip("PIL")
W = "#lexiWidget "
PAGE = {"clip": "#attachBtn", "row": "#filesRow", "box": "#textInput", "send": "#sendBtn", "turns": "#transcript", "open": _open_panel}
WIDGET = {"clip": W + ".lx-attach", "row": W + ".lx-files", "box": W + "textarea", "send": W + ".lx-send", "turns": W + ".lx-turns",
          "open": _open_widget}


def _photo(size=(3200, 2400)):
    from PIL import Image
    b = io.BytesIO()
    Image.effect_noise(size, 60).convert("RGB").save(b, "JPEG", quality=92)
    return b.getvalue()


def _look(page, name):
    if os.environ.get("LEXI_LOOK_DIR"):
        page.wait_for_timeout(500)
        page.screenshot(path=os.path.join(os.environ["LEXI_LOOK_DIR"], name + ".png"))


def _answers(page, *said):
    said, seen = list(said), []

    def model(system, messages, tools):
        seen.append(messages[-1]["content"])
        return {"text": said.pop(0) if said else "Done.", "tool_calls": [], "assistant": {"role": "assistant", "content": "x"},
                "usage": {}, "provider": "mock", "model": "m", "format": "openai"}
    model.ready = lambda: (True, "")
    page.server.session.operate_engine.provider = model
    return seen


@pytest.mark.parametrize("at,size", [(PAGE, (1100, 850)), (PAGE, (390, 780)), (WIDGET, (1100, 850)), (WIDGET, (390, 780))],
                         ids=["page", "page-phone", "widget", "widget-phone"])
def test_attach_ask_and_remove(page, at, size, request):
    page.set_viewport_size({"width": size[0], "height": size[1]})
    at["open"](page)
    seen = _answers(page, "It's a cracked ball valve.", "Ten percent.")
    sizes = []
    page.on("request", lambda r: "/attach?" in r.url and sizes.append(int(r.header_value("content-length") or 0)))
    big = _photo()
    with page.expect_file_chooser() as fc:
        page.click(at["clip"])
    assert fc.value.is_multiple()
    fc.value.set_files([{"name": "valve.jpg", "mimeType": "image/jpeg", "buffer": big}])
    chip = page.locator(at["row"] + " .lexi-file")
    chip.filter(has_text="valve.jpg").wait_for()
    assert len(big) > 900_000 and 0 < sizes[0] < len(big), (sizes, len(big))         # shrunk before it left the phone
    page.fill(at["box"], "what is this?")
    _look(page, "files_" + request.node.callspec.id)
    page.click(at["send"])
    page.locator(at["turns"]).get_by_text("cracked ball valve").first.wait_for()
    assert [b["type"] for b in seen[0]] == ["image", "text", "text"]
    # still there for the next question, until the person takes it away
    assert chip.count() == 1
    box = page.locator(at["row"]).bounding_box()
    assert box["x"] >= 0 and box["x"] + box["width"] <= size[0] + 1
    b = chip.locator("button").bounding_box()
    assert b["width"] >= 40 and b["height"] >= 38                                    # a finger can hit it
    chip.locator("button").click()
    _wait(page, "() => !document.querySelector('%s .lexi-file')" % at["row"])
    assert page.server.session.files.public() == []


@pytest.mark.parametrize("at", [PAGE, WIDGET], ids=["page", "widget"])
def test_send_alone_a_paste_and_a_file_she_cant_read(page, at):
    at["open"](page)
    seen = _answers(page, "A parts list.")
    page.locator(at["clip"] + " + input[type=file]").set_input_files({"name": "x.exe", "mimeType": "", "buffer": b"MZ\x00\x00" * 40})
    page.get_by_text("I can't read that kind of file").first.wait_for()
    page.problems[:] = [p for p in page.problems if "422" not in p]                  # the plain "no" is an answer, not a page error
    page.evaluate("""([sel]) => { const d = new DataTransfer(); d.items.add(new File(['Pipe, 3'], 'parts.csv', {type: 'text/csv'}));
        document.querySelector(sel).dispatchEvent(new ClipboardEvent('paste', {clipboardData: d, bubbles: true, cancelable: true})); }""", [at["box"]])
    page.locator(at["row"]).get_by_text("parts.csv").wait_for()
    page.click(at["send"])                                                           # nothing typed
    page.locator(at["turns"]).get_by_text("A parts list").first.wait_for()
    assert "What is in this file?" in str(seen[0]) and "1: Pipe | 3" in str(seen[0])


def test_the_same_file_shows_on_the_next_page_and_clear_takes_it(page):
    _open_panel(page)
    page.locator("#attachBtn + input[type=file]").set_input_files({"name": "a.txt", "mimeType": "text/plain", "buffer": b"hello there"})
    page.locator("#filesRow").get_by_text("a.txt").wait_for()
    _open_widget(page)
    page.locator(W + ".lx-files").get_by_text("a.txt").wait_for()
    page.server.session.clear_transcript()
    _wait(page, "() => !document.querySelector('#lexiWidget .lx-files .lexi-file')")


@pytest.mark.parametrize("at", [PAGE, WIDGET], ids=["page", "widget"])
def test_the_camera_button_on_a_phone(page, at, request):
    """David, 2026-12-25: one tap to the phone's camera, then "save it to the Alvarez job"."""
    page.set_viewport_size({"width": 390, "height": 780})
    page.add_init_script("const m = window.matchMedia.bind(window); window.matchMedia = q => /coarse/.test(q) ? {matches: true} : m(q);")
    at["open"](page)
    cam = page.locator(at["clip"].rsplit(" ", 1)[0] + " .lexi-cam" if " " in at["clip"] else ".lexi-cam")
    cam.wait_for()
    b = cam.bounding_box()
    assert b["width"] >= 40 and b["height"] >= 38 and b["x"] + b["width"] <= 391
    assert page.locator(".lexi-shoot").first.get_attribute("capture") == "environment"
    with page.expect_file_chooser() as fc:
        cam.click()
    fc.value.set_files([{"name": "image.jpg", "mimeType": "image/jpeg", "buffer": _photo((800, 600))}])
    page.locator(at["row"]).get_by_text("image.jpg").wait_for()
    page.get_by_text("which job or folder to save it to").first.wait_for()
    _look(page, "camera_" + request.node.callspec.id)


def test_no_camera_button_with_a_mouse(page):
    _open_panel(page)
    page.locator("#attachBtn").wait_for()
    assert page.locator(".lexi-cam").count() == 0
