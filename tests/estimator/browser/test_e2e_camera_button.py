"""2026-12-02 (David): 📷 Camera on the Quick estimate's drawing-or-photo box - opens the phone's back camera, and the
photo it takes joins the pictures already picked (the ordinary chooser stays). A desktop browser has no camera, so the
test hands the camera input a picture the way the phone would.

Human mode: run_tests_estimator.bat browser -k camera_button --human
"""
import base64

from e2e_helpers import dismiss_tour

RED_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAIAAAACCAIAAAD91JpzAAAAFklEQVR4nGP8z8DAwMDAxMDAwMDAAAANHQEDK+mmyAAAAABJRU5ErkJggg==")


def test_E2E_camera_button_adds_the_photo_to_the_quick_estimate(page, db):
    page.goto(page.base + "#/quick?module=carpet_cleaning")
    page.wait_for_selector("#quick-drawing-camera")
    dismiss_tour(page)
    cam = page.locator("#quick-drawing-camera-input")
    assert cam.get_attribute("capture") == "environment"            # the back camera
    assert page.locator("#quick-drawing").get_attribute("capture") is None   # the chooser keeps all its choices
    # one picture from the ordinary chooser, then one "from the camera": both are kept
    page.set_input_files("#quick-drawing", {"name": "yard.png", "mimeType": "image/png", "buffer": RED_PNG})
    cam.set_input_files({"name": "camera.png", "mimeType": "image/png", "buffer": RED_PNG})
    page.wait_for_function("() => document.querySelectorAll('.jp-one img[src]').length === 2")      # each shown as a small picture (2026-12-28)
    assert page.eval_on_selector_all(".jp-one img", "i => i.map(x => x.alt)") == ["yard.png", "camera.png"]
    page.click(".jp-one img")
    page.wait_for_selector(".drawing-viewer img")
