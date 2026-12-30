"""📷 Camera buttons (2026-12-02, David: "if I have the Estimator App open in my phone, can I use the phone to take the
picture like in the jobs app ... a user friendly Camera button but still keep the Take Photo, Photo Library and Choose
File"). The camera itself only exists on a phone, so these check how the pages wire it; the browser test
(tests/estimator/browser/test_e2e_camera_button.py) feeds a picture through it."""
import re
from pathlib import Path

WEB = Path(__file__).resolve().parents[3] / "estimator" / "ui" / "web"
APP = (WEB / "app.js").read_text(encoding="utf-8")
PICTURES = (WEB / "job_pictures.js").read_text(encoding="utf-8")
REVIEW = (WEB / "review.js").read_text(encoding="utf-8")


def _helper() -> str:
    at = APP.index("function cameraButton(")
    return APP[at:APP.index("\n}\n", at)]


def test_the_camera_button_opens_the_back_camera_and_feeds_the_existing_box():          # CAM-01
    h = _helper()
    assert 'capture: "environment"' in h and 'accept: "image/*"' in h       # the back camera, like the Jobs app
    assert "📷 Camera" in h
    assert "new DataTransfer()" in h and "target.files = dt.files" in h      # added to the existing box ...
    assert 'target.dispatchEvent(new Event("change"' in h                     # ... whose own handling then runs
    assert "if (target.multiple)" in h                                        # a multi-picture box keeps the others


def test_camera_buttons_sit_beside_every_picture_box_and_the_choosers_stay():           # CAM-02
    assert 'cameraButton(files, "quick-drawing-camera"' in PICTURES           # Quick estimate drawing or photo
    assert re.search(r'cameraButton\(file, "pic-camera-"', APP)               # price book item pictures
    assert 'cameraButton(input, "bp-design-camera-"' in REVIEW                # AI design screenshots
    # the ordinary choosers (Take Photo / Photo Library / Choose File on a phone) are still there, without capture
    quick = re.search(r'el\("input", \{ type: "file", id: "quick-drawing"[^}]*\}', PICTURES).group(0)
    assert "capture" not in quick and "multiple: true" in quick
    assert '"📎 Add screenshot"' in REVIEW and "🖼 Add picture" in APP
