"""§8 step 8 — page revision (#/revisions/<id>): the plan revision report.

The walk from §0.2 item 5 (revision — small-to-medium): open #/revisions/<id>
for a plan set with a known revision (Rev A → Rev B, built by
e2e_helpers.make_revs — the same fixture test_e2e_sprint17.py M2/M4 uses) and
check the red/green/orange overlay against it: what changed in words, the
tiles, the legend, the overlay drawn over the sheet image, the changes on
this sheet, the measurements flagged to re-measure, and flipping to the old
revision.

Known answers (test_web_sprint17.py W14, TOTALS): added 3, removed 1,
changed 1, moved 1, unchanged 6; 3 flagged to re-measure, 2 carried over;
sheet E-101: added 2, removed 1, changed 1, moved 1, 1 revision cloud;
D1's schedule size changed; Rev B adds sheet E-102. The fixture's sheets carry
no rendered image (save_results(..., "fake") stores image_path None), so the
walk gives the E-101 sheets a picture first (see _give_sheets_a_picture) —
otherwise the report shows its blank placeholder under the overlay.
"""
import base64
import os
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "browser"))
from e2e_helpers import dismiss_tour, make_revs  # noqa: E402
from human import Walk  # noqa: E402

NEW_LEGEND = ("green is new, orange changed or moved, red outlines what was removed, "
              "purple outlines revision clouds")
OLD_LEGEND = "red was removed, orange changed or moved in the new set"


def _tile_num(page, cls):
    """The number on one #rev-tiles tile (tile() in app.js: .num + .lbl)."""
    return page.inner_text(f"#rev-tiles .{cls} .num").strip()


# A 1x1 white PNG: the sheet picture the plan engine would have rendered.
_PNG_1PX = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mP8z8BQDwAEhQGAhKmMIQAAAABJRU5ErkJggg==")


def _give_sheets_a_picture(db, revs):
    """Point the E-101 sheets (Rev A and Rev B) at a rendered sheet image in the
    sandbox data folder, so the report draws its overlay over a picture the way a
    real plan set does (GET /sheets/<id>/image serves only files inside the data
    folder, router.py; has_image is bool(image_path), store.py)."""
    pic = Path(os.environ["ESTIMATOR_DATA_DIR"]) / "rev-sheet.png"
    pic.write_bytes(_PNG_1PX)
    db.execute("UPDATE sheets SET image_path = ? WHERE plan_set_id IN (?, ?) AND sheet_no = 'E-101'",
               (str(pic), revs["a"], revs["b"]))
    db.commit()


def test_human_revision_report_overlay(page, db, tmp_path):
    revs = make_revs(db, tmp_path)
    _give_sheets_a_picture(db, revs)
    w = Walk(page, "revision", "Plan revision report", "page", "Rev A → Rev B overlay")
    # Reports > Plan revisions, compare Rev A → Rev B: the ask-first confirm
    # saves the report and lands on #/revisions/<id> (e2e_helpers.compare_in_browser
    # drives the same flow; here the Walk counts the clicks).
    w.goto(f"#/reports?tab=revisions&estimate={revs['est']}", "#rv-waiting",
           "open Reports > Plan revisions")
    dismiss_tour(page)
    w.click(f"#rv-waiting [data-new='{revs['b']}']", "#rv-confirm",
            "compare Rev A → Rev B", "Plan revisions")
    w.click("#rv-confirm", "#rev-tiles", "confirm saving the revision report",
            "Plan revisions")
    rid = int(page.url.split("#/revisions/")[1].split("?")[0])
    assert rid > 0, page.url

    # What changed, in words (#rev-said: revisions.py builds it from TOTALS).
    said = page.inner_text("#rev-said")
    assert "3 added, 1 removed, 1 moved, 1 changed, 6 unchanged" in said, said
    assert "schedule rows 0 added, 0 removed, 1 changed" in said, said
    assert "2 measurement(s) carry over, 3 need re-measuring" in said, said

    # The tiles: one count per kind, plus the carried / to-re-measure ones.
    assert _tile_num(page, "rev-added") == "3"
    assert _tile_num(page, "rev-removed") == "1"
    assert _tile_num(page, "rev-changed") == "1"
    assert _tile_num(page, "rev-moved") == "1"
    assert _tile_num(page, "rev-marks") == "1"        # the REV CLOUD polyline
    assert page.locator("#rev-tiles .tile", has_text="Unchanged").locator(".num").inner_text().strip() == "6"
    assert page.locator("#rev-tiles .tile", has_text="To re-measure").locator(".num").inner_text().strip() == "3"

    # The new-revision legend, and the sheet picker: only the matched sheet
    # (E-101) is in it — Rev B's added sheet E-102 is listed in the
    # "New sheets" note below, not as a sheet to overlay.
    main = page.inner_text("#main")
    assert NEW_LEGEND in main, main
    assert page.locator("#rev-sheet option").count() == 1
    sheet_opt = page.inner_text("#rev-sheet")
    assert "E-101" in sheet_opt and "2 added, 1 removed, 1 changed, 1 moved, 1 marks" in sheet_opt
    assert "New sheets: E-102" in main
    kinds = page.inner_text("#rev-kinds")
    assert "Added (2)" in kinds and "Removed (1)" in kinds and "Changed (1)" in kinds
    assert "Moved (1)" in kinds and "Revision clouds (1)" in kinds

    # The overlay: the sheet picture with the svg drawn over it on this sheet (E-101).
    assert page.locator("#rev-stage img.rev-sheet").count() == 1
    page.wait_for_function("() => { const i = document.querySelector('#rev-stage img.rev-sheet');"
                           " return i && i.complete && i.naturalWidth > 0; }")
    assert page.locator("#rev-stage #rev-svg").count() == 1
    assert page.locator("#rev-stage #rev-svg rect").count() >= 5

    # The changes on this sheet: one row per change, tagged by kind.
    w.click("#rev-items summary", None, "open the changes on this sheet", "Revision report")
    rows = page.locator("#rev-items tbody tr")
    assert rows.count() >= 5
    assert f"Changes on this sheet ({rows.count()})" in page.inner_text("#rev-items summary")
    assert page.locator("#rev-items .rev-tag").count() == rows.count()
    assert {r.get_attribute("data-kind") for r in rows.all()} >= {"added", "removed", "changed", "moved", "marks"}
    items = page.inner_text("#rev-items")
    assert "FLOOR BOX" in items and "GFI" in items

    # The measurements flagged to re-measure, and the schedule change (D1 grew).
    flagged = page.locator("#rev-flagged tbody tr")
    assert flagged.count() == 3
    assert all("re-measure" in flagged.nth(i).inner_text() for i in range(3))
    assert "Schedule changes" in main
    assert "D1" in page.inner_text("#rev-schedules")

    # Flip to the old revision: the old legend, the button offering the new rev,
    # and the overlay still drawn (removed / changed / moved from Rev A's side).
    w.click("#rev-flip", None, "show Rev A (old)", "Revision report")
    page.wait_for_function("() => document.querySelector('#rev-flip').textContent.includes('Show Rev B (new)')")
    assert page.inner_text("#rev-flip").strip() == "Show Rev B (new)"
    old_main = page.inner_text("#main")
    assert OLD_LEGEND in old_main and NEW_LEGEND not in old_main
    assert page.locator("#rev-stage img.rev-sheet").count() == 1
    page.wait_for_function("() => { const i = document.querySelector('#rev-stage img.rev-sheet');"
                           " return i && i.complete && i.naturalWidth > 0; }")
    assert page.locator("#rev-stage #rev-svg rect").count() >= 3

    # Flip back: the new-revision legend and button are back.
    w.click("#rev-flip", None, "show Rev B (new)", "Revision report")
    page.wait_for_function("() => document.querySelector('#rev-flip').textContent.includes('Show Rev A (old)')")
    assert page.inner_text("#rev-flip").strip() == "Show Rev A (old)"
    assert NEW_LEGEND in page.inner_text("#main")

    w.reached("revision report overlay matches the known revision")
