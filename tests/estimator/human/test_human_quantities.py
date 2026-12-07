"""§8 step 8 — the Plan quantities page (#/quantities/<id>): the shared wall-and-room model of the Smith house
and one trade’s answers from it, checked against the hand take-off and against the API, the way a person would.

The Smith house (fixtures/smith_set_A.pdf, A-101 floor plan): 40 x 28 ft, five rooms, 1,048.25 sq ft net of walls
(fixtures/expected.json: rooms 5 / 1,048.25 sq ft; walls 28 faces / 500 ft). Two roundings sit between the hand
take-off and this page, so the walk checks the model against the hand take-off to its own rounding, and the screen
against the model exactly: the model rounds every room to one decimal (building/model.py _r, nd=1), so its floor
total is 1,048.0, not 1,048.25 (411.25 -> 411.2, 271.25 -> 271.2, 185.25 -> 185.2, 90.25 -> 90.2 twice: 0.25 sq ft
on 1,048, 0.02%); and the screen rounds every number to one decimal too (qtyNum in quantities.js), so
screen-to-API comparisons allow 0.05 per value and 0.3 for a sum of five rounded room values. The wall lengths
are face lengths, not centrelines (138 lf exterior / 80 lf interior against 136 / 78 by hand: each face line runs
half a wall past each end), which the tiles-vs-API checks lock in as they are; framing's wall_lf "from" says
"exterior + interior wall faces" (2026-12-06: it said "centerlines", which the value is not).
"""
import re

import pytest

from human import Walk

from estimator.context import personal_context
from estimator.estimating import service
from test_human_fixtures import FIX

CTX = personal_context()
READ = ("() => document.querySelector('#plan-say') && "
        "document.querySelector('#plan-say').innerText.startsWith('Read:')")
ROOMS = {"LIVING", "KITCHEN", "BED 1", "BED 2", "BATH"}
FLOOR_SQFT = 1048.25
_NUM = re.compile(r"-?[\d,]+(?:\.\d+)?")


@pytest.fixture
def smith(db):
    pytest.importorskip("shapely")
    est = service.create_estimate(db, CTX, "Smith residence")
    db.commit()
    return est["id"]


def _num(text):
    """The first number in a cell ("1,048.3", "9 ft", "136") as a float."""
    m = _NUM.search(text.replace("\u00a0", " "))
    assert m, f"no number in {text!r}"
    return float(m.group(0).replace(",", ""))


def _tiles(page):
    """The #qty-totals tiles as {label: value}. The labels are title-cased on screen (CSS capitalize),
    so they are lowered here."""
    out = {}
    for t in page.locator("#qty-totals .tile").all():
        out[t.locator(".lbl").inner_text().strip().lower()] = _num(t.locator(".num").inner_text())
    return out


def _room_rows(page):
    """The #qty-rooms table as {name: {sheet, floor, perimeter, height, wall, openings, base}}."""
    rows = {}
    for tr in page.locator("#qty-rooms tbody tr").all():
        cells = [c.strip() for c in tr.locator("td").all_inner_texts()]
        rows[cells[0]] = {"sheet": cells[1], "floor": _num(cells[2]), "perimeter": _num(cells[3]),
                          "height": _num(cells[4]), "wall": _num(cells[5]), "openings": _num(cells[6]),
                          "base": _num(cells[7])}
    return rows


def _api(page, est_id, query=""):
    """GET /estimates/<id>/quantities as the second witness (same call the page makes)."""
    origin = page.base.split("/estimator", 1)[0]
    r = page.request.get(f"{origin}/estimator-api/estimates/{est_id}/quantities{query}")
    assert r.ok, r.text()
    return r.json()


def test_human_plan_quantities_match_the_model(page, db, smith):
    w = Walk(page, "quantities", "Plan quantities", "feature", "match the model")
    w.goto(f"#/projects/{smith}", "#plan-file", "open the project")
    page.set_input_files("#plan-file", str(FIX / "smith_set_A.pdf"))
    w.clicks += 2                                                     # Choose file, pick it
    w.click("#plan-upload", "#plans tbody tr", "press 📖 Upload and read", "Project, upload plans")
    assert page.locator("#plan-confirm").count() == 0                 # a clean PDF: nothing to ask
    ps = int(page.locator("#plans tbody tr").first.locator("td").first.inner_text())
    w.click(f"#plans tbody tr[data-id='{ps}'] a[href='#/plan-sets/{ps}'], #plans a[href='#/plan-sets/{ps}']",
            "#plan-say", "open the plan set", "Project, plans")
    page.wait_for_function(READ, timeout=120000)                    # the page updates by itself while it reads
    page.wait_for_selector("#sheets tbody tr")

    w.goto(f"#/quantities/{smith}", "#qty-summary", "open 📐 Plan quantities")
    api = _api(page, smith)
    totals = api["model"]["totals"]
    # The summary on the screen is the API’s summary, word for word.
    assert page.inner_text("#qty-summary") == api["model"]["summary"]
    assert page.locator("#qty-empty").count() == 0                   # rooms were found, so no empty state

    # The API against the hand take-off, to the model’s own rounding (each room to one decimal: 1,048.0,
    # 0.25 sq ft under 1,048.25 - see the docstring). Five rooms, all on A-101.
    assert abs(totals["floor_sqft"] - FLOOR_SQFT) <= 0.5
    assert len(api["model"]["rooms"]) == 5
    assert {rm["name"] for rm in api["model"]["rooms"]} == ROOMS

    # The rooms table: the same five rooms, off the same sheet, with the API’s numbers on them.
    rooms = _room_rows(page)
    assert set(rooms) == ROOMS
    assert all(r["sheet"] == "A-101" for r in rooms.values())
    for rm in api["model"]["rooms"]:
        shown = rooms[rm["name"]]
        assert abs(shown["floor"] - rm["area_sqft"]) <= 0.05, rm["name"]
        assert abs(shown["wall"] - rm["wall_sqft"]) <= 0.05, rm["name"]
        assert abs(shown["height"] - rm["height_ft"]) <= 0.05, rm["name"]
    assert abs(sum(r["floor"] for r in rooms.values()) - FLOOR_SQFT) <= 0.3

    # The totals tiles agree with the rooms table and with the API.
    tiles = _tiles(page)
    assert set(tiles) == {"sq ft floor", "sq ft wall faces", "lf exterior wall", "lf interior wall",
                          "doors", "windows", "corners"}
    assert abs(tiles["sq ft floor"] - FLOOR_SQFT) <= 0.5          # the model’s rounding, as above
    assert abs(tiles["sq ft floor"] - totals["floor_sqft"]) <= 0.05
    assert abs(tiles["sq ft wall faces"] - totals["wall_face_sqft"]) <= 0.05
    assert abs(tiles["lf exterior wall"] - totals["exterior_wall_lf"]) <= 0.05
    assert abs(tiles["lf interior wall"] - totals["interior_wall_lf"]) <= 0.05
    assert tiles["doors"] == totals["doors"]
    assert tiles["windows"] == totals["windows"]
    assert tiles["corners"] == totals["corners"]
    assert abs(tiles["sq ft floor"] - sum(r["floor"] for r in rooms.values())) <= 0.3
    assert abs(tiles["sq ft wall faces"] - sum(r["wall"] for r in rooms.values())) <= 0.3

    # One trade’s card (flooring): its answers from the plans, each with a "from" source, matching the API.
    card = page.locator("#qty-trade-flooring")
    assert card.count() == 1
    assert "Flooring" in card.inner_text()
    flooring = api["trades"]["flooring"]
    assert abs(flooring["answers"]["area_sqft"] - FLOOR_SQFT) <= 0.5   # the model’s rounding, as above
    for q, want in flooring["answers"].items():
        row = card.locator(f"tr[data-q={q}]")
        assert row.count() == 1, q
        cells = row.locator("td").all_inner_texts()
        assert abs(_num(cells[1]) - want) <= 0.05, q
        assert flooring["from"].get(q), f"{q} has no from source"
        assert flooring["from"][q] in cells[2], q
    # Framing's wall_lf is the same face lengths, and its "from" says so (2026-12-06).
    framing = api["trades"]["framing"]
    fcard = page.locator("#qty-trade-framing")
    assert fcard.count() == 1
    frow = fcard.locator("tr[data-q=wall_lf]")
    assert frow.count() == 1
    assert framing["from"]["wall_lf"] == "exterior + interior wall faces"
    fcells = frow.locator("td").all_inner_texts()
    assert abs(_num(fcells[1]) - framing["answers"]["wall_lf"]) <= 0.05
    assert "exterior + interior wall faces" in fcells[2]

    # The ceiling-height setting, the way a person changes it: 9 ft, work it out again.
    wall_before = tiles["sq ft wall faces"]
    w.type("#qty-height", "9")
    w.click("#qty-apply", None, "press Work it out again", "Plan quantities, ceiling height")
    page.wait_for_function("() => location.hash.includes('height=9')", timeout=20000)
    page.wait_for_function("() => [...document.querySelectorAll('#qty-rooms tbody tr td:nth-child(5)')]"
                            ".length === 5 && [...document.querySelectorAll('#qty-rooms tbody tr "
                            "td:nth-child(5)')].every(td => td.innerText.trim().startsWith('9 ft'))",
                            timeout=20000)
    assert "height=9" in page.url                                  # the URL carries the new height
    assert page.input_value("#qty-height") == "9"
    assert page.locator("#qty-rooms tbody tr td:nth-child(5) span").first.get_attribute("title") == "given"
    assert all(r["height"] == 9 for r in _room_rows(page).values())
    assert "5 room(s), 1048 sq ft" in page.inner_text("#qty-summary")      # the floor didn’t move
    tiles9 = _tiles(page)
    assert abs(tiles9["sq ft floor"] - FLOOR_SQFT) <= 0.5
    assert tiles9["sq ft wall faces"] > wall_before                 # taller rooms, more wall face
    api9 = _api(page, smith, "?height=9")
    assert all(rm["height_ft"] == 9 for rm in api9["model"]["rooms"])
    assert abs(tiles9["sq ft wall faces"] - api9["model"]["totals"]["wall_face_sqft"]) <= 0.05
    w.reached("plan quantities match the model")
