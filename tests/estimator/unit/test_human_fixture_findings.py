"""The human-style fixtures' findings F1-F6 (spec §12, fixed 2026-12-04), each kept from coming back.

F1 a roof plan's outline is the whole roof; F2 driveways, concrete and the house footprint on a site plan are areas;
F3 anchor bolts and F4 bathtubs are known legend items; F5 common takeoff names find their trade question;
F6 a page-less group row with a small count is a group row. The fixture plan sets check the same end to end
(tests/estimator/human/test_human_fixtures.py).
"""
from __future__ import annotations

from decimal import Decimal

import pytest

from estimator.building import site as bsite
from estimator.plan_engine import legends, roof, site, symbol_library
from estimator.takeoff import takeoff_import as ti


# ---------------------------------------------------------------- F1 roof plans

def _hip_roof(w=44.0, d=32.0):
    """A hip roof's plan, in feet: the eaves rectangle, the ridge and the four hips."""
    r = d / 2
    eaves = [((0, 0), (w, 0)), ((w, 0), (w, d)), ((w, d), (0, d)), ((0, d), (0, 0))]
    ridge = [((r, r), (w - r, r))]
    hips = [((0, 0), (r, r)), ((0, d), (r, r)), ((w, 0), (w - r, r)), ((w, d), (w - r, r))]
    return eaves + ridge + hips


def test_f1_a_hip_roof_reads_as_its_whole_outline():
    pytest.importorskip("shapely")
    got = roof.outlines(_hip_roof(), min_area=40, max_area=1e9)
    assert len(got) == 1
    shell, facets = got[0]
    assert shell.area == pytest.approx(44 * 32)                 # not one facet (448 sq ft)
    assert facets == 4


def test_f1_the_same_roof_without_its_hips_is_the_same_area():
    pytest.importorskip("shapely")
    got = roof.outlines(_hip_roof()[:4], min_area=40, max_area=1e9)
    assert [round(s.area) for s, _ in got] == [1408]


@pytest.mark.parametrize("label, discipline, want", [
    ("ROOF PLAN", "architectural", True), ("MAIN", "roof", True), (None, "roof", True),
    ("ROOF FRAMING PLAN", "structural", False), ("ROOF FRAMING PLAN", "roof", False),
    ("FIRST FLOOR PLAN", "architectural", False), ("EXTERIOR ELEVATIONS", "roof", False)])
def test_f1_which_views_are_roof_plans(label, discipline, want):
    assert roof.is_roof_view(label, discipline) is want


# ---------------------------------------------------------------- F2 site plan areas

@pytest.mark.parametrize("note, kind", [
    ("DRIVEWAY", "concrete"), ("CONCRETE DRIVEWAY", "concrete"), ("4\" CONC. SIDEWALK", "concrete"),
    ("ASPHALT DRIVE", "asphalt"), ("BLACKTOP", "asphalt"), ("HOUSE", "building"), ("RESIDENCE", "building"),
    ("PAVER DRIVEWAY", "pavers"), ("GRAVEL DRIVEWAY", "rock"), ("SOD", "sod"),
    ("25' BUILDING SETBACK", None), ("CONC. CURB", None), ("EDGE OF DRIVEWAY", None), ("PROPERTY LINE", None)])
def test_f2_site_plan_notes(note, kind):
    assert site.zone_kind(note) == kind


def _site(zones):
    return {"zone_sqft": {k: sum(a for kk, a in zones if kk == k) for k in site.ZONE_KINDS}, "plants": {},
            "rock_depth_in": None, "bed_perimeter_lf": 0}


def test_f2_asphalt_trade_gets_the_paved_area():
    ans, src, notes = bsite.asphalt_answers(_site([("asphalt", 600.0), ("concrete", 120.0)]))
    assert ans == {"area_sqft": 600.0}
    assert any("Concrete trade" in n for n in notes)


def test_f2_hard_surfaces_are_not_landscape_zones():
    ans, _, notes = bsite.landscaping_answers(_site([("concrete", 600.0), ("building", 1120.0)]))
    assert ans == {}
    assert any("no landscape zones found" in n for n in notes)


# ---------------------------------------------------------------- F3, F4 legend items

def test_f3_anchor_bolts_are_known():
    assert legends.item_type("ANCHOR BOLT")[0] == "anchor_bolt"
    assert symbol_library.by_alias("AB")["item_type"] == "anchor_bolt"


def test_f4_bathtubs_are_known():
    assert legends.item_type("BATHTUB") == ("tub", "plumbing")
    assert symbol_library.feeds_of("tub") == [("plumbing", "showers")]


# ---------------------------------------------------------------- F5 common names

@pytest.fixture(scope="module")
def reg():
    from estimator.modules import get_registry
    return get_registry()


@pytest.mark.parametrize("name, unit, want", [
    ("Duplex Receptacles", "ea", "electrical.outlets"), ("GFCI Receptacles", "ea", "electrical.gfci"),
    ("Floor Area", "sqft", "flooring.area_sqft"), ("Exterior Wall", "lf", "framing.wall_lf"),
    ("Interior Wall", "lf", "framing.wall_lf"), ("Toilets", "ea", "plumbing.toilets"),
    ("Water Closets", "ea", "plumbing.toilets"), ("Bathroom Sinks", "ea", "plumbing.sinks"),
    ("Lavatories", "ea", "plumbing.sinks"), ("Kitchen Sinks", "ea", "plumbing.kitchen_sinks"),
    ("Hose Bibs", "ea", "plumbing.hose_bibs"), ("Bathtub", "ea", "plumbing.showers"),
    ("Supply Registers", "ea", "hvac.registers"), ("Return Grilles", "ea", "hvac.returns"),
    ("Return Registers", "ea", "hvac.returns"), ("Data Outlets", "ea", "electrical.low_voltage"),
    ("3-Way Switches", "ea", "electrical.switches_3way"), ("Baseboard", "lf", "flooring.baseboard_lf")])
def test_f5_common_names_find_their_question(reg, name, unit, want):
    g = ti.guess(name, unit, reg)
    assert g and f"{g['module_id']}.{g['feeds']}" == want, (name, g)


def test_f5_a_common_name_in_the_wrong_unit_is_not_forced(reg):
    assert ti.guess("Exterior Wall", "sqft", reg) is None or ti.guess("Exterior Wall", "sqft", reg)["feeds"] != "wall_lf"


# ---------------------------------------------------------------- F6 small group rows

def _row(name, qty, page):
    return {"name": name, "qty": Decimal(qty), "unit": "ea", "page": page, "kind": "count"}


def test_f6_a_pageless_group_row_with_a_small_count_is_dropped():
    items = [_row("Plumbing", 7, ""), _row("Toilets", 1, "P-101"), _row("Bathroom Sinks", 2, "P-101"),
             _row("Kitchen Sinks", 1, "P-101"), _row("Hose Bibs", 2, "P-101"), _row("Water Heater", 1, "P-101")]
    keep, dropped = ti._drop_group_rows(items)
    assert [d["name"] for d in dropped] == ["Plumbing"]
    assert [k["name"] for k in keep] == ["Toilets", "Bathroom Sinks", "Kitchen Sinks", "Hose Bibs", "Water Heater"]


def test_f6_small_rows_on_a_page_are_still_left_alone():
    items = [_row("Outlets", 2, "E-101"), _row("Outlets", 1, "E-101"), _row("Outlets", 1, "E-101")]
    keep, dropped = ti._drop_group_rows(items)
    assert not dropped and len(keep) == 3
