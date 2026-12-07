"""Example pictures (2026-11-30, David): a picture for each price book material item and each trade choice.

Built-in drawings ship with the windows and doors trade (window styles, shutter types, doors); the company's own photo
replaces one. They show in the windows list (row thumbnail and hover pop-up) and on the customer's quote.
"""
import base64
from pathlib import Path

import pytest

from estimator.bids import service as bids
from estimator.context import RequestContext, personal_context
from estimator.errors import InvalidInput, NotFound, PermissionDenied
from estimator.estimating import quick, service
from estimator.modules.registry import ManifestError, ModuleRegistry, load_module
from estimator.pricing import pictures

CTX = personal_context()
REG = ModuleRegistry().load()
WD = REG.get("windows_doors")
PNG = b"\x89PNG\r\n\x1a\n" + b"\x00" * 64
PNG_URL = "data:image/png;base64," + base64.b64encode(PNG).decode()
CASEMENT = "choice:windows_doors/openings/style/casement"


def _ctx(role):
    return RequestContext(company_id=CTX.company_id, user_id="someone", role=role)


def test_the_trade_ships_a_drawing_for_every_style_and_shutter_type():
    q = WD.question("openings")
    style = next(c for c in q.columns if c.id == "style")
    assert all(ch.get("picture") for ch in style.choices) and len(style.choices) == 17      # + 8 shapes (2026-12-01)
    shutter = next(c for c in WD.question("shutters").columns if c.id == "type")
    assert all(ch.get("picture") for ch in shutter.choices)
    for ch in (*style.choices, *shutter.choices):
        assert (WD.folder / "pictures" / ch["picture"]).read_text(encoding="utf-8").startswith("<svg")
    assert "Casement: hinged on the side" in style.help                   # the pop-up text is built from each choice
    assert WD.price_pictures["wd_shutter_rolldown_sqft"] == "shutter_roll_down.svg"
    # 2026-11-30: interior shutters - every style drawn too
    inside = next(c for c in WD.question("interior_shutters").columns if c.id == "style")
    assert [ch["value"] for ch in inside.choices] == ["plantation", "traditional", "cafe", "tier_on_tier", "bifold",
                                                      "bypass", "specialty"]
    assert all((WD.folder / "pictures" / ch["picture"]).is_file() for ch in inside.choices)


def test_install_types_and_walls_explain_each_choice():
    """2026-11-30 (David): Type of install and Wall type - a hover line for every choice."""
    install, wall = WD.question("install"), WD.question("wall")
    assert [c["value"] for c in install.choices] == ["retrofit", "full_frame", "new"]
    assert [c["value"] for c in wall.choices] == ["wood_frame", "masonry_buck", "masonry_direct"]
    for q in (install, wall):
        assert all(c.get("help") for c in q.choices) and len(q.help.split("\n")) == 3
    assert "Full-frame replacement: the old window comes out" in install.help
    assert "Masonry (CBS) direct to block: a block-frame (flangeless) window" in wall.help


def test_masonry_new_work_warns_about_block_frame_windows(db):
    e = service.create_estimate(db, CTX, "block")
    out = quick.answer(db, CTX, e["id"], "windows_doors", {
        "install": "new", "wall": "masonry_direct",
        "openings": [{"width": 36, "height": 60, "glass": "impact"}]}, e["rev"], REG)
    rules = {ln["calc"]["rule"] for s in out["sections"] for ln in s["lines"]}
    assert "masonry_anchors" in rules and "masonry_buck" not in rules and "stucco_patch" not in rules
    assert any("anchor schedule" in w for w in out["warnings"])
    assert any("block-frame (flangeless)" in w for w in out["warnings"])


def _install_hours(db, install, wall):
    e = service.create_estimate(db, CTX, f"{install} {wall}")
    out = quick.answer(db, CTX, e["id"], "windows_doors", {
        "install": install, "wall": wall,
        "openings": [{"width": 53, "height": 63, "frame": "aluminum"}]}, e["rev"], REG)
    return next(float(ln["quantity"]) for s in out["sections"] for ln in s["lines"]
                if ln["calc"]["rule"] == "install")


def test_retrofit_labor_is_the_same_in_block_and_wood(db):
    """2026-11-30 (David, estimate #17): a retrofit sits inside the old frame, so masonry adds no install time;
    new and full-frame work in block still take longer (direct to block +35%)."""
    assert _install_hours(db, "retrofit", "masonry_direct") == _install_hours(db, "retrofit", "wood_frame")
    wood, block = _install_hours(db, "new", "wood_frame"), _install_hours(db, "new", "masonry_direct")
    assert abs(block - wood * 1.35) < 0.01


def test_impact_insulated_low_e_glass(db):
    """2026-11-30 (David): a third glass choice - impact laminated + insulated + Low-E. Its own price for vinyl and
    aluminum windows; it counts as impact everywhere else (doors, fiberglass, install time, permit warning)."""
    glass = next(c for c in WD.question("openings").columns if c.id == "glass")
    assert [c["value"] for c in glass.choices] == ["standard", "impact", "impact_lowe"]
    e = service.create_estimate(db, CTX, "impact low-e")
    out = quick.answer(db, CTX, e["id"], "windows_doors", {"permit": False, "openings": [
        {"location": "Office", "width": 53, "height": 63, "frame": "aluminum", "glass": "impact_lowe"},
        {"location": "Den", "width": 36, "height": 60, "frame": "fiberglass", "glass": "impact_lowe"},
        {"location": "Front", "width": 36, "height": 80, "style": "entry_door", "glass": "impact_lowe"}]}, e["rev"], REG)
    lines = {ln["calc"]["rule"]: ln for s in out["sections"] for ln in s["lines"]}
    assert lines["win_impact_lowe"]["price_key"] == "wd_win_impact_lowe_sqft"
    assert lines["win_impact_lowe"]["description"].startswith("Single hung impact window, insulated Low-E, Aluminum frame, 53 x 63 in")
    assert "win_fg_impact" in lines and "entry_impact" in lines and "win_alum_impact" not in lines
    assert any("product approvals" in w for w in out["warnings"])
    assert _install_hours(db, "retrofit", "wood_frame") * 1.25 == _install_hours_glass(db, "impact_lowe")


SHAPES = ("quarter_round", "half_round", "eyebrow", "arch_top", "circle", "octagon", "trapezoid", "triangle")


def test_specialty_shapes_are_styles_with_a_picture_help_and_their_own_price():
    """2026-12-01 (David: "the Dining Room upper is a quarter window with radius of 52 inches - how can we support these
    strange shape windows?")."""
    style = next(c for c in WD.question("openings").columns if c.id == "style")
    got = {c["value"]: c for c in style.choices}
    for s in SHAPES:
        c = got[s]
        assert c.get("help") and c.get("picture") == f"style_{s}.svg" and c.get("builtin_picture", True), s
        assert (WD.folder / "pictures" / f"style_{s}.svg").is_file(), s
        assert any(r.price_key == f"wd_shape_{s}_sqft" for r in WD.lines), s
    width = next(c for c in WD.question("openings").columns if c.id == "width")
    assert "quarter round: one straight side (the radius)" in width.help


def test_a_quarter_round_is_one_line_its_box_plus_the_shape_premium(db):
    """2026-12-01 (David: "the list shows two quarter round windows - that's a bug"): the shape premium is folded into
    the window's own line - one line per window - and keeps its own Price Book item (recorded in the line's calc)."""
    e = service.create_estimate(db, CTX, "quarter round")
    out = quick.answer(db, CTX, e["id"], "windows_doors", {"casing": True, "install": "retrofit", "openings": [
        {"location": "Dining Room upper", "width": 52, "height": 52, "frame": "aluminum", "style": "quarter_round",
         "qty": 2}]}, e["rev"], REG)
    rows = [ln for s in out["sections"] for ln in s["lines"] if ln["calc"].get("per_row") == "openings"]
    assert len(rows) == 1                                                      # one window, one line
    lines = {ln["calc"]["rule"]: ln for s in out["sections"] for ln in s["lines"]}
    assert "shape_quarter_round" not in lines
    box = 2 * 52 * 52 / 144                                                    # 2 windows, 37.56 sq ft
    win = lines["win_alum_std"]
    assert win["description"] == ("Quarter round window, aluminum, 52 x 52 in x 2 (Dining Room upper)"
                                  " — made to order, shape premium included")
    assert abs(float(win["quantity"]) - box) < 0.01
    assert win["price_key"] == "wd_win_alum_std_sqft"                         # the window's own item
    base = win["calc"]["base_unit_cost_cents"]
    (inc,) = win["calc"]["includes"]
    assert inc["rule"] == "shape_quarter_round" and inc["price_key"] == "wd_shape_quarter_round_sqft"
    assert int(win["unit_cost_cents"]) == base + inc["unit_cost_cents"]        # e.g. $19 + $25 = $44 per sq ft
    # the shape premium is a sample price until set, so the warning names it - by its Price Book description (U3)
    from estimator.pricing.price_book import get_price
    named = get_price(db, CTX.company_id, "wd_shape_quarter_round_sqft").description
    assert any(named in w and "wd_shape_quarter_round_sqft" not in w for w in out["warnings"])
    # casing follows the curve: 2 x 52 straight + a quarter of the 52 in circle = 185.7 in, not the box's 208 in
    assert abs(float(lines["casing"]["quantity"]) - 2 * 1.785 * 104 / 12) < 0.1
    assert any("made to order" in w for w in out["warnings"])
    # a plain window gets no premium and no shape warning
    e2 = service.create_estimate(db, CTX, "plain")
    out2 = quick.answer(db, CTX, e2["id"], "windows_doors", {"openings": [{"width": 52, "height": 52}]}, e2["rev"], REG)
    plain = [ln for s in out2["sections"] for ln in s["lines"] if ln["calc"].get("per_row") == "openings"]
    assert len(plain) == 1 and "includes" not in plain[0]["calc"] and "made to order" not in plain[0]["description"]
    assert not any("made to order" in w for w in out2["warnings"])


def test_a_shape_premium_on_a_bom_is_not_a_second_window(db):
    """The order list (BOM) has one row for the quarter round window, not a window row and a premium row."""
    from estimator.estimating import bom
    e = service.create_estimate(db, CTX, "bom shape")
    quick.answer(db, CTX, e["id"], "windows_doors", {"openings": [
        {"location": "Dining", "width": 52, "height": 52, "frame": "aluminum", "style": "quarter_round"},
        {"location": "Bed", "width": 36, "height": 60, "frame": "aluminum"}]}, e["rev"], REG)
    items = [i for s in bom.bom_for_estimate(db, CTX.company_id, e["id"]) for i in s["items"]]
    windows = [i for i in items if "#openings:" in i["item_key"]]
    assert [i["price_key"] for i in windows] == ["wd_win_alum_std_sqft", "wd_win_alum_std_sqft"]   # 2 windows, 2 rows
    assert not any(i["price_key"].startswith("wd_shape_") for i in items)
    assert windows[0]["description"].startswith("Quarter round window") and "made to order" in windows[0]["description"]


def test_wood_windows_and_doors_have_their_own_prices(db):
    """2026-12-01 (David: "I also want to support wood doors like French doors, but the frame does not support wood")."""
    e = service.create_estimate(db, CTX, "wood")
    out = quick.answer(db, CTX, e["id"], "windows_doors", {"openings": [
        {"location": "Living room", "width": 60, "height": 78, "qty": 2, "style": "french_door", "frame": "wood"},
        {"location": "Bedroom", "width": 72, "height": 78, "style": "french_door", "frame": "wood", "glass": "impact"},
        {"location": "Front", "width": 36, "height": 80, "style": "entry_door", "frame": "wood"},
        {"location": "Den", "width": 36, "height": 60, "frame": "wood", "glass": "impact_lowe"},
        {"location": "Patio", "width": 72, "height": 80, "style": "patio_slider", "frame": "wood"},
        {"location": "Hall", "width": 36, "height": 80, "style": "french_door", "frame": "vinyl"}]}, e["rev"], REG)
    by_row = {ln["calc"]["row"]: ln for s in out["sections"] for ln in s["lines"] if ln["calc"].get("per_row") == "openings"}
    assert (by_row[1]["price_key"], by_row[1]["quantity"]) == ("wd_french_wood_ea", "2")
    assert by_row[1]["description"].startswith("Wood French doors (pair), 60 x 78 in x 2 (Living room)")
    assert by_row[2]["price_key"] == "wd_french_wood_impact_ea"
    assert by_row[3]["price_key"] == "wd_entry_wood_ea"
    assert by_row[4]["price_key"] == "wd_win_wood_impact_sqft"          # impact Low-E in wood: the wood impact price
    assert by_row[5]["price_key"] == "wd_slider_wood_sqft"
    assert by_row[6]["price_key"] == "wd_french_std_ea"                 # vinyl doors keep the shared door price
    per_row = [ln for s in out["sections"] for ln in s["lines"] if ln["calc"].get("per_row") == "openings"]
    assert len(per_row) == 6                                            # exactly one line per row, nothing doubled


def test_door_rows_carry_the_order_details(db):
    """2026-12-01 (David: "there is no column for exterior door ... review the door entries for complete details to order
    the correct type"): exterior or interior, swing / handing and glass pattern are on the row and on the line, interior
    doors price as interior doors, steel doors price like the other non-wood doors, and missing details are flagged."""
    q = WD.question("openings")
    assert [c.id for c in q.columns][-3:] == ["placement", "swing", "lites"]
    assert [c["value"] for c in next(c for c in q.columns if c.id == "frame").choices][-1] == "steel"
    e = service.create_estimate(db, CTX, "doors")
    out = quick.answer(db, CTX, e["id"], "windows_doors", {"openings": [
        {"location": "Patio", "width": 60, "height": 80, "style": "french_door", "frame": "fiberglass",
         "swing": "left_out", "lites": "lite15"},
        {"location": "Bedroom", "width": 72, "height": 80, "style": "french_door", "frame": "steel", "glass": "impact",
         "swing": "right_out", "lites": "full"},
        {"location": "Den", "width": 64, "height": 80, "style": "french_door", "frame": "wood", "placement": "interior",
         "swing": "left_in", "lites": "lite15"},
        {"location": "Hall", "width": 32, "height": 80, "style": "entry_door", "placement": "interior"},
        {"location": "Kitchen", "width": 36, "height": 60}]}, e["rev"], REG)
    by_row = {ln["calc"]["row"]: ln for s in out["sections"] for ln in s["lines"] if ln["calc"].get("per_row") == "openings"}
    assert by_row[1]["price_key"] == "wd_french_std_ea"
    assert by_row[1]["description"] == "French doors (pair), Fiberglass frame, Left outswing, 15-lite, 60 x 80 in x 1 (Patio)"
    assert by_row[2]["price_key"] == "wd_french_impact_ea"                 # steel: the shared exterior door prices
    assert "Steel frame, Right outswing, Full lite" in by_row[2]["description"]
    assert by_row[3]["price_key"] == "wd_int_french_ea"                    # interior: not the $3,500 wood patio pair
    assert by_row[3]["description"].startswith("Interior French doors (pair), Wood, Left inswing, 15-lite, 64 x 80")
    assert by_row[4]["price_key"] == "wd_int_door_ea"
    assert by_row[4]["description"] == "Interior door, prehung, Vinyl, 32 x 80 in x 1 (Hall)"   # "—" details drop out
    assert by_row[5]["description"] == "Single hung window, vinyl, 36 x 60 in x 1 (Kitchen)"   # windows unchanged
    assert len(by_row) == 5
    # the Hall door has no swing or glass pattern yet: the order details are flagged
    assert any("Swing / handing" in w for w in out["warnings"])
    # a steel window doesn't price - say so
    e2 = service.create_estimate(db, CTX, "steel window")
    out2 = quick.answer(db, CTX, e2["id"], "windows_doors", {"openings": [
        {"width": 36, "height": 60, "frame": "steel"}]}, e2["rev"], REG)
    assert any("Steel is for doors" in w for w in out2["warnings"])
    # an interior door installs in half the time of the same exterior door
    def hours(placement):
        e3 = service.create_estimate(db, CTX, placement)
        o = quick.answer(db, CTX, e3["id"], "windows_doors", {"install": "retrofit", "wall": "wood_frame", "openings": [
            {"width": 60, "height": 80, "style": "french_door", "placement": placement}]}, e3["rev"], REG)
        return next(float(ln["quantity"]) for s in o["sections"] for ln in s["lines"] if ln["calc"]["rule"] == "install")
    assert abs(hours("interior") - hours("exterior") / 2) < 0.01


def test_swing_and_glass_pattern_choices_have_drawings():
    """2026-12-01 (David: "a thumb nail drawing to describe the swing, also glass pattern as well"): every swing / handing
    and glass pattern choice has a built-in drawing in pictures/ (and in the installer); "—" has none."""
    iss = (Path(__file__).resolve().parents[3] / "AI-Prowler-Setup.iss").read_text(encoding="utf-8", errors="replace")
    q = WD.question("openings")
    for cid in ("swing", "lites"):
        col = next(c for c in q.columns if c.id == cid)
        for ch in col.choices:
            if ch["value"] == "none":
                assert not ch.get("picture"), cid
                continue
            pic = ch.get("picture")
            assert pic and (WD.folder / "pictures" / pic).is_file(), (cid, ch["value"])
            assert f"windows_doors\\pictures\\{pic}" in iss, pic
    swing = next(c for c in q.columns if c.id == "swing")
    assert {c["value"]: c["label"] for c in swing.choices}["slide_left"] == "Moving panel left (XO)"   # X = the moving panel


def test_window_blinds_price_by_type_with_their_lift_and_drawing(db):
    """2026-12-01 (David: "the customer asked for windows and blinds added ... the user does not know how/where to add
    blinds"): a Window blinds and shades list in Windows and Doors - per sq ft by type (6 sq ft minimum each), cordless or
    motorized lifts per blind, install hours, and a drawing for each type."""
    q = WD.question("blinds")
    assert q.type == "list" and [c.id for c in q.columns] == ["location", "width", "height", "qty", "type", "mount", "lift"]
    types = next(c for c in q.columns if c.id == "type")
    for ch in types.choices:
        assert (WD.folder / "pictures" / ch["picture"]).is_file(), ch["value"]
    e = service.create_estimate(db, CTX, "blinds")
    out = quick.answer(db, CTX, e["id"], "windows_doors", {"blinds": [
        {"location": "Office", "width": 53, "height": 63, "type": "faux"},                       # cordless by default
        {"location": "Bath", "width": 24, "height": 24, "type": "mini", "lift": "corded"},        # 4 sq ft -> 6 minimum
        {"location": "Patio slider", "width": 72, "height": 80, "type": "vertical", "mount": "outside", "lift": "motorized",
         "qty": 2}]}, e["rev"], REG)
    by = {(ln["calc"]["rule"], ln["calc"].get("row")): ln for s in out["sections"] for ln in s["lines"]}
    office = by[("blind_faux", 1)]
    assert office["description"] == "Faux wood (2 in) blinds, Inside mount, Cordless, 53 x 63 in x 1 (Office)"
    assert abs(float(office["quantity"]) - 53 * 63 / 144) < 0.01 and office["price_key"] == "wd_blind_faux_sqft"
    assert ("blind_cordless", 1) in by and ("blind_cordless", 2) not in by
    assert float(by[("blind_mini", 2)]["quantity"]) == 6
    assert by[("blind_vertical", 3)]["description"].startswith("Vertical blinds, Outside mount, Motorized, 72 x 80 in x 2")
    assert by[("blind_motor", 3)]["quantity"] == "2"
    assert abs(float(by[("blind_install", None)]["quantity"]) - (0.5 + 0.4 + 2 * 0.75)) < 0.01
    # a blinds-only answer is enough to price the trade
    assert "blinds" in WD.required_any


def _install_hours_glass(db, glass):
    e = service.create_estimate(db, CTX, glass)
    out = quick.answer(db, CTX, e["id"], "windows_doors", {"install": "retrofit", "wall": "wood_frame",
        "openings": [{"width": 53, "height": 63, "frame": "aluminum", "glass": glass}]}, e["rev"], REG)
    return next(float(ln["quantity"]) for s in out["sections"] for ln in s["lines"] if ln["calc"]["rule"] == "install")


def test_an_interior_shutter_row_reads_like_the_order(db):
    e = service.create_estimate(db, CTX, "interior shutters")
    out = quick.answer(db, CTX, e["id"], "windows_doors", {"interior_shutters": [
        {"location": "Office", "width": 36, "height": 72, "tilt": "hidden"}]}, e["rev"], REG)
    descs = [ln["description"] for s in out["sections"] for ln in s["lines"]]
    assert "Plantation interior shutters, composite, 3 1/2 in louvers, Hidden tilt, 36 x 72 in x 1 (Office)" in descs
    assert "Hidden tilt upgrade x 1 (Office)" in descs and "Install interior shutters" in descs


def test_questions_carry_each_choices_picture(db):
    out = pictures.add_to_questions(db, CTX.company_id, WD, quick.questions("windows_doors", REG))
    cols = {c["id"]: c for c in next(q for q in out["questions"] if q["id"] == "openings")["columns"]}
    case = next(c for c in cols["style"]["choices"] if c["value"] == "casement")
    assert case["picture"]["source"] == "built-in" and case["picture"]["url"].startswith("/estimator-api/pictures?ref=")
    assert case["help"].startswith("hinged on the side") and cols["style"]["pictures"] is True
    assert cols["glass"]["pictures"] is False and "picture" not in cols["glass"]["choices"][0]


def test_your_photo_replaces_the_built_in_drawing_and_removing_it_brings_it_back(db):
    mime, data, src = pictures.get(db, CTX.company_id, CASEMENT)
    assert (mime, src) == ("image/svg+xml", "built-in") and data.startswith(b"<svg")
    out = pictures.save(db, CTX, CASEMENT, PNG_URL)
    assert out["picture"]["source"] == "yours" and "Casement" in out["message"]
    assert pictures.get(db, CTX.company_id, CASEMENT) == ("image/png", PNG, "yours")
    back = pictures.remove(db, CTX, CASEMENT)
    assert back["picture"]["source"] == "built-in" and "built-in drawing shows again" in back["message"]
    with pytest.raises(NotFound):
        pictures.remove(db, CTX, CASEMENT)


def test_every_price_book_item_takes_a_picture(db):  # labor too since 2026-12-04 (David)
    pictures.save(db, CTX, "price:wd_win_vinyl_impact_sqft", PNG_URL)
    rows = pictures.add_to_prices(db, CTX.company_id, [
        {"price_key": "wd_win_vinyl_impact_sqft", "kind": "material"},
        {"price_key": "wd_shutter_bahama_ea", "kind": "material"},
        {"price_key": "wd_crank_ea", "kind": "material"},
        {"price_key": "wd_labor_hr", "kind": "labor"}])
    assert rows[0]["picture"]["source"] == "yours"
    assert rows[1]["picture"]["source"] == "built-in"
    assert rows[2]["picture_ref"] == "price:wd_crank_ea" and "picture" not in rows[2]     # can take one, has none yet
    assert rows[3]["picture_ref"] == "price:wd_labor_hr" and "picture" not in rows[3]
    pictures.save(db, CTX, "price:wd_labor_hr", PNG_URL)
    rows = pictures.add_to_prices(db, CTX.company_id, [{"price_key": "wd_labor_hr", "kind": "labor"}])
    assert rows[0]["picture"]["source"] == "yours"
    # a labor line shows the company's own picture on the quote (not a built-in one: labor has none)
    from estimator.modules import get_registry
    mod = get_registry().get("windows_doors")
    assert pictures.line_ref(db, CTX.company_id, mod, {"kind": "labor", "price_key": "wd_labor_hr"}, {}) == "price:wd_labor_hr"
    assert pictures.line_ref(db, CTX.company_id, mod, {"kind": "labor", "price_key": "wd_other_hr"}, {}) is None


@pytest.mark.parametrize("ref, image, words", [
    ("choice:windows_doors/openings/style/bay", PNG_URL, "no choice 'bay'"),
    ("price:nope_nothing", PNG_URL, "no price book item"),
    ("../etc/passwd", PNG_URL, "isn't a picture reference"),
    (CASEMENT, "data:image/svg+xml;base64," + base64.b64encode(b"<svg/>").decode(), "JPEG, PNG or WebP"),
    (CASEMENT, "data:image/png;base64," + base64.b64encode(b"GIF89a....").decode(), "isn't the picture type"),
    (CASEMENT, "data:image/png;base64," + base64.b64encode(b"\x89PNG" + b"0" * 700_000).decode(), "too big"),
    (CASEMENT, "just text", "data URL"),
], ids=["no-choice", "no-price", "bad-ref", "svg", "wrong-type", "too-big", "not-data-url"])   # short ids: no base64 in names
def test_bad_pictures_are_refused(db, ref, image, words):
    with pytest.raises((InvalidInput, NotFound), match=words):
        pictures.save(db, CTX, ref, image)


def test_only_the_price_book_roles_add_pictures(db):
    with pytest.raises(PermissionDenied):
        pictures.save(db, _ctx("field"), CASEMENT, PNG_URL)
    assert pictures.get(db, CTX.company_id, CASEMENT)[2] == "built-in"      # anyone may look


def _quote(db):
    """A bid for an approved windows estimate: (snapshot, the quote's HTML)."""
    e = service.create_estimate(db, CTX, "pictures quote")
    e = quick.answer(db, CTX, e["id"], "windows_doors", {
        "openings": [{"location": "Kitchen", "width": 24, "height": 36, "style": "casement"},
                     {"location": "Back", "width": 72, "height": 80, "style": "patio_slider", "glass": "impact"}],
        "shutters": [{"width": 36, "height": 60, "type": "roll_down"}]}, e["rev"], REG)
    service.set_status(db, CTX, e["id"], e["rev"], "approved")
    out = bids.generate(db, CTX, e["id"], registry=REG)
    return bids._load(db, CTX, out["id"])["snapshot"], Path(out["html_path"]).read_text(encoding="utf-8")


def test_the_quote_shows_each_lines_picture(db):
    snap, html = _quote(db)
    by = {ln["description"]: ln.get("picture") for s in snap["sections"] for ln in s["lines"]}
    assert by["Casement window, vinyl, 24 x 36 in x 1 (Kitchen)"] == CASEMENT
    assert by["Casement crank hardware x 1 (Kitchen)"] == CASEMENT                   # the row's style
    assert by["Impact sliding patio door, Vinyl frame, 72 x 80 in x 1 (Back)"] == \
        "choice:windows_doors/openings/style/patio_slider"
    assert by["Roll-down shutter, 36 x 60 in x 1"] == "choice:windows_doors/shutters/type/roll_down"
    assert by["Install units"] is None and by["Building permit"] is None                # labor and fees: none
    assert set(snap["pictures"]) == {CASEMENT, "choice:windows_doors/openings/style/patio_slider",
                                     "choice:windows_doors/shutters/type/roll_down"}
    assert all(u.startswith("data:image/svg+xml;base64,") for u in snap["pictures"].values())
    assert html.count('<img class="pic" src="data:image/svg+xml;base64,') == 4
    assert "<script" not in html


def test_your_item_photo_wins_on_the_quote(db):
    pictures.save(db, CTX, "price:wd_win_vinyl_std_sqft", PNG_URL)
    snap, _ = _quote(db)
    line = next(ln for s in snap["sections"] for ln in s["lines"] if ln["description"].startswith("Casement window"))
    assert line["picture"] == "price:wd_win_vinyl_std_sqft" and snap["pictures"][line["picture"]] == PNG_URL


def test_a_manifest_picture_must_be_in_the_pictures_folder(tmp_path):
    d = tmp_path / "pt"
    d.mkdir()
    (d / "pricing_defaults.csv").write_text("price_key,description,kind,unit,cost\npt_ea,x,material,ea,1.00\n",
                                            encoding="utf-8")
    base = ("id: pt\nname: P\ncategory: construction\npath: quick_estimate\nquestions:\n"
            "  - {id: k, label: K, type: choice, choices: [{value: a, factor: '1', picture: %s}, {value: b, factor: '2'}]}\n"
            "lines:\n  - {id: x, description: d, kind: material, unit: ea, quantity: '1', price_key: pt_ea}\n")
    (d / "manifest.yaml").write_text(base % "a.svg", encoding="utf-8")
    with pytest.raises(ManifestError, match="isn't in the module's pictures folder"):
        load_module(d)
    (d / "manifest.yaml").write_text(base % "../a.svg", encoding="utf-8")
    with pytest.raises(ManifestError, match="must be a file name"):
        load_module(d)
    (d / "pictures").mkdir()
    (d / "pictures" / "a.svg").write_text("<svg/>", encoding="utf-8")
    (d / "manifest.yaml").write_text(base % "a.svg", encoding="utf-8")
    assert load_module(d).question("k").choices[0]["picture"] == "a.svg"
