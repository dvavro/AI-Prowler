"""List questions (2026-11-29, David): a table answer - one row per item - for windows and doors and shutters.

Rows become per-row priced lines (rule "per_row"), the list's totals feed the trade's other lines (install hours,
casing, sealant), blank rows are skipped, bad rows say which row and column, and a price book pick on one row's line
survives a re-price on that row only.
"""
from decimal import Decimal

import pytest

from estimator.context import personal_context
from estimator.design import trade_answers
from estimator.director.engine import _nonzero
from estimator.errors import InvalidInput
from estimator.estimating import assemblies, quick, service
from estimator.modules.registry import ManifestError, ModuleRegistry, load_module

CTX = personal_context()
REG = ModuleRegistry().load()
WD = REG.get("windows_doors")


def _rev(db, eid):
    return service.get_estimate(db, CTX, eid)["rev"]


def _price(db, answers):
    e = service.create_estimate(db, CTX, "list test")
    return e["id"], quick.answer(db, CTX, e["id"], "windows_doors", answers, e["rev"], REG)


def _lines(out):
    return [ln for s in out["sections"] for ln in s["lines"]]


def test_the_bill_of_materials_lists_each_window_row_on_its_own(db):
    """2026-12-01 (David, estimate #17): two aluminum window sizes showed as one BOM row (the first one's name, both
    areas added). Each list row is its own item to order; non-list lines still add up by price."""
    from estimator.estimating import bom
    eid, out = _price(db, {"casing": True, "openings": [
        {"location": "Office", "width": 53, "height": 63, "frame": "aluminum"},
        {"location": "Pool Room", "width": 53, "height": 73, "frame": "aluminum"}]})
    items = bom.bom_for_section(db, CTX.company_id, out["sections"][0]["id"])
    wins = [i for i in items if i["price_key"] == "wd_win_alum_std_sqft"]
    assert [w["description"].split("(")[-1] for w in wins] == ["Office)", "Pool Room)"]
    assert [w["order_quantity"] for w in wins] == ["23.19", "26.87"]
    assert len({w["item_key"] for w in wins}) == 2
    assert sum(1 for i in items if i["price_key"] == "wd_sealant_ea") == 1
    # ticking one window as ordered leaves the other alone, and survives a re-price
    sid = out["sections"][0]["id"]
    bom.set_ordered(db, CTX, eid, sid, wins[1]["item_key"], True)
    quick.answer(db, CTX, eid, "windows_doors", {"casing": True, "openings": [
        {"location": "Office", "width": 53, "height": 63, "frame": "aluminum"},
        {"location": "Pool Room", "width": 53, "height": 73, "frame": "aluminum"}]}, _rev(db, eid), REG)
    again = [i for i in bom.bom_for_section(db, CTX.company_id, sid) if i["price_key"] == "wd_win_alum_std_sqft"]
    assert [w["ordered"] for w in again] == [False, True]


def test_the_list_question_shows_its_columns_and_choices():
    qs = {q["id"]: q for q in quick.questions("windows_doors", REG)["questions"]}
    o = qs["openings"]
    assert o["type"] == "list" and o["default"] == []
    cols = {c["id"]: c for c in o["columns"]}
    assert list(cols) == ["location", "width", "height", "qty", "style", "glass", "frame",
                          "placement", "swing", "lites"]                         # door order details (2026-12-01)
    assert {c["value"] for c in cols["style"]["choices"]} == {"single_hung", "double_hung", "slider", "casement", "awning",
                                                              "picture", "entry_door", "french_door", "patio_slider",
                                                              # specialty shapes (2026-12-01)
                                                              "quarter_round", "half_round", "eyebrow", "arch_top",
                                                              "circle", "octagon", "trapezoid", "triangle"}
    assert [c["value"] for c in cols["glass"]["choices"]] == ["standard", "impact", "impact_lowe"]
    assert [c["value"] for c in cols["frame"]["choices"]] == ["vinyl", "aluminum", "fiberglass", "wood", "steel"]   # + wood, steel 12-01
    assert cols["width"]["unit"] == "in" and cols["qty"]["default"] == 1
    sh = {c["id"]: c for c in qs["shutters"]["columns"]}
    assert {c["value"] for c in sh["type"]["choices"]} == {"bahama", "colonial", "accordion", "roll_down", "storm_panel"}


def test_each_row_is_its_own_line_with_its_size_and_location(db):
    _, out = _price(db, {"openings": [
        {"location": "Master bedroom", "width": 36, "height": 60, "qty": 2, "glass": "impact"},
        {"width": "24", "height": "36", "style": "awning", "frame": "fiberglass"}]})
    by = {(ln["calc"]["rule"], ln["calc"].get("row")): ln for ln in _lines(out)}
    one = by[("win_vinyl_impact", 1)]
    assert one["description"] == "Single hung impact window, vinyl, 36 x 60 in x 2 (Master bedroom)"
    assert Decimal(one["quantity"]) == 30 and one["unit"] == "sqft" and one["calc"]["per_row"] == "openings"
    two = by[("win_fg_std", 2)]
    assert two["description"] == "Awning window, fiberglass, 24 x 36 in x 1"       # no location: no "( )"
    assert Decimal(two["quantity"]) == 6
    assert ("win_crank", 2) in by and ("win_crank", 1) not in by
    # the list's totals feed the trade's own lines: 3 openings of sealant, install 2x1.5x1.25 + 1.75 = 5.5 hr
    assert Decimal(by[("sealant", None)]["quantity"]) == 3
    assert Decimal(by[("install", None)]["quantity"]) == Decimal("5.5")
    assert out["sections"][0]["answers"]["openings"][1] == {"location": "", "width": 24, "height": 36, "qty": 1,
                                                           "style": "awning", "glass": "standard", "frame": "fiberglass",
                                                           "placement": "exterior", "swing": "none", "lites": "none"}


def test_small_windows_price_at_least_4_sq_ft(db):
    _, out = _price(db, {"openings": [{"width": 12, "height": 12}]})
    line = next(ln for ln in _lines(out) if ln["calc"]["rule"] == "win_vinyl_std")
    assert Decimal(line["quantity"]) == 4


def test_blank_rows_are_skipped():
    stored, variables = quick.resolve_answers(WD, {"openings": [{}, {"location": " ", "width": ""}]})
    assert stored["openings"] == [] and variables["opening_count"] == 0
    assert not any(_nonzero(stored.get(q)) for q in ("openings", "shutters"))     # nothing to price yet
    stored, variables = quick.resolve_answers(WD, {"openings": [{}, {"width": 30, "height": 30}]})
    assert len(stored["openings"]) == 1 and variables["opening_count"] == 1


@pytest.mark.parametrize("row, words", [
    ({"width": 36}, "row 1: please fill in Height"),
    ({"width": 36, "height": 48, "style": "bay"}, "row 1: 'Style' must be one of"),
    ({"width": 2, "height": 48}, "row 1: 'Width' must be at least 6"),
    ({"width": 36, "height": 48, "qty": 1.5}, "row 1: 'Qty' must be a whole number"),
    ({"width": 36, "height": 48, "color": "white"}, "row 1: unknown columns ['color']"),
])
def test_a_bad_row_says_which_row_and_column(row, words):
    with pytest.raises(InvalidInput) as exc:
        quick.resolve_answers(WD, {"openings": [row]})
    assert words in exc.value.message and exc.value.details["field"] == "openings"


def test_a_list_must_be_rows():
    with pytest.raises(InvalidInput, match="must be a list of rows"):
        quick.resolve_answers(WD, {"openings": "three windows"})
    with pytest.raises(InvalidInput, match="row 1 must be an object"):
        quick.resolve_answers(WD, {"openings": [5]})
    stored, _ = quick.resolve_answers(WD, {"openings": '[{"width": 30, "height": 30}]'})    # JSON text works too
    assert stored["openings"][0]["width"] == 30


def test_the_director_counts_a_list_with_rows_as_answered():
    assert _nonzero([{"width": 30}]) is True
    assert _nonzero([]) is False


def test_old_count_answers_still_price(db):
    _, out = _price(db, {"windows_small": 2})
    assert {ln["calc"]["rule"] for ln in _lines(out)} >= {"vinyl_small", "install", "sealant"}


def test_impact_without_a_permit_warns(db):
    _, out = _price(db, {"openings": [{"width": 36, "height": 48, "glass": "impact"}], "permit": False})
    assert any("Impact (hurricane)" in w for w in out["warnings"])
    _, out = _price(db, {"shutters": [{"width": 36, "height": 48}], "permit": False})
    assert any("shutters usually need a permit" in w for w in out["warnings"])


def test_a_price_book_pick_stays_on_its_own_row(db):
    eid, out = _price(db, {"openings": [{"location": "A", "width": 36, "height": 48},
                                        {"location": "B", "width": 36, "height": 48}]})
    row2 = next(ln for ln in _lines(out) if ln["calc"]["rule"] == "win_vinyl_std" and ln["calc"]["row"] == 2)
    assemblies.update_line_item(db, CTX, eid, _rev(db, eid), row2["id"], price_key="wd_win_fg_std_sqft",
                                description="Fiberglass upgrade", reason="customer asked", confirm=True)
    again = quick.answer(db, CTX, eid, "windows_doors",
                         {"openings": [{"location": "A", "width": 36, "height": 48},
                                       {"location": "B", "width": 36, "height": 60}]}, _rev(db, eid), REG)
    rows = {ln["calc"]["row"]: ln for ln in _lines(again) if ln["calc"]["rule"] == "win_vinyl_std"}
    assert rows[1]["price_key"] == "wd_win_vinyl_std_sqft"
    assert rows[2]["price_key"] == "wd_win_fg_std_sqft" and rows[2]["description"] == "Fiberglass upgrade"
    assert Decimal(rows[2]["quantity"]) == 15                                        # the new size still counts
    assert any("kept the price book item you picked on 1 line(s)" in w for w in again["warnings"])


def test_ai_design_answers_take_list_rows_and_drop_bad_ones():
    out, dropped = trade_answers.clean(WD, {"openings": [{"width": 36, "height": 48, "style": "casement"}]}, True)
    assert out["openings"][0]["style"] == "casement"
    out, dropped = trade_answers.clean(WD, {"openings": [{"width": 36}]}, True)
    assert "openings" not in out and "please fill in Height" in dropped[0]
    assert "openings" in trade_answers.questions_text(REG, ["windows_doors"], True)
    assert trade_answers.parse({"windows_doors": {"openings": [{"width": 1}]}})["windows_doors"]["openings"]


# ---------------------------------------------------------------- manifest checks

BASE = """id: lt
name: List test
category: construction
path: quick_estimate
questions:
  - id: items
    label: Items
    type: list
    columns:
      - {id: size, label: Size, type: number}
      - id: kind
        label: Kind
        type: choice
        choices:
          - {value: a, label: A, factor: "1", vars: {mult: 2}}
          - {value: b, label: B, factor: "2"}
    totals: {item_size: "size * mult"}
lines:
  - %s
"""
PRICES = "price_key,description,kind,unit,cost\nlt_ea,x,material,ea,1.00\n"


def _load(tmp_path, line, base=BASE):
    d = tmp_path / "lt"
    d.mkdir(exist_ok=True)
    (d / "manifest.yaml").write_text(base % line, encoding="utf-8")
    (d / "pricing_defaults.csv").write_text(PRICES, encoding="utf-8")
    return load_module(d)


def test_a_good_list_manifest_loads_and_choices_get_every_var(tmp_path):
    mod = _load(tmp_path, '{id: per, per_row: items, description: "Item {size} {kind}", kind: material, unit: ea,'
                          ' quantity: "size * mult", price_key: lt_ea}')
    q = mod.question("items")
    assert q.columns[1].choices[1]["vars"] == {"mult": Decimal(0)}            # b gets mult 0
    _, v = quick.resolve_answers(mod, {"items": [{"size": 3, "kind": "a"}, {"size": 5, "kind": "b"}]})
    assert v["item_size"] == 6 and [p["description"] for p in quick.build_lines(mod, v)] == ["Item 3 A"]


@pytest.mark.parametrize("line, words", [
    ('{id: x, description: d, kind: material, unit: ea, quantity: "size", price_key: lt_ea}', "unknown variables"),
    ('{id: x, per_row: nope, description: d, kind: material, unit: ea, quantity: "1", price_key: lt_ea}',
     "is not a list question"),
    ('{id: x, per_row: items, description: "{colour}", kind: material, unit: ea, quantity: "1", price_key: lt_ea}',
     "not a column"),
    ('{id: x, description: "{size}", kind: material, unit: ea, quantity: "item_size", price_key: lt_ea}',
     "only a per_row line"),
    ('{id: x, merge_into_row: true, description: d, kind: material, unit: ea, quantity: "1", price_key: lt_ea}',
     "merge_into_row needs per_row"),
    ('{id: x, per_row: items, merge_text: "extra", description: d, kind: material, unit: ea, quantity: "1",'
     ' price_key: lt_ea}', "merge_text goes with merge_into_row"),
    ('{id: x, per_row: items, merge_into_row: true, merge_text: "{colour}", description: d, kind: material, unit: ea,'
     ' quantity: "1", price_key: lt_ea}', "merge_text names"),
])
def test_bad_list_lines_are_refused(tmp_path, line, words):
    with pytest.raises(ManifestError, match=words):
        _load(tmp_path, line)


def test_a_merge_into_row_line_joins_its_rows_line(tmp_path):
    """2026-12-01 (David): an add-on (a window's shape premium) joins its row's line - one line per row - and only on
    the rows where it applies; a row with no main line keeps the add-on as its own line."""
    mod = _load(tmp_path, '{id: main, per_row: items, description: "Item {size}", kind: material, unit: ea,'
                          ' quantity: "size", price_key: lt_ea, when: "size < 9"}\n'
                          '  - {id: extra, per_row: items, merge_into_row: true, merge_text: "with {kind} extra",'
                          ' description: "Extra {size}", kind: material, unit: ea, quantity: "size", price_key: lt_ea,'
                          ' when: "mult == 2"}')
    _, v = quick.resolve_answers(mod, {"items": [{"size": 3, "kind": "a"}, {"size": 5, "kind": "b"},
                                                 {"size": 9, "kind": "a"}]})
    planned = quick.build_lines(mod, v)
    assert [p["description"] for p in planned] == ["Item 3 — with A extra", "Item 5", "Extra 9"]
    assert [a["key"] for a in planned[0]["addons"]] == ["extra#1"] and "addons" not in planned[1]


def test_a_list_can_not_be_a_formula_variable_or_a_scenario(tmp_path):
    with pytest.raises(ManifestError, match="unknown variables"):
        _load(tmp_path, '{id: x, description: d, kind: material, unit: ea, quantity: "items", price_key: lt_ea}')
    base = BASE.replace("lines:", "scenarios:\n  - {id: g, answers: {items: []}}\n  - {id: h, answers: {items: []}}\nlines:")
    with pytest.raises(ManifestError, match="scenarios can't set it"):
        _load(tmp_path, '{id: x, description: d, kind: material, unit: ea, quantity: "1", price_key: lt_ea}', base)


def test_vars_are_only_for_list_columns(tmp_path):
    base = BASE.replace("questions:", "questions:\n  - {id: c, label: C, type: choice, choices: [{value: a, factor: '1',"
                                      " vars: {m: 1}}, {value: b, factor: '2'}]}")
    with pytest.raises(ManifestError, match="vars are for list columns"):
        _load(tmp_path, '{id: x, description: d, kind: material, unit: ea, quantity: "1", price_key: lt_ea}', base)
