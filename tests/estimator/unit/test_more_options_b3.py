"""B3 (approved by David 2026-12-04): long quick-estimate forms show the questions most jobs need; the rest sit under
collapsed groups (`more: true` = "More options", or `more: "<group name>"`), and Flooring's coating questions show only
for a coating (`show_if`). These checks hold the approved layout so it can't drift back."""
import pytest

from estimator.modules import get_registry
from estimator.modules.registry import ManifestError, load_module

# questions in view (not folded, not show_if) of all plain (non-list) questions, per module, as approved
# 2026-12-16: + the Equipment question (in view; flooring's and masonry's only for a coating / high walls)
# and Equipment days (More options) on 13 trades
IN_VIEW = {
    "asphalt": (8, 11), "car_detailing": (5, 14), "carpet_cleaning": (10, 10), "concrete": (9, 21), "demolition": (12, 15),
    "drywall": (8, 11), "electrical": (15, 72), "excavation": (9, 12), "fencing": (7, 11), "flooring": (5, 17),
    "framing": (7, 12), "garage_doors": (7, 15), "generic_service": (5, 5), "hvac": (6, 15), "house_cleaning": (7, 17),
    "insulation": (9, 11), "junk_removal": (5, 14), "landscaping": (10, 18), "landscaping_maintenance": (7, 19),
    "masonry": (7, 10), "painting": (9, 12), "pest_control": (11, 11), "plumbing": (7, 15), "pool_service": (6, 13),
    "pressure_washing": (7, 15), "roofing": (9, 14), "siding": (8, 15), "steel": (10, 12), "window_cleaning": (6, 6),
    "windows_doors": (11, 13),
}


@pytest.mark.parametrize("module_id", sorted(IN_VIEW))
def test_questions_in_view(module_id):
    m = get_registry().get(module_id)
    plain = [q for q in m.questions if q.type != "list"]
    shown = [q for q in plain if not q.more and not q.show_if]
    assert (len(shown), len(plain)) == IN_VIEW[module_id]
    assert all(q.required for q in m.questions if q.required) and not any(q.required and (q.more or q.show_if)
                                                                          for q in m.questions)


def test_every_trade_folds_permit_inspections_and_survey():
    for m in get_registry().list():
        if m.category != "construction":
            continue
        for q in m.questions:
            if q.id in ("permit", "inspections", "survey"):
                assert q.more, f"{m.id} {q.id}"


def test_named_groups():
    reg = get_registry()
    elec = {q.id: q.more for q in reg.get("electrical").questions}
    wiring = [k for k, v in elec.items() if v == "Wiring takeoff (from plans)"]
    assert len(wiring) == 32 and "wire_12_2_ft" in wiring and "conduit_bodies" in wiring
    assert elec["usb_outlets"] is True and elec["outlets"] is False
    cleaning = {q.id: q.more for q in reg.get("house_cleaning").questions}
    assert sum(1 for v in cleaning.values() if v == "Add-ons") == 10
    d = reg.get("electrical").questions[[q.id for q in reg.get("electrical").questions].index("wire_12_2_ft")].as_dict()
    assert d["more"] == "Wiring takeoff (from plans)"


def test_flooring_coating_questions_show_only_for_a_coating():
    qs = {q.id: q for q in get_registry().get("flooring").questions}
    for qid in ("coat_prep", "coat_chips", "coat_topcoat", "coat_crack_lf", "coat_stem_lf"):
        assert dict(qs[qid].show_if) == {"material": ("coating_epoxy", "coating_poly")}
        assert qs[qid].as_dict()["show_if"] == {"material": ["coating_epoxy", "coating_poly"]}


def _module(tmp_path, extra):
    d = tmp_path / "m"
    d.mkdir()
    (d / "pricing_defaults.csv").write_text("price_key,description,kind,unit,cost\nm_ea,x,material,ea,1.00\n",
                                            encoding="utf-8")
    (d / "manifest.yaml").write_text(
        "id: m\nname: M\ncategory: construction\npath: quick_estimate\nquestions:\n"
        "  - {id: kind, label: K, type: choice, choices: [{value: a, factor: '1'}, {value: b, factor: '2'}]}\n"
        f"  - {{id: n, label: N, type: number, default: 0, {extra}}}\n"
        "lines:\n  - {id: x, description: d, kind: material, unit: ea, quantity: 'n', price_key: m_ea}\n", encoding="utf-8")
    return d


@pytest.mark.parametrize("extra, words", [
    ("show_if: {nope: [a]}", "isn't a choice question"),
    ("show_if: {kind: [c]}", "aren't choices"),
    ("show_if: {kind: a}", "show_if is"),
    ("more: 3", "more is true, or the name"),
    ("required: true, show_if: {kind: [a]}", "can't be hidden by show_if"),
])
def test_bad_show_if_or_more_is_refused(tmp_path, extra, words):
    with pytest.raises(ManifestError, match=words):
        load_module(_module(tmp_path, extra))


def test_good_show_if_and_group_load(tmp_path):
    m = load_module(_module(tmp_path, 'more: "Extras", show_if: {kind: [b]}'))
    q = m.questions[1]
    assert q.more == "Extras" and q.show_if == (("kind", ("b",)),)
