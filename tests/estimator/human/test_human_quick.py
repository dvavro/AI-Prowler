"""§8 step 8 — the Quick estimate deep link (#/quick/<id>), page "quick".

A flooring estimate is priced once from #/quick, then the walk leaves and
comes back through the deep link for that project: the saved answers are
shown in their boxes, one answer is changed by about 10%, Price it again
updates the same project (the status line says "✓ Updated project #N") and
the shown total equals the engine’s total for the changed answers — no
second project is made. The second witness is the API, as in
test_human_module_behaviour.py.
"""
import re

from human import Walk, dollars
from test_human_module_behaviour import _api_total, _bumped, _golden, _price, _projects, _questions

from estimator.modules import get_registry

REG = get_registry()
MOD = REG.get("flooring")


def _shown(page, q):
    """What the form shows for one question: the tick for a yes/no, else the box’s value."""
    sel = "#q-" + q["id"]
    if q["type"] == "boolean":
        return page.is_checked(sel)
    return page.input_value(sel)


def test_human_quick_deep_link_reprice(page, db):
    mod = MOD
    answers = dict(_golden(mod)["answers"])                    # {area_sqft: 500, material: lvp}
    first_qid, first_value = next(iter(answers.items()))
    qid, new = _bumped(mod, answers)                           # area_sqft 500 -> 550
    assert qid is not None, "the golden case has no answer to change"
    w = Walk(page, mod.id, mod.name, "trade", "quick deep link, re-price")

    # 1. Price flooring once from #/quick — this creates the estimate/project.
    before = _projects(db)
    _price(w, page, mod, answers)
    assert _projects(db) == before + 1, "pricing once should make one project"
    href = page.get_attribute("#quick-open", "href")
    m = re.search(r"#/projects/(\d+)", href or "")
    assert m, f"no project link after Price it: {href}"
    est_id = int(m.group(1))

    # 2. Leave the form, then open the deep link itself. It opens the picker;
    # picking Flooring shows its form, with the saved answers filled in.
    w.goto("#/dashboard", "#dash-quick", "leave for the dashboard")
    w.goto(f"#/quick/{est_id}", "#quick-module", "open the quick deep link")
    w.pick_module()
    qs = {q["id"]: q for q in _questions(page, mod.id)}
    shown = _shown(page, qs[first_qid])
    assert shown == (first_value if isinstance(first_value, bool) else str(first_value)), \
        f"the deep link shows {first_qid} as {shown!r}, not the saved {first_value!r}"

    # 3. Change one answer by about 10% and press Price it again.
    q = next(x for x in mod.questions if x.id == qid)
    if q.type == "choice":
        w.choose("#q-" + qid, next(c["label"] for c in q.choices if c["value"] == new))
    else:
        w.type("#q-" + qid, new)
    changed = {**answers, qid: new}
    before_reprice = _projects(db)
    want, _ = _api_total(db, mod.id, changed)
    shown_total = w.price_it()
    assert shown_total == dollars(want), f"after changing {qid} to {new}: {shown_total} vs {dollars(want)}"
    status = page.inner_text("#autosave-quick-" + mod.id)
    assert status.startswith(f"✓ Updated project #{est_id}"), status
    assert _projects(db) == before_reprice, "re-pricing from the deep link made a second project"
    w.reached("re-priced from the deep link, same project updated")
