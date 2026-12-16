"""§5.2: per-module behaviour checks, done the way a person would (build step 3).

Each check is one test per trade or service that has the feature: required questions, limits, defaults, the minimum
charge, permit and inspections, re-pricing, good / better / best, choice pictures, the phone layout and the field role.
The second witness is always the API: the same answers priced by the quick-estimate engine (quick.answer) on the same
sandbox data. The UX measures (§5.4) run on every walk, as in test_human_modules.py.
"""
import math
import re

import pytest
import yaml

from human import Walk, dollars

from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.modules import get_registry

CTX = personal_context()
REG = get_registry()
MODS = sorted(REG.list(), key=lambda m: m.name)
WITNESS = "API witness"


def _golden(mod):
    f = mod.folder / "tests" / "golden.yaml"
    return yaml.safe_load(f.read_text(encoding="utf-8"))[0]


def _params(pred):
    return [pytest.param(m.id, id=m.id) for m in MODS if pred(m)]


def _questions(page, module_id):
    origin = page.base.split("/estimator", 1)[0]
    r = page.request.get(f"{origin}/estimator-api/modules/{module_id}/questions")
    assert r.ok, r.text()
    return r.json()["questions"]


def _api_total(db, module_id, answers):
    """The second witness: the same answers priced through the engine, on an estimate of its own."""
    e = service.create_estimate(db, CTX, WITNESS)
    out = quick.answer(db, CTX, e["id"], module_id, answers, e["rev"], REG)
    db.commit()
    return out["totals"]["total_cents"], out


def _projects(db):
    db.rollback()
    return db.execute("SELECT COUNT(*) FROM estimates WHERE title IS NULL OR title != ?", (WITNESS,)).fetchone()[0]


def _price(w, page, mod, answers):
    w.open_quick()
    w.pick_module()
    w.answer_questions(_questions(page, mod.id), answers)
    return w.price_it()


def _invalid(page):
    """The field the browser stopped Price it on, and what it said (the form's own required / min / max check)."""
    return page.evaluate("""() => { const i = document.querySelector('#quick-form :invalid');
        return i ? {id: i.dataset.q || i.id, msg: i.validationMessage, focused: document.activeElement === i} : null; }""")


# ------------------------------------------------------------------ required questions
def _required_blank(q):
    return q.get("required") and q.get("default") in (None, "") and q["type"] in ("number", "integer", "choice") \
        and not q.get("more")


@pytest.mark.parametrize("module_id", _params(lambda m: True))
def test_required_question_named(page, db, module_id):
    """Price it with the required answer left blank: the page stops on that question (or names it) and saves nothing."""
    mod = REG.get(module_id)
    w = Walk(page, module_id, mod.name, mod.category == "service" and "service" or "trade", "required question blank")
    w.open_quick()
    w.pick_module()
    qs = _questions(page, module_id)
    before = _projects(db)
    w.click("#quick-price", None, "press Price it with nothing typed", "Quick estimate, nothing answered")
    page.wait_for_timeout(400)
    bad = _invalid(page)
    blank = [q for q in qs if _required_blank(q)]
    if blank:
        assert bad and bad["id"] in {q["id"] for q in blank}, bad
        assert bad["focused"] and bad["msg"], bad                     # the browser points at it and says why
    else:
        # nothing is required on its own ("give at least one of"): the page says which answers it needs
        page.wait_for_selector("#quick-result .error, #quick-total")
        if page.locator("#quick-total").count():                      # everything has a default: a price is fine
            return
        msg = page.inner_text("#quick-result .error")
        labels = [q["label"] for q in qs]
        assert any(lbl in msg for lbl in labels), f"the message doesn't name a question: {msg}"
        if re.search(r"\b[a-z]+_[a-z_]+\b", msg):
            w.find("Quick estimate, nothing answered", f"read \"{msg[:160]}\"", "message names fields by id",
                   "Name the questions by their labels in the 'still needed' message.", "Wording", "P2")
    assert _projects(db) == before, "a project was saved without the required answers"


# ------------------------------------------------------------------ limits
def _limited(mod):
    return next((q for q in mod.questions if q.type in ("number", "integer") and q.max is not None and not q.more
                 and not q.show_if), None)


@pytest.mark.parametrize("module_id", _params(lambda m: _limited(m) is not None))
def test_limits_refused(page, db, module_id):
    """A number above the question's max, then below its min: the page refuses it with the question's own limit."""
    mod = REG.get(module_id)
    q = _limited(mod)
    w = Walk(page, module_id, mod.name, mod.category == "service" and "service" or "trade", "limits")
    w.open_quick()
    w.pick_module()
    # the rest of the form filled in properly (the first golden case), so only this answer is wrong
    w.answer_questions(_questions(page, module_id), {k: v for k, v in _golden(mod)["answers"].items() if k != q.id})
    before = _projects(db)
    too_big = int(q.max) + 1 if q.type == "integer" else float(q.max) * 1.5 + 1
    w.type("#q-" + q.id, too_big)
    w.click("#quick-price", None, "press Price it with a number over the limit", "Quick estimate, over the limit")
    bad = _invalid(page)
    assert bad and bad["id"] == q.id, bad
    assert re.search(r"\d", bad["msg"]), f"the refusal doesn't say the limit: {bad['msg']}"
    low = (int(q.min) - 1) if q.min is not None else -1
    w.type("#q-" + q.id, low)
    w.click("#quick-price", None, "press Price it with a number under the limit", "Quick estimate, under the limit")
    bad = _invalid(page)
    if q.min is not None or low < 0:
        assert bad and bad["id"] == q.id, bad
    assert _projects(db) == before


# ------------------------------------------------------------------ defaults
def _required_answers(mod):
    """Only the answers a person must give: the required questions from the first golden case, or one of the
    'at least one of' questions."""
    case = _golden(mod)["answers"]
    out = {q.id: case[q.id] for q in mod.questions if q.required and q.id in case}
    if mod.required_any and not any(k in out for k in mod.required_any):
        first = next((k for k in mod.required_any if k in case), None)
        if first:
            out[first] = case[first]
    return out


@pytest.mark.parametrize("module_id", _params(lambda m: True))
def test_defaults_match_the_engine(page, db, module_id):
    """Price it with only the required answers: everything else at its default gives the same total as the engine."""
    mod = REG.get(module_id)
    answers = _required_answers(mod)
    if not answers:
        pytest.skip("the first golden case answers none of the required questions")
    want, _ = _api_total(db, module_id, answers)
    w = Walk(page, module_id, mod.name, mod.category == "service" and "service" or "trade", "defaults")
    assert _price(w, page, mod, answers) == dollars(want)


# ------------------------------------------------------------------ minimum charge
def _smallest(mod):
    out = {}
    for q in mod.questions:
        if not q.required:
            continue
        if q.type in ("number", "integer"):
            out[q.id] = (int(q.min) if q.type == "integer" else float(q.min)) if q.min is not None and q.min > 0 else 1
        elif q.type == "choice":
            out[q.id] = q.default if q.default is not None else q.choices[0]["value"]
    if mod.required_any and not any(k in out for k in mod.required_any):
        q = next(x for x in mod.questions if x.id in mod.required_any and x.type != "list")   # a typed answer, not a table
        out[q.id] = (q.default or q.choices[0]["value"]) if q.type == "choice" else (
            True if q.type == "boolean" else max(1, int(q.min or 1)))
    return out


@pytest.mark.parametrize("module_id", _params(lambda m: m.minimum_charge_cents))
def test_minimum_charge(page, db, module_id):
    """The smallest job: the screen equals the engine, and it's never below the trade's minimum charge."""
    mod = REG.get(module_id)
    answers = _smallest(mod)
    want, out = _api_total(db, module_id, answers)
    assert want >= mod.minimum_charge_cents
    w = Walk(page, module_id, mod.name, mod.category == "service" and "service" or "trade", "smallest job")
    assert _price(w, page, mod, answers) == dollars(want)
    if out["totals"].get("subtotal_cents", want) < mod.minimum_charge_cents:
        assert want == mod.minimum_charge_cents                          # raised to the minimum


# ------------------------------------------------------------------ permit and inspections
@pytest.mark.parametrize("module_id", _params(lambda m: m.category == "construction"))
def test_permit_and_inspections(page, db, module_id):
    """Tick Pull a permit? and set 2 inspections: both lines appear, priced, and the total equals the engine."""
    mod = REG.get(module_id)
    answers = {**_golden(mod)["answers"], "permit": True, "inspections": 2}
    want, out = _api_total(db, module_id, answers)
    rules = {ln["calc"]["rule"]: ln for s in out["sections"] for ln in s["lines"]}
    assert rules["permit"]["total_cents"] > 0 and rules["inspections"]["total_cents"] > 0
    w = Walk(page, module_id, mod.name, "trade", "permit and inspections")
    assert _price(w, page, mod, answers) == dollars(want)
    result = page.inner_text("#quick-result")
    for rule in ("permit", "inspections"):
        assert rules[rule]["description"] in result and dollars(rules[rule]["total_cents"]) in result, rule


# ------------------------------------------------------------------ re-price
def _bumped(mod, answers):
    """The first numeric answer, up by about 10% (whole numbers stay whole)."""
    for q in mod.questions:
        if q.type in ("number", "integer") and isinstance(answers.get(q.id), (int, float)) and answers[q.id] > 0 \
                and not q.more and not q.show_if:
            v = answers[q.id]
            new = math.ceil(v * 1.1) if q.type == "integer" else round(v * 1.1, 2)
            if q.max is not None and new > q.max:
                continue
            return q.id, new
    # no number to change (Junk Removal, Landscaping Maintenance, Pest Control, Pool Service): pick another choice
    for q in mod.questions:
        if q.type == "choice" and not q.more and not q.show_if and len(q.choices or []) > 1:
            now = answers.get(q.id, q.default)
            other = next((c["value"] for c in q.choices if c["value"] != now), None)
            if other is not None:
                return q.id, other
    return None, None


@pytest.mark.parametrize("module_id", _params(lambda m: _bumped(m, _golden(m)["answers"])[0] is not None))
def test_reprice_changes_the_total_and_keeps_one_project(page, db, module_id):
    """Change one answer (about +10%) and press Price it again: the new total equals the engine's, and the same
    project is updated (a person expects to change their quote, not make a second one)."""
    mod = REG.get(module_id)
    answers = dict(_golden(mod)["answers"])
    qid, new = _bumped(mod, answers)
    before = _projects(db)
    w = Walk(page, module_id, mod.name, mod.category == "service" and "service" or "trade", "re-price")
    _price(w, page, mod, answers)
    q = next(x for x in mod.questions if x.id == qid)
    if q.type == "choice":
        w.choose("#q-" + qid, next(c["label"] for c in q.choices if c["value"] == new))
    else:
        w.type("#q-" + qid, new)
    changed = {**answers, qid: new}
    want, _ = _api_total(db, module_id, changed)
    shown = w.price_it()
    assert shown == dollars(want), f"after changing {qid} to {new}: {shown} vs {dollars(want)}"
    made = _projects(db) - before
    # B1 (approved 2026-12-04): the same project is updated, and the page says so
    assert made == 1, f"changed {qid} and pressed Price it again: {made} projects were made"
    status = page.inner_text("#autosave-quick-" + module_id)
    assert status.startswith("✓ Updated project #"), status


# ------------------------------------------------------------------ good / better / best
@pytest.mark.parametrize("module_id", _params(lambda m: m.scenarios))
def test_options_match_the_engine_and_use_this_one(page, db, module_id):
    """➕ Add good / better / best options: each option's total equals the engine's, and Use this one makes it the
    quote's price."""
    from estimator.estimating import scenarios
    mod = REG.get(module_id)
    w = Walk(page, module_id, mod.name, mod.category == "service" and "service" or "trade", "good / better / best")
    _price(w, page, mod, _golden(mod)["answers"])
    est_id = int(re.search(r"#/projects/(\d+)", page.get_attribute("#quick-open", "href")).group(1))
    w.click("#job-options-price", "#job-options-table tbody tr", "press ➕ Add good / better / best options",
            "Quick estimate, options")
    db.rollback()
    saved = {o["id"]: o for o in scenarios.list_options(db, CTX, est_id) if o["module_id"] == module_id}
    rows = page.locator("#job-options-table tbody tr")
    assert rows.count() == len(saved) >= 2
    for i in range(rows.count()):
        oid = rows.nth(i).get_attribute("data-option")
        assert dollars(saved[oid]["total_cents"]) in rows.nth(i).inner_text(), oid
    pick = next((o for o in saved.values() if not (o.get("current") or o.get("chosen"))), None)
    if pick is None:
        return
    w.click(f'[data-use-option="{pick["id"]}"]', "#job-total", "press Use this one", "Quick estimate, options")
    page.wait_for_function("(t) => document.getElementById('job-total').textContent.trim() === t",
                           arg=dollars(pick["total_cents"]), timeout=15000)


# ------------------------------------------------------------------ pictures
def _pictured(mod):
    return [(q, c) for q in mod.questions if q.type == "list" for c in q.columns
            if any(ch.get("picture") for ch in c.choices)]


@pytest.mark.parametrize("module_id", _params(lambda m: _pictured(m)))
def test_choice_pictures_load(page, module_id):
    """Pick each choice that has an example picture: the picture loads (no 404, real pixels)."""
    mod = REG.get(module_id)
    page.goto(page.base + f"#/quick?module={module_id}")
    for q, c in _pictured(mod):
        page.wait_for_selector(f'[data-list="{q.id}"]')
        cell = page.locator(f'[data-list="{q.id}"] tr[data-row]').first.locator(f'select[data-col="{c.id}"]')
        for ch in [x for x in c.choices if x.get("picture")][:4]:
            cell.select_option(value=str(ch["value"]))
            thumb = page.locator(f'[data-list="{q.id}"] tr[data-row]').first.locator(f'img[data-thumb="{c.id}"]')
            page.wait_for_function("(img) => img.complete && img.naturalWidth > 0", arg=thumb.element_handle(),
                                   timeout=10000)


# ------------------------------------------------------------------ phone
@pytest.mark.parametrize("module_id", _params(lambda m: True))
def test_phone_layout(phone, db, module_id):
    """The first golden case on a phone (390 x 844, touch): the same total, and nothing needs sideways scrolling."""
    mod = REG.get(module_id)
    case = _golden(mod)
    w = Walk(phone, module_id, mod.name, mod.category == "service" and "service" or "trade", "phone")
    assert _price(w, phone, mod, case["answers"]) == dollars(case["expected_total_cents"])
    wide = phone.evaluate("() => document.documentElement.scrollWidth - window.innerWidth")
    if wide > 1:
        w.find("Quick estimate on a phone", f"the page is {wide}px wider than the phone screen after Price it",
               "sideways scrolling", "Let the widest part wrap or scroll inside its own box on a phone.", "Layout", "P2")
    assert wide <= 1, f"the page scrolls sideways by {wide}px on a phone"


# ------------------------------------------------------------------ field role
@pytest.mark.parametrize("module_id", _params(lambda m: True))
def test_field_role(page, db, module_id):
    """Signed in as field crew (2026-12-07 roles, David: field crews look at plans and estimates only - totals, never
    costs or margins - and change nothing): no Quick estimate in the menu; an estimate priced by the office shows its
    total, with no cost, margin or markup, and no buttons that change it.
    (2026-12-16: this test still had field crews making quick estimates, from before the role change, so it failed for
    every trade although the app did what the roles say.)"""
    from e2e_helpers import sign_in_as
    mod = REG.get(module_id)
    case = _golden(mod)
    total, out = _api_total(db, module_id, case["answers"])               # priced by the office (owner)
    assert total == case["expected_total_cents"]
    with sign_in_as(page, "field"):
        page.goto(page.base + "#/dashboard")
        page.wait_for_selector("#nav a[data-screen]")
        assert page.locator('#nav a[data-screen="quick"]').count() == 0      # field crews don't make estimates
        page.goto(page.base + f"#/estimates/{out['id']}")
        page.wait_for_selector("#estimate-totals", timeout=15000)
        totals = page.inner_text("#estimate-totals")
        assert dollars(total) in totals, totals
        text = page.inner_text("#main").lower().replace("price (with markups)", "price")   # a column heading, no figure
        leaks = [ln for ln in text.splitlines()
                 if any(w in ln for w in ("margin", "unit cost", "markup", "overhead", "profit"))]
        assert not leaks, leaks
        for changer in ("#estimate-calc", "#tax-run", "#add-line-form"):        # nothing that changes the estimate
            loc = page.locator(changer)
            assert loc.count() == 0 or loc.first.is_disabled(), changer
