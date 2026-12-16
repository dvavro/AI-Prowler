"""§5.1: every golden case of every module, typed into the app the way a person would.

Each module's tests/golden.yaml holds hand-checked answers and totals; this file walks each case through ⚡ Quick
estimate and checks the screen shows the same total (and every expected line's amount). The first case of each module
goes on to the end of the quote - the Director's next steps up to 📨 Send (to the sandbox mail recorder) - so the UX
review (§5.4) measures the whole path to "quote sent".

Build step 1: the services. Build step 2: the trades (list questions, review, scenarios).
"""
import re

import pytest
import yaml

from human import TOOL_SYNTAX, Walk, dollars

from estimator.context import personal_context
from estimator.estimating import service
from estimator.modules import get_registry

CTX = personal_context()
REG = get_registry()


def _cases(category):
    for mod in sorted(REG.list(), key=lambda m: m.name):
        if mod.category != category:
            continue
        f = mod.folder / "tests" / "golden.yaml"
        cases = (yaml.safe_load(f.read_text(encoding="utf-8")) or []) if f.exists() else []
        for n, case in enumerate(cases):
            yield pytest.param(mod.id, case, n == 0, id=f"{mod.id}: {case['name']}")


SERVICE_CASES = list(_cases("service"))
TRADE_CASES = list(_cases("construction"))


def _questions(page, module_id):
    origin = page.base.split("/estimator", 1)[0]
    r = page.request.get(f"{origin}/estimator-api/modules/{module_id}/questions")
    assert r.ok, r.text()
    return r.json()["questions"]


def test_every_module_has_golden_cases():
    """The gate (§5.1): a trade or service with no golden case can't ship untested, and the browser list covers the
    whole registry."""
    have = {p.values[0] for p in SERVICE_CASES + TRADE_CASES}
    missing = [m.id for m in REG.list() if m.id not in have]
    assert not missing, missing


def _price_case(page, db, w, mod, case):
    """Steps 1-3: ⚡ Quick estimate → pick by name → answer → Price it → the total and lines on the screen, then the
    same through the API. Returns the estimate id and the Director's next step after pricing."""
    w.open_quick()
    w.pick_module()
    w.director("pick the " + w.kind, "#quick-next-hint", ["answer", "question"], "Quick estimate, after picking")
    w.answer_questions(_questions(page, mod.id), case["answers"])
    shown = w.price_it()
    assert shown == dollars(case["expected_total_cents"]), f"screen shows {shown}"
    result = w.screen_text("#quick-result")
    for rule, cents in (case.get("expected_lines") or {}).items():
        assert dollars(cents) in result, f"line {rule} ({dollars(cents)}) isn't on the screen"
    # second witness: the same estimate through the API
    est_id = int(re.search(r"#/projects/(\d+)", page.get_attribute("#quick-open", "href")).group(1))
    db.rollback()
    est = service.get_estimate(db, CTX, est_id)
    assert est["totals"]["total_cents"] == case["expected_total_cents"]
    if case.get("expected_lines"):
        # a list question's per-row line is "<rule>#<row>", as in the unit golden test
        got = {ln["calc"]["rule"] + (f"#{ln['calc']['row']}" if ln["calc"].get("row") else ""): ln["total_cents"]
               for s in est["sections"] for ln in s["lines"]}
        assert {k: got.get(k) for k in case["expected_lines"]} == case["expected_lines"]
    _locks_wording(page, mod)
    return est_id


@pytest.mark.parametrize("module_id, case, full", SERVICE_CASES)
def test_human_service_golden_case(page, db, fake_host, module_id, case, full):
    mod = REG.get(module_id)
    w = Walk(page, module_id, mod.name, "service", case["name"])
    est_id = _price_case(page, db, w, mod, case)
    said = w.director("Price it", "#quick-say", ["approve and send"], "Quick estimate, priced")
    assert "Waiting for" not in said, "U5: the owner is told someone else approves"
    assert len(re.findall(r"[.!?](?:\s|$)", said)) <= 2, f"U6: the next step is long: {said}"
    if not full:
        return

    # U1 (locked): a service with good / better / best offers the button, and it prices the options
    if mod.scenarios:
        page.click("#job-options-price")                                  # a feature check, not part of the walk
        page.wait_for_selector("#job-options-table tbody tr")
        assert page.locator("#job-options-table tbody tr").count() >= 2

    # 4. U4 (locked): approve and send from the price itself - no second page
    w.approve_and_send()
    assert not page.locator("#job-message .error").count(), page.inner_text("#job-message")
    w.reached("quote sent")
    assert len(w.routes) == 1, f"approving and sending left the quick estimate: {w.routes}"
    w.director("✓ Approve and send", "#quick-sent", ["customer"], "Quick estimate, sent")
    assert "was sent to customer@example.com" in page.inner_text("#quick-sent")
    assert len(fake_host.named("send_email")) == 1                      # the sandbox recorder got the quote
    db.rollback()
    assert service.get_estimate(db, CTX, est_id)["status"] == "sent"


@pytest.mark.parametrize("module_id, case, full", TRADE_CASES)
def test_human_trade_golden_case(page, db, fake_host, module_id, case, full):
    """A trade priced without plans (⚡ Quick estimate). Bigger jobs go through a second check and the approver, so the
    walk follows whatever the Director asks for next, on the price or on the job page, until the quote is sent."""
    mod = REG.get(module_id)
    w = Walk(page, module_id, mod.name, "trade", case["name"])
    est_id = _price_case(page, db, w, mod, case)
    # T1 (locked): the owner sends a trade quote from the price too, even over the review limit
    assert page.locator("#quick-approve-send").count() == 1, "T1: no Approve and send on the trade's price"
    said = w.director("Price it", "#quick-say", ["approve and send"], "Quick estimate, priced")
    _locks_director_line(page, said)
    if not full:
        return

    # U1 (locked for trades too): the good / better / best button is on the price, and it prices the options
    if mod.scenarios:
        page.click("#job-options-price")                                  # a feature check, not part of the walk
        page.wait_for_selector("#job-options-table tbody tr")
        assert page.locator("#job-options-table tbody tr").count() >= 2
    w.approve_and_send()
    assert not page.locator("#job-message .error").count(), page.inner_text("#job-message")
    assert page.locator("#quick-sent").count(), "the quote wasn't sent from the price"
    w.reached("quote sent")
    assert len(w.routes) == 1, f"T1: sending a trade quote left the quick estimate: {w.routes}"
    w.director("✓ Sign off, approve and send", "#quick-sent", ["customer"], "Quick estimate, sent")
    assert len(fake_host.named("send_email")) == 1
    db.rollback()
    assert service.get_estimate(db, CTX, est_id)["status"] == "sent"


def _locks_director_line(page, said):
    """U5/U6/T2: the next step is one line for this person; T4: a markups notice links to Settings."""
    assert "Waiting for" not in said, "U5: the owner is told someone else approves"
    assert len(re.findall(r"[.!?](?:\s|$)", said)) <= 2, f"U6/T2: the next step is long: {said}"
    for n in page.locator("#quick-result [data-notice]").all():
        if "markups" in n.inner_text():
            assert n.locator('[data-notice-link="markups"]').count() == 1, "T4: no Set your markups link"


def test_human_trade_review_for_others_and_on_the_job_page(page, browser, site, db, fake_host):
    """T1-T4 where the trade walk doesn't go: a manager prices and can sign off from the price, field crew sees
    who checks it on the project page (T3); on the job page an owner signs off and approves in one step (T1), the
    review step is one line plus notices (T2), and the margin notice links to the markups (T4)."""
    from e2e_helpers import sign_in_as
    case = TRADE_CASES[0].values[1]                                         # Asphalt Paving, over the review limit
    mod = REG.get(TRADE_CASES[0].values[0])
    ctx2 = browser.new_context(viewport={"width": 1400, "height": 950}, locale="en-US")   # the manager's own browser
    other = ctx2.new_page()
    other.base = page.base
    try:
        with sign_in_as(other, "manager"):
            w = Walk(other, mod.id, mod.name, "trade", "manager prices, owner approves")
            est_id = _price_case(other, db, w, mod, case)
            assert other.locator("#quick-approve-send").count() == 1         # a manager can sign off
            assert other.inner_text("#quick-next") == "Open the job page"
            said = other.inner_text("#quick-say")
            assert said.startswith("Check the lines and the notes below")                    # T2 for the signer
            job_href = other.get_attribute("#quick-next", "href")
            ctx2.close()                                    # before the sign-in ends, so nothing asks with a dead token
    finally:
        try:
            ctx2.close()
        except Exception:  # noqa: BLE001 - already closed
            pass
    # Field crew can't sign off: the project page says who checks it (T3).
    ctx3 = browser.new_context(viewport={"width": 1400, "height": 950}, locale="en-US")
    field_page = ctx3.new_page()
    field_page.base = page.base
    try:
        with sign_in_as(field_page, "field"):
            field_page.goto(field_page.base + f"#/projects/{est_id}")
            field_page.wait_for_selector("#director-say")
            assert "Waiting for owner or manager or staff to check this" in field_page.inner_text("#director-say")
    finally:
        ctx3.close()
    page.goto(page.base + job_href)                                         # the owner opens the job
    page.wait_for_selector("#job-review-approve")
    say = page.inner_text("#job-say")
    assert say.startswith("Check the lines and the notes below") and len(re.findall(r"[.!?](?:\s|$)", say)) <= 2  # T2
    notices = page.locator("#job-notices [data-notice]")
    assert notices.count() >= 2
    assert any("Reminders for " + mod.name in t for t in notices.all_inner_texts())                  # T2: by trade
    margin = [n for n in notices.all() if "markups" in n.inner_text()]
    assert margin and margin[0].locator('[data-notice-link="markups"]').count() == 1                 # T4
    page.check("#job-samples")
    page.click("#job-review-approve")                                                                # T1: one step
    page.wait_for_selector("#job-send")
    assert page.locator("#job-review-approve").count() == 0 and page.locator("#job-approve").count() == 0


MORE_MODULES = sorted(m.id for m in REG.list() if any(q.more for q in m.questions))


@pytest.mark.parametrize("module_id", MORE_MODULES)
def test_human_more_options_folded(page, db, module_id):
    """B3 (approved 2026-12-04): each module's folded questions sit in collapsed groups ("More options" first, then any
    named group such as Electrical's "Wiring takeoff (from plans)"); everything else is in view."""
    mod = REG.get(module_id)
    page.goto(page.base + "#/quick?module=" + module_id)
    page.wait_for_selector("#quick-more")
    want = {}
    for q in mod.questions:
        if q.type != "list" and q.more:
            want.setdefault(q.more if isinstance(q.more, str) else "More options", set()).add(q.id)
    groups = page.eval_on_selector_all("#quick-form details.more-options", """els => els.map(d => ({
        name: d.dataset.group, open: d.open, qs: [...d.querySelectorAll('[data-q]')].map(e => e.dataset.q)}))""")
    assert {g["name"]: set(g["qs"]) for g in groups} == want
    assert not any(g["open"] for g in groups)
    if "More options" in want:
        assert groups[0]["name"] == "More options"
    visible = set(page.eval_on_selector_all("#quick-form > .qgrid [data-q]", "els => els.map(e => e.dataset.q)"))
    assert visible == {q.id for q in mod.questions if q.type != "list" and not q.more}


def test_human_flooring_coating_questions_only_for_a_coating(page, db):
    """B3: Flooring's 5 coating questions show only when the flooring type is a concrete coating."""
    page.goto(page.base + "#/quick?module=flooring")
    page.wait_for_selector("#q-material")
    coat = ["coat_prep", "coat_chips", "coat_topcoat", "coat_crack_lf", "coat_stem_lf"]
    seen = lambda: [q for q in coat if page.locator("#q-" + q).is_visible()]
    assert seen() == []
    page.select_option("#q-material", "coating_poly")
    assert seen() == coat
    page.select_option("#q-material", "hardwood")
    assert seen() == []


def test_human_siding_more_options(page, db):
    """T5: Siding's rarely changed questions are under a collapsed More options; a golden case that needs one still
    prices (the walk opens it like a person)."""
    page.goto(page.base + "#/quick?module=siding")
    page.wait_for_selector("#quick-more")
    assert page.get_attribute("#quick-more", "open") is None                  # collapsed
    inside = page.eval_on_selector_all("#quick-more [data-q]", "els => els.map(e => e.dataset.q)")
    assert sorted(inside) == sorted(["outside_corners", "inside_corners", "soffit_depth", "house_wrap", "permit",
                                     "inspections", "equip_days"])          # 2026-12-16: + Equipment days
    shown = page.eval_on_selector_all("#quick-form > .qgrid [data-q]", "els => els.length")
    assert shown == 8                                     # 15 questions, 8 in view (2026-12-16: + Equipment)


def _locks_wording(page, mod):
    """The approved UX recommendations for every trade and service (spec §12, U2/U3), kept from coming back."""
    text = page.inner_text("#quick-result")
    tool = sorted({m.group(0) for m in TOOL_SYNTAX.finditer(text)})
    assert not tool, f"U2: the AI's tool commands are on the screen: {tool}"
    keys = [k for k in _price_keys(mod) if k in text]
    assert not keys, f"U3: price-book keys on the screen: {keys}"


def _price_keys(mod):
    import csv
    with open(mod.folder / "pricing_defaults.csv", encoding="utf-8") as f:
        return [row[0] for row in csv.reader(f) if row and row[0] and not row[0].startswith("#")][1:]
