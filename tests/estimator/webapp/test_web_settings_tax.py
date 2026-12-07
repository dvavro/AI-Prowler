"""Settings tax build (2026-12-06): hover notes that say the right thing, and labor
rates grouped by trade or service.

This file locks the two Settings-page items the tax build added, beyond what
test_web_sprint17.py already covers:

- W33 (test_settings_labor_rates_name_their_trade) checks the GET /settings payload
  names every rate's module. W34 checks the notes and the grouping parts are
  present in settings.js. Neither checks that each note belongs to the right field,
  nor that the grouping puts the right rates under the right header with "Other"
  last.
- Here: each MARKUP_HELP note is parsed out of settings.js and checked for the
  content its own field needs (and the absence of the other fields' content, so a
  swapped note fails); each markupLabel call is checked to pair the right key with
  the right label, input and hint; and the grouping is checked twice — once on the
  live payload (the groups the page will render, computed the way settings.js
  computes them) and once on the exact grouping lines in settings.js (group key,
  "Other" fallback, "Other"-last sort, one header + its own rates per group).
"""
import re
from pathlib import Path

from estimator.modules.registry import ModuleRegistry

API = "/estimator-api"
WEB = Path(__file__).resolve().parents[3] / "estimator" / "ui" / "web"

REG = ModuleRegistry().load()


def _settings_js():
    return (WEB / "settings.js").read_text(encoding="utf-8")


def _markup_help(settings):
    """The MARKUP_HELP object in settings.js, as {key: note text}."""
    m = re.search(r"const MARKUP_HELP = \{(.*?)\n  \};", settings, re.S)
    assert m, "MARKUP_HELP not found in settings.js"
    notes = dict(re.findall(r'(\w+): "([^"]*)"', m.group(1)))
    assert set(notes) == {"overhead_pct", "profit_pct", "labor_burden_pct",
                          "minimum_charge", "round_to_cents"}, notes.keys()
    return notes


def test_markup_notes_say_the_right_thing_per_field():                       # tax-B
    """2026-12-06 (Item B): each hover note explains its own field's pricing, from
    the stack (estimator/pricing/stack.py) — and no note carries another field's
    explanation, so a swapped note fails."""
    notes = _markup_help(_settings_js())
    # Overhead is a % of the line's cost (after waste and burden), before overhead/profit.
    assert "% of each line's cost" in notes["overhead_pct"]
    assert "before overhead and profit" in notes["overhead_pct"]
    assert "after waste and labor burden" in notes["overhead_pct"]
    assert "$100 of cost carries $10 of overhead" in notes["overhead_pct"]
    assert "cost + overhead" not in notes["overhead_pct"]
    # Profit is a % of cost + overhead, so it covers the overhead too.
    assert "% of cost + overhead" in notes["profit_pct"]
    assert "covers the overhead too" in notes["profit_pct"]
    assert "earns $11 of profit" in notes["profit_pct"]
    assert "labor lines only" not in notes["profit_pct"]
    # Burden is a % of the labor line's cost only; other kinds never carry it.
    assert "labor lines only" in notes["labor_burden_pct"]
    assert "a % of the labor line's cost" in notes["labor_burden_pct"]
    assert "waste included" in notes["labor_burden_pct"]
    assert "never carry burden" in notes["labor_burden_pct"]
    assert "% of each line's cost" not in notes["labor_burden_pct"]
    # Minimum charge is the floor the whole estimate total is raised to.
    assert "floor for the whole estimate" in notes["minimum_charge"]
    assert "raised to this amount" in notes["minimum_charge"]
    assert "after the lines are added up and rounded" in notes["minimum_charge"]
    assert "Blank means no floor" in notes["minimum_charge"]
    assert "rounded to" not in notes["minimum_charge"]
    # Round totals rounds the whole total to the step, nearest, not each line.
    assert "step the whole estimate total is rounded to" in notes["round_to_cents"]
    assert "to the nearest step (half up)" in notes["round_to_cents"]
    assert "rounds $123.40 to $123" in notes["round_to_cents"]
    assert "not each line" in notes["round_to_cents"]
    assert "raised to this amount" not in notes["round_to_cents"]


def test_markup_labels_pair_each_note_with_its_field():                      # tax-B
    """2026-12-06 (Item B): each of the five fields shows its own note on hover, via
    the app's hoverLabel — the note text reaches the label's aria-label, so the
    pop-up the user gets on hover/focus is the note above."""
    settings = _settings_js()
    pairs = re.findall(r'markupLabel\("([^"]+)", "([^"]+)"\)', settings)
    assert pairs == [("overhead_pct", "Overhead (%)"), ("profit_pct", "Profit (%)"),
                     ("labor_burden_pct", "Labor burden (%)"),
                     ("minimum_charge", "Minimum charge ($)"),
                     ("round_to_cents", "Round totals to")], pairs
    for line in (
            'field(markupLabel("overhead_pct", "Overhead (%)"), mk.overhead_pct)',
            'field(markupLabel("profit_pct", "Profit (%)"), mk.profit_pct)',
            'field(markupLabel("labor_burden_pct", "Labor burden (%)"), mk.labor_burden_pct, '
            '"Payroll taxes and insurance on labor")',
            'field(markupLabel("minimum_charge", "Minimum charge ($)"), mk.minimum_charge, '
            '"Blank: none")',
            'field(markupLabel("round_to_cents", "Round totals to"), mk.round_to_cents)'):
        assert line in settings, line
    assert "const markupLabel = (key, text) => hoverLabel({ help: MARKUP_HELP[key] }, text);" in settings
    app = (WEB / "app.js").read_text(encoding="utf-8")
    assert '"aria-label": text + ". " + q.help' in app


def _groups_from_payload(s):
    """The groups settings.js renders from a GET /settings payload: by module name,
    "Other" for a rate with no module, named groups A-Z, "Other" last."""
    modules = {m["id"]: m["name"] for m in s["modules"]}
    groups = {}
    for p in s["labor_rates"]:
        groups.setdefault(modules.get(p["module_id"]) or "Other", []).append(p["price_key"])
    names = sorted(groups, key=lambda n: (n == "Other", n))
    return names, groups


def test_labor_groups_put_each_rate_under_its_own_trade(call, db):          # tax-C
    """2026-12-06 (Item C): with sandbox labor rates across a construction trade, a
    service and one rate with no module, the labor table groups by trade/service —
    one header per group, the right rates under it, "Other" last, every rate once."""
    from estimator.pricing import price_book
    price_book.set_price(db, "default", "zz_tax_misc_labor_hr", description="Misc labor",
                         kind="labor", unit="hr", cost_cents=5000)
    db.commit()
    s = call("GET", f"{API}/settings").json()
    labor = s["labor_rates"]
    assert labor and all(p["kind"] == "labor" for p in labor)
    keys = [p["price_key"] for p in labor]
    assert len(keys) == len(set(keys)), "a labor rate appears twice in the payload"
    names, groups = _groups_from_payload(s)
    assert "Concrete" in names and "House Cleaning" in names          # a trade and a service
    assert names[-1] == "Other" and len(names) >= 3
    assert groups["Other"] == ["zz_tax_misc_labor_hr"]                # the unowned rate, alone
    flat = [k for n in names for k in groups[n]]
    assert sorted(flat) == sorted(keys) and len(flat) == len(keys)    # every rate exactly once
    for mod_id, name in (("concrete", "Concrete"), ("house_cleaning", "House Cleaning")):
        assert groups[name] == sorted(p["price_key"] for p in labor if p["module_id"] == mod_id)


def test_labor_grouping_algorithm_in_the_page():                            # tax-C
    """2026-12-06 (Item C): the page groups by the module name from the payload,
    "Other" for a rate with no module, "Other" last — one header row per group with
    that group's own rates under it, and the save still maps every rate by
    price_key."""
    settings = _settings_js()
    for part in (
            'const modName = new Map((s.modules || []).map(m => [m.id, m.name]));',
            'const name = (p.module_id && modName.get(p.module_id)) || "Other";',
            'const groupNames = [...laborGroups.keys()].sort((a, b) => (a === "Other") - (b === "Other") || a.localeCompare(b));',
            'const laborRows = groupNames.flatMap(name => [el("tr", { class: "labor-group" },',
            'el("th", { colspan: 4, "data-group": name }, name))]',
            '.concat(laborGroups.get(name).map(p => {',
            'rates[p.price_key] = textInput("rate-" + p.price_key, dollars(p.cost_cents), { inputmode: "decimal", class: "cost", "data-key": p.price_key });',
            'for (const p of s.labor_rates) if (rates[p.price_key].value.trim() !== dollars(p.cost_cents)) prices[p.price_key] = rates[p.price_key].value.trim();',
    ):
        assert part in settings, part
