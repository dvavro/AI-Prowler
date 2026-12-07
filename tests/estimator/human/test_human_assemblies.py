"""§5.3 Company assemblies (build step 5): copy a starter kit, edit it, save it (asks first), add it to a project's
estimate with a measured input, and check its lines survive the trade being priced again - the way a person would.

The path a person takes (2026-12-05, David asked how assemblies get onto a project):
    Price Book → 🧩 Company assemblies → a starter's Copy… → Yes            (it's the company's own now)
    the assembly → Edit… → change the text → Check and save… → Yes        (a new version)
    Projects → the project → 🧮 Open the estimate → 🧩 Add a company assembly → pick it → Price it… → Add these lines
The lines go in the estimate's own-lines section, marked with the assembly and its version, so pricing a trade again
(which rebuilds that trade's section) leaves them alone; adding the same assembly again replaces its earlier lines.
"""
import json

import pytest
import yaml

from human import Walk

from estimator.context import personal_context
from estimator.estimating import quick, service
from estimator.modules import get_registry
from estimator.takeoff import measurements as ms

CTX = personal_context()
REG = get_registry()
STARTER = "fl_bath_lvp"                  # "Bathroom floor, LVP": floor area (measured), transitions, level the subfloor?
MEASURED_SQFT = 85


def _assembly_lines(db, est):
    db.rollback()
    out = []
    for r in db.execute("SELECT li.description, li.quantity, li.calc_json FROM line_items li"
                        " JOIN trade_sections ts ON ts.id = li.trade_section_id"
                        " WHERE ts.estimate_id = ? AND ts.module_id = ?", (est, service.CUSTOM_MODULE)):
        calc = json.loads(r["calc_json"] or "{}")
        if calc.get("company_assembly"):
            out.append({"description": r["description"], "quantity": r["quantity"], **calc["company_assembly"]})
    return out


@pytest.fixture
def bathroom(db):
    """A project with the bathroom floor measured and approved (85 sq ft of flooring)."""
    est = service.create_estimate(db, CTX, "Garcia hall bathroom")
    ms.manual(db, CTX, est["id"], "flooring", feeds="area_sqft", qty=MEASURED_SQFT, unit="sqft", label="Bathroom floor",
              approve=True, confirm=True)
    db.commit()
    return est["id"]


def _copy_and_edit_starter(w, db):
    page = w.page
    w.goto("#/price_book", "#pb-assemblies", "open the Price Book")
    w.click("#pb-assemblies", f"[data-copy={STARTER}]", "press 🧩 Company assemblies", "Price Book")
    w.click(f"[data-copy={STARTER}]", "#asm-confirm", "press Copy… on the bathroom floor starter", "Company assemblies")
    w.click("#asm-confirm", "#asm-list", "press Yes (copy)", "Company assemblies, copy")
    db.rollback()
    key = db.execute("SELECT key FROM company_assemblies ORDER BY id DESC LIMIT 1").fetchone()["key"]
    w.click(f"#asm-list tr[data-key='{key}'] a", "#asm-edit", "open the copy", "Company assemblies")
    w.click("#asm-edit", "#asm-inputs-edit", "press Edit…", "Assembly")
    # The company's bathrooms usually have two doorways: change the transitions' default from 1 to 2 (A2: in the form).
    w.type("#asm-inputs-edit tr[data-in-row=transitions] [data-f=default]", 2)
    w.click("#asm-save", "#asm-confirm", "press Check and save…", "Assembly editor")
    assert "version 2" in page.inner_text("#asm-confirm-box"), page.inner_text("#asm-confirm-box")
    w.click("#asm-confirm", "#asm-versions", "press Yes (save)", "Assembly editor, save")
    return key


def _add_to_project(w, est, area=None):
    page = w.page
    w.goto(f"#/projects/{est}", "#add-assembly-link", "open the project")
    # A1 (2026-12-05): one button on the project page opens the estimate with the assembly form ready
    w.click("#add-assembly-link", "#ca-pick", "press 🧩 Add an assembly", "Project")
    label = next(t for t in page.locator("#ca-pick option").all_inner_texts() if t.startswith("Bathroom floor, LVP"))
    w.choose("#ca-pick", label)
    page.wait_for_selector("#ca-preview")
    if area is not None:
        w.type("#ca-inputs [data-input=area_sqft]", area)
    w.click("#ca-preview", "#ca-confirm, #ca-ask .error", "press Price it…", "Estimate, company assembly")
    assert not page.locator("#ca-ask .error").count(), page.inner_text("#ca-ask")
    asked = page.inner_text("#ca-confirm-box")
    w.click("#ca-confirm", None, "press Add these lines", "Estimate, company assembly")
    page.wait_for_selector("#ca-confirm-box", state="detached")
    return asked


def test_human_company_assembly_onto_a_project(page, db, bathroom):
    w = Walk(page, "company_assemblies", "Company assemblies", "feature", "copy, edit, add to a project")
    key = _copy_and_edit_starter(w, db)

    asked = _add_to_project(w, bathroom)
    assert f"{MEASURED_SQFT}" in asked and "measured (flooring.area_sqft)" in asked, asked   # filled from the takeoff
    assert "transitions 2 (default)" in asked, asked                                          # the edited version
    lines = _assembly_lines(db, bathroom)
    assert lines and {x["key"] for x in lines} == {key} and {x["version"] for x in lines} == {2}
    assert lines[0]["sources"]["area_sqft"] == "measured (flooring.area_sqft)"
    n = len(lines)

    # The flooring trade priced again (the Director or the Quick estimate does this): the assembly's lines stay.
    golden = yaml.safe_load((REG.get("flooring").folder / "tests" / "golden.yaml").read_text(encoding="utf-8"))[0]
    rev = service.get_estimate(db, CTX, bathroom)["rev"]
    quick.answer(db, CTX, bathroom, "flooring", golden["answers"], rev, REG)
    db.commit()
    assert len(_assembly_lines(db, bathroom)) == n

    # Added again with a typed area: it replaces its own lines, it doesn't add a second set.
    asked = _add_to_project(w, bathroom, area=100)
    assert "replaces the" in asked and "area sqft 100 (given)" in asked, asked
    again = _assembly_lines(db, bathroom)
    assert len(again) == n and again[0]["answers"]["area_sqft"] == "100"
    w.reached("assembly on the estimate")


def test_human_new_assembly_in_the_form(page, db):
    """A2: a new assembly made in the form - a question, two lines picked by name from the price book, quantities
    built with the question's button - with no JSON on the screen; it saves as asked and prices as expected."""
    w = Walk(page, "company_assemblies", "Company assemblies", "feature", "a new one in the form")
    w.goto("#/assemblies", "#asm-new", "open 🧩 Company assemblies")
    w.click("#asm-new", "#asm-name", "press ＋ New assembly…", "Company assemblies")
    w.type("#asm-name", "Ceiling fan swap")
    w.choose("#asm-trade", "Electrical")
    row = "#asm-inputs-edit tbody tr:first-child"
    w.type(f"{row} [data-f=label]", "Fans")
    page.locator(f"{row} [data-f=label]").dispatch_event("change")
    w.choose(f"{row} [data-f=type]", "Whole number")
    w.type(f"{row} [data-f=default]", 2)
    assert page.locator("#asm-chips [data-insert=fans]").count() == 1
    line1 = "#asm-lines-edit tbody tr:nth-child(1)"
    assert page.input_value(f"{line1} [data-f=quantity]") == "fans"         # followed the question's new name
    page.select_option(f"{line1} [data-f=price_key]", value="el_fan_unit_ea")
    w.clicks += 2
    w.click("#asm-line-add", None, "press ＋ Add a line", "Assembly editor")
    line2 = "#asm-lines-edit tbody tr:nth-child(2)"
    page.select_option(f"{line2} [data-f=price_key]", value="el_labor_hr")
    w.clicks += 2
    page.click(f"{line2} [data-f=quantity]")
    w.click("#asm-chips [data-insert=fans]", None, "press the Fans button", "Assembly editor")
    w.click("#asm-chips [data-insert-op='×']", None, "press ×", "Assembly editor")
    page.type(f"{line2} [data-f=quantity]", "1.5")
    w.keys += 3
    assert page.locator("#asm-advanced[open]").count() == 0 and "{" not in page.inner_text("#main")   # no JSON shown
    w.click("#asm-save", "#asm-confirm, #asm-message .error", "press Check and save…", "Assembly editor")
    assert not page.locator("#asm-message .error").count(), page.inner_text("#asm-message")
    assert "version 1" in page.inner_text("#asm-confirm-box")
    w.click("#asm-confirm", None, "press Yes (save)", "Assembly editor, save")
    page.wait_for_selector("#asm-confirm-box", state="detached")
    db.rollback()
    row = db.execute("SELECT inputs_json, components_json FROM company_assemblies WHERE name = 'Ceiling fan swap'").fetchone()
    inputs, comps = json.loads(row["inputs_json"]), json.loads(row["components_json"])
    assert [(i["id"], i["type"], str(i["default"])) for i in inputs] == [("fans", "integer", "2")]
    assert [(c["price_key"], c["quantity"].replace(" ", "")) for c in comps] == [("el_fan_unit_ea", "fans"),
                                                                                  ("el_labor_hr", "fans*1.5")]
    w.reached("assembly made in the form")


def test_human_director_offers_the_company_assembly(page, db):
    """A3: "Start a new quote or estimate" with "pour an AC pad" - the Director says the company has its own AC pad
    assembly and offers it before Concrete's questions; using it lands on the new project's estimate, ready to price."""
    from estimator.estimating import company_assemblies as ca
    key = ca.save(db, CTX, from_starter="cc_ac_pad", confirm=True)["key"]
    db.commit()
    w = Walk(page, "company_assemblies", "Company assemblies", "feature", "offered by the Director")
    w.goto("#/start", "#start-request", "open Start a new quote or estimate")
    w.type("#start-request", "pour an AC pad for the new condenser")
    w.click("#start-next", f"[data-start-assembly='{key}']", "press Next →", "Start")
    assert "own assembly for this" in page.inner_text("#start-talk")
    w.click(f"[data-start-assembly='{key}']", "#start-go", "press 🧩 Use my Concrete pad for an AC unit", "Start")
    w.type("#start-cust-name", "Lopez")
    w.click("#start-go", "#ca-preview", "press Start →", "Start, who's it for")
    assert page.input_value("#ca-pick") == key
    w.click("#ca-preview", "#ca-confirm", "press Price it…", "Estimate, company assembly")
    w.click("#ca-confirm", None, "press Add these lines", "Estimate, company assembly")
    page.wait_for_selector("#ca-confirm-box", state="detached")
    db.rollback()
    est = db.execute("SELECT id FROM estimates ORDER BY id DESC LIMIT 1").fetchone()["id"]
    assert _assembly_lines(db, est)
    w.reached("assembly from the Director")


def test_human_assembly_from_the_quick_estimate(page, db):
    """A1: the Quick estimate lists the company's assemblies; with no project yet it asks for a name, starts the
    project and opens the estimate with that assembly picked and its questions showing."""
    from estimator.estimating import company_assemblies as ca
    key = ca.save(db, CTX, from_starter="cc_ac_pad", confirm=True)["key"]
    db.commit()
    w = Walk(page, "company_assemblies", "Company assemblies", "feature", "from the Quick estimate")
    w.open_quick()
    label = next(t for t in page.locator("#quick-module option").all_inner_texts() if "Concrete pad for an AC unit" in t)
    w.choose("#quick-module", label)
    page.wait_for_selector("#quick-asm-title")
    w.type("#quick-asm-title", "Lopez AC pad")
    w.click("#quick-asm-start", "#ca-preview", "press Start the project and add it", "Quick estimate, an assembly")
    assert page.input_value("#ca-pick") == key
    w.click("#ca-preview", "#ca-confirm", "press Price it…", "Estimate, company assembly")
    w.click("#ca-confirm", None, "press Add these lines", "Estimate, company assembly")
    page.wait_for_selector("#ca-confirm-box", state="detached")
    db.rollback()
    est = db.execute("SELECT id FROM estimates WHERE title = 'Lopez AC pad'").fetchone()["id"]
    assert _assembly_lines(db, est)
    w.reached("assembly on a new project")


def test_human_assembly_name_shown_on_estimate(page, db):
    """2026-12-06 (David): the AC pad assembly's lines land in Other lines under the assembly's name,
    and a line added by hand still says "entered by hand" - the assembly is never blamed on a hand line,
    and a hand line is never blamed on the assembly."""
    from estimator.estimating import company_assemblies as ca
    key = ca.save(db, CTX, from_starter="cc_ac_pad", confirm=True)["key"]
    est = service.create_estimate(db, CTX, "Lopez AC pad")
    db.commit()
    w = Walk(page, "company_assemblies", "Company assemblies", "feature", "name shown on the estimate")
    w.goto(f"#/estimates/{est['id']}?assembly=1", "#ca-pick", "open the estimate with the assembly form")
    label = next(t for t in page.locator("#ca-pick option").all_inner_texts() if t.startswith("Concrete pad for an AC unit"))
    w.choose("#ca-pick", label)
    page.wait_for_selector("#ca-preview")
    w.click("#ca-preview", "#ca-confirm", "press Price it\u2026", "Estimate, company assembly")
    w.click("#ca-confirm", None, "press Add these lines", "Estimate, company assembly")
    page.wait_for_selector("#ca-confirm-box", state="detached")
    # The assembly's lines sit under its name; none of them claims to be entered by hand.
    page.wait_for_selector("#lines-custom")
    header = page.locator('#lines-custom tr[data-assembly-group="cc_ac_pad"]')
    assert header.count() == 1, page.inner_text("#lines-custom")
    assert "Concrete pad for an AC unit" in header.inner_text()
    assert "entered by hand" not in page.inner_text("#lines-custom")
    # A line added by hand joins the section below the group and still says so.
    w.click("#add-line summary", "#line-desc", "open + Add a line by hand", "Estimate")
    w.type("#line-desc", "Dumpster rental")
    w.type("#line-cost", "450")
    w.click("#line-add", None, "press Add the line", "Estimate, add a line by hand")
    page.wait_for_selector("#lines-custom >> text=Dumpster rental")
    assert page.inner_text("#lines-custom").count("entered by hand") == 1
    assert page.locator('#lines-custom tr[data-assembly-group="cc_ac_pad"]').count() == 1
    w.reached("assembly name on the estimate")
