"""§8 step 8 — coverage check: every nav screen, page, role and module has a human test.

The universes come from the app itself, so adding a screen, page, role or
module without a human test fails this test:
* screens: ``estimator.api.nav.SCREENS`` (the left menu, all roles);
* pages: ``estimator.api.nav.PAGES`` (opened from a screen, not the menu);
* roles: ``estimator.api.nav.ALL`` (four roles: owner, manager, staff, field crew);
* modules: the module registry (``REG.list()``).

COVERAGE maps each item to the human test file(s) that open it in the
browser. Each entry was checked by reading the test — a file that only
mentions a route in a comment does not count; the walk has to open the
screen or page (by the nav, a link, or goto) and read something off it.
The test also asserts every mapped file exists, so a renamed or deleted
walk fails here instead of silently dropping coverage.

The four pages below once had no walk (step 8 found them); their walks
were built 2026-12-06 (test_human_quick.py, test_human_quantities.py,
test_human_revision.py, test_human_ai_log.py) and are registered in
COVERAGE like the rest.
Runs on every track (no browser needed).
"""
from pathlib import Path

from estimator.api import nav
from estimator.modules import get_registry

REG = get_registry()
HERE = Path(__file__).parent

ROLES = "test_human_roles.py"
MODULES = "test_human_modules.py"

# (kind, id) -> human test file(s) that open it in the browser.
COVERAGE = {
    # Screens — the roles walk opens every screen in each role's menu
    # (test_human_every_role_opens_its_menu, parametrised over nav.ALL).
    ("screen", "quick"): (MODULES,),
    ("screen", "jobs"): (ROLES,),
    ("screen", "dashboard"): (ROLES,),
    ("screen", "projects"): (ROLES,),
    ("screen", "plans"): (ROLES,),
    ("screen", "takeoffs"): (ROLES,),
    ("screen", "reviews"): (ROLES,),
    ("screen", "estimates"): (ROLES,),
    ("screen", "bids"): (ROLES,),
    ("screen", "bid_packages"): (ROLES, "test_human_bid_packages.py"),
    ("screen", "price_book"): (ROLES,),
    ("screen", "symbol_library"): (ROLES,),
    ("screen", "agents"): (ROLES,),
    ("screen", "reports"): (ROLES,),
    ("screen", "settings"): (ROLES,),
    ("screen", "help"): (ROLES,),
    # The markup seat's only screen (Pat signs in as markup, opens it,
    # opens a plan set and a sheet, comments, sees no price).
    # Pages — opened from a screen, not the menu.
    ("page", "project"): ("test_human_assemblies.py", "test_human_plans.py"),
    ("page", "project_plans"): ("test_human_workspace.py",),
    ("page", "project_symbols"): ("test_human_workspace.py",),
    ("page", "project_quotes"): ("test_human_workspace.py",),
    ("page", "quick"): ("test_human_quick.py",),
    ("page", "start"): ("test_human_assemblies.py",),
    ("page", "jobs"): (ROLES,),
    ("page", "job"): (MODULES,),
    ("page", "bid"): ("test_human_bids.py",),
    ("page", "guide"): ("test_human_help.py",),
    ("page", "plan_set"): ("test_human_plans.py", "test_human_import.py"),
    ("page", "sheet"): ("test_human_plans.py", "test_human_collab.py"),
    ("page", "takeoff"): ("test_human_takeoff.py", "test_human_symbols.py"),
    ("page", "estimate"): ("test_human_estimate.py",),
    ("page", "symbol_review"): ("test_human_symbols.py",),
    ("page", "quantities"): ("test_human_quantities.py",),
    ("page", "mobile_reviews"): ("test_human_mobile.py",),
    ("page", "revision"): ("test_human_revision.py",),
    ("page", "ai_log"): ("test_human_ai_log.py",),
    ("page", "assemblies"): ("test_human_assemblies.py",),
    ("page", "plan_estimate"): ("test_human_plan_estimate.py",),
    # Roles — the roles walk is parametrised over nav.ALL (four roles).
    ("role", "owner"): (ROLES,),
    ("role", "manager"): (ROLES,),
    ("role", "staff"): (ROLES,),
    ("role", "field"): (ROLES,),
}

# Modules — every module in the registry is walked by test_human_modules.py
# (its gate test, test_every_module_has_golden_cases, proves each one has
# a golden case and the browser list covers the whole registry).
for _m in REG.list():
    COVERAGE[("module", _m.id)] = (MODULES,)


def _universe():
    screens = [s["id"] for s in nav.SCREENS]
    pages = [p["id"] for p in nav.PAGES]
    roles = list(nav.ALL)
    modules = [m.id for m in REG.list()]
    return screens, pages, roles, modules


def test_coverage_every_screen_page_and_role_has_a_human_test():
    """§8 step 8: nothing in the app is without a human test."""
    screens, pages, roles, modules = _universe()
    missing = []
    for kind, ids in (("screen", screens), ("page", pages), ("role", roles)):
        for item in ids:
            if (kind, item) not in COVERAGE:
                missing.append(f"{kind} {item}")
    assert not missing, (
        "no human test for: " + "; ".join(missing)
        + " — add a walk that opens it, then add it to COVERAGE above"
    )


def test_coverage_every_module_has_a_human_test():
    """§8 step 8: every module in the registry is walked by test_human_modules.py.

    The gate test there (test_every_module_has_golden_cases) proves each
    module has a golden case and the browser list covers the whole registry.
    """
    _, _, _, modules = _universe()
    assert modules, "the registry is empty"
    gate = (HERE / MODULES).read_text(encoding="utf-8")
    assert "def test_every_module_has_golden_cases" in gate, (
        f"{MODULES} lost its gate test — the per-module coverage proof is gone"
    )
    missing = [m for m in modules if ("module", m) not in COVERAGE]
    assert not missing, (
        "no human test for modules: " + ", ".join(missing)
        + " — add a golden case and a walk, then add it to COVERAGE above"
    )


def test_coverage_every_mapped_file_exists():
    """A renamed or deleted walk fails here instead of silently dropping coverage."""
    missing = sorted({f for files in COVERAGE.values() for f in files if not (HERE / f).is_file()})
    assert not missing, f"COVERAGE names test files that do not exist: {missing}"
    bad = sorted({f for files in COVERAGE.values() for f in files if not f.startswith("test_") or not f.endswith(".py")})
    assert not bad, f"COVERAGE names files that are not human tests: {bad}"
