"""Human-style Estimator tests (Set A) - spec "AI-Prowler Estimator - Human-Style Test Plan (Playwright)".

    run_tests_estimator.bat human                 all of them, headless
    run_tests_estimator.bat human --watch         a visible, slowed-down browser
    run_tests_estimator.bat human --modules-only  just the golden walk-throughs (§5.1)

They reuse the browser harness (tests\\estimator\\browser\\conftest.py: their own web server on a free port and a
throwaway data folder per test) and add the sandbox guard (§3): nothing runs against the real install or port 8770.
Without the human track (ESTIMATOR_BROWSER=1) every test here is skipped, so the normal runs stay fast.
At the end of a run that walked anything, test_logs\\human\\<run>\\UX findings.md is written (§5.4).
"""
import importlib.util
import sys
from pathlib import Path

import pytest

HERE = Path(__file__).resolve().parent
BROWSER = HERE.parent / "browser"
for p in (HERE, BROWSER):
    if str(p) not in sys.path:
        sys.path.insert(0, str(p))

import human  # noqa: E402

# The browser harness's fixtures, loaded from its conftest (it isn't a package).
_spec = importlib.util.spec_from_file_location("estimator_browser_harness", BROWSER / "conftest.py")
_harness = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_harness)
browser = _harness.browser
site = _harness.site


@pytest.fixture(autouse=True)
def sandbox_guard(estimator_sandbox):
    """§3: refuse a data folder that isn't the throwaway one (checked before any page opens)."""
    human.check_sandbox(data_dir=str(estimator_sandbox))


@pytest.fixture
def page(browser, site):
    human.check_sandbox(base_url=site)                       # never the real app's port 8770
    yield from _harness._watched_page(browser, site, viewport={"width": 1400, "height": 950}, locale="en-US")


@pytest.fixture
def phone(browser, site):
    human.check_sandbox(base_url=site)
    yield from _harness._watched_page(browser, site, viewport={"width": 390, "height": 844}, has_touch=True,
                                      is_mobile=True, device_scale_factor=2, locale="en-US")


def pytest_sessionfinish(session, exitstatus):
    if human.RUN.walks:
        path = human.RUN.write()
        tr = session.config.pluginmanager.get_plugin("terminalreporter")
        if tr:
            tr.write_line(f"[human] UX findings: {path}")
