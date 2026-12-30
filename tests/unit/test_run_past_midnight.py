"""A full run that starts before midnight and ends after it (2026-12-29/30): a test file's TODAY must be the day the
test runs, not the day the run started. The shared fixture _today_is_today in tests/conftest.py takes care of it."""
import datetime as dt
import types

import pytest

pytest_plugins = ()


def _run(shared, module):
    fixture = shared._today_is_today
    fn = getattr(fixture, "_get_wrapped_function", lambda: getattr(fixture, "__wrapped__", None))()
    for _ in fn(types.SimpleNamespace(module=module)):
        pass


@pytest.fixture()
def shared(request):
    """tests/conftest.py as pytest loaded it."""
    for p in request.config.pluginmanager.get_plugins():
        if hasattr(p, "_today_is_today") and hasattr(p, "_RUN_STARTED_ON"):
            return p
    raise AssertionError("tests/conftest.py isn't loaded")


def test_today_moves_on_when_the_run_goes_past_midnight(shared, monkeypatch):
    yesterday = dt.date.today() - dt.timedelta(days=1)
    monkeypatch.setattr(shared, "_RUN_STARTED_ON", yesterday)
    m = types.SimpleNamespace(TODAY=yesterday)
    _run(shared, m)
    assert m.TODAY == dt.date.today()


def test_a_fixed_date_stays(shared, monkeypatch):
    monkeypatch.setattr(shared, "_RUN_STARTED_ON", dt.date.today() - dt.timedelta(days=1))
    for fixed in (dt.date(2026, 3, 1), "2026-03-01"):
        m = types.SimpleNamespace(TODAY=fixed)
        _run(shared, m)
        assert m.TODAY == fixed
    _run(shared, types.SimpleNamespace())           # a file without a TODAY
