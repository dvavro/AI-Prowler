"""Zip lookup: Zippopotam answers, the cache, failures, and address parsing.

The HTTP call is mocked: no real network in tests. A cache hit never touches
the network; an unreachable API returns None and the review carries on.
"""
import json
import urllib.error
import urllib.request
from datetime import date

import pytest

from estimator.estimating import zip_lookup as zl

NOW = "2026-11-18T10:00:00+00:00"
NSB = {"country": "United States", "country abbreviation": "US", "post code": "32168",
       "places": [{"place name": "New Smyrna Beach", "longitude": "-80.9584", "latitude": "29.0247",
                   "state": "Florida", "state abbreviation": "FL"}]}


class _Resp:
    def __init__(self, payload):
        self._b = json.dumps(payload).encode()

    def read(self):
        return self._b

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False


FCC_VOLUSIA = {"Block": {"FIPS": "121270910011000"}, "County": {"FIPS": "12127", "name": "Volusia"},
               "State": {"FIPS": "12", "code": "FL", "name": "Florida"}, "status": "OK"}
NSB_OUT = {"zip": "32168", "city": "New Smyrna Beach", "state": "Florida", "state_abbr": "FL",
           "latitude": "29.0247", "longitude": "-80.9584", "county": "Volusia County", "county_fips": "12127"}


def _url(url):
    return url.full_url if hasattr(url, "full_url") else str(url)


@pytest.fixture
def http(monkeypatch):
    """urlopen answers Zippopotam with New Smyrna Beach and the FCC with Volusia, and records every call."""
    calls = []

    def fake(url, timeout=None):
        calls.append(_url(url))
        return _Resp(FCC_VOLUSIA if "geo.fcc.gov" in _url(url) else NSB)

    monkeypatch.setattr(urllib.request, "urlopen", fake)
    return calls


def test_lookup_returns_city_state_and_county(http):
    """2026-12-01 (David: the inspection works across all 50 states): the county comes from the FCC, by the
    zip's center point."""
    assert zl.lookup_zip("32168") == NSB_OUT
    assert "api.zippopotam.us/us/32168" in http[0] and len(http) == 2
    assert "geo.fcc.gov" in http[1] and "latitude=29.024700" in http[1] and "longitude=-80.958400" in http[1]


def test_second_lookup_comes_from_the_cache(db, http):
    first = zl.lookup_zip("32168", db)
    second = zl.lookup_zip("32168", db)
    assert first == second == NSB_OUT
    assert len(http) == 2                                   # the second call never touched the network
    row = db.execute("SELECT city, state_abbr, county, county_fips FROM zip_cache WHERE zip_code = '32168'").fetchone()
    assert tuple(row) == ("New Smyrna Beach", "FL", "Volusia County", "12127")


def test_cached_zip_never_touches_the_network(db, monkeypatch):
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, latitude, longitude, county, county_fips,"
               " looked_up_at) VALUES ('32168', 'New Smyrna Beach', 'Florida', 'FL', '29.0247', '-80.9584',"
               " 'Volusia County', '12127', ?)", (NOW,))

    def boom(url, timeout=None):
        raise AssertionError("a cached zip must not call the API")

    monkeypatch.setattr(urllib.request, "urlopen", boom)
    assert zl.lookup_zip("32168", db) == NSB_OUT


def test_a_zip_cached_before_the_county_gets_it_once(db, http):
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, looked_up_at)"
               " VALUES ('32168', 'New Smyrna Beach', 'Florida', 'FL', ?)", (NOW,))
    assert zl.lookup_zip("32168", db) == NSB_OUT
    assert zl.lookup_zip("32168", db) == NSB_OUT and len(http) == 2      # once, then from the cache


def test_an_old_cached_zip_still_works_offline(db, monkeypatch):
    db.execute("INSERT INTO zip_cache (zip_code, city, state, state_abbr, looked_up_at)"
               " VALUES ('32168', 'New Smyrna Beach', 'Florida', 'FL', ?)", (NOW,))

    def down(url, timeout=None):
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(urllib.request, "urlopen", down)
    out = zl.lookup_zip("32168", db)
    assert (out["city"], out["state_abbr"], out["county"]) == ("New Smyrna Beach", "FL", None)


def test_the_county_service_down_still_gives_the_place(db, monkeypatch):
    calls = []

    def half(url, timeout=None):
        calls.append(_url(url))
        if "geo.fcc.gov" in _url(url):
            raise urllib.error.URLError("down")
        return _Resp(NSB)

    monkeypatch.setattr(urllib.request, "urlopen", half)
    out = zl.lookup_zip("32168", db)
    assert out["city"] == "New Smyrna Beach" and out["county"] is None
    zl.lookup_zip("32168", db)
    assert sum("geo.fcc.gov" in c for c in calls) == 2      # no county cached, so it's asked again next time


@pytest.mark.parametrize("name, want", [("Volusia", "Volusia County"), ("Orleans Parish", "Orleans Parish"),
                                        ("Anchorage Municipality", "Anchorage Municipality"),
                                        ("Richmond city", "Richmond city")])
def test_county_names_read_naturally(monkeypatch, name, want):
    monkeypatch.setattr(urllib.request, "urlopen",
                        lambda url, timeout=None: _Resp({"County": {"FIPS": "1", "name": name}, "status": "OK"}))
    assert zl.lookup_county("29.0", "-81.0")["county"] == want
    assert zl.lookup_county(None, "-81.0") is None


def test_unknown_zip_returns_none(monkeypatch):
    def missing(url, timeout=None):
        raise urllib.error.HTTPError(url, 404, "Not Found", {}, None)

    monkeypatch.setattr(urllib.request, "urlopen", missing)
    assert zl.lookup_zip("99999") is None


def test_unreachable_api_returns_none(monkeypatch):
    def down(url, timeout=None):
        raise urllib.error.URLError("no route to host")

    monkeypatch.setattr(urllib.request, "urlopen", down)
    assert zl.lookup_zip("32168") is None


@pytest.mark.parametrize("bad", ["", "123", "123456", "abcde", "3216a", "  ", None])
def test_bad_zip_rejected_before_any_network_call(bad, http):
    assert zl.lookup_zip(bad) is None
    assert http == []


def test_parse_zip_from_address():
    assert zl.parse_zip_from_address("1500 Shadow Pines Dr, New Smyrna Beach, FL 32168") == "32168"
    assert zl.parse_zip_from_address("12 Oak St") is None
    assert zl.parse_zip_from_address("") is None
    assert zl.parse_zip_from_address(None) is None
    # several 5-digit numbers: the last one wins (the zip is conventionally last)
    assert zl.parse_zip_from_address("Suite 12345, 67890 Main St, Anytown 32168") == "32168"


def test_code_edition_florida_switches_on_dec_31_2026():
    assert zl.code_edition("FL", "roofing", date(2026, 6, 1)) == {
        "edition": "8th Edition", "code": "Florida Building Code 8th Edition",
        "note": "Florida Building Code 8th Edition in effect until December 30, 2026."}
    assert zl.code_edition("FL", "roofing", date(2026, 12, 30))["edition"] == "8th Edition"
    assert zl.code_edition("FL", "roofing", date(2026, 12, 31)) == {
        "edition": "9th Edition", "code": "Florida Building Code 9th Edition",
        "note": "Florida Building Code 9th Edition in effect from December 31, 2026."}
    assert zl.code_edition("fl", "framing", "2026-11-18")["edition"] == "8th Edition"


def test_code_edition_plumbing_and_hvac_get_their_own_codes():
    assert zl.code_edition("FL", "plumbing", date(2026, 11, 18)) == {
        "edition": "8th Edition", "code": "Florida Plumbing Code 8th Edition",
        "note": "Florida Plumbing Code 8th Edition in effect until December 30, 2026."}
    assert zl.code_edition("FL", "plumbing", date(2027, 1, 1))["code"] == "Florida Plumbing Code 9th Edition"
    assert zl.code_edition("FL", "hvac", date(2026, 11, 18))["code"] == "Florida Mechanical Code 8th Edition"
    assert zl.code_edition("FL", "hvac", date(2027, 1, 1))["code"] == "Florida Mechanical Code 9th Edition"


def test_code_edition_electrical_delegates_to_the_nec():
    assert zl.code_edition("FL", "electrical", date(2026, 11, 18)) == zl.nec_edition("FL", date(2026, 11, 18))
    assert zl.code_edition("FL", "electrical", date(2026, 11, 18))["edition"] == "2020"
    assert zl.code_edition("FL", "electrical", date(2027, 1, 1))["edition"] == "2023"


def test_code_edition_unknown_state_is_a_fallback():
    for state in ("GA", "TX", "", None):
        out = zl.code_edition(state, "roofing", date(2026, 11, 18))
        assert out["edition"] is None and out["code"] is None
        assert "not in the local table" in out["note"] and "AHJ" in out["note"]
    assert zl.code_edition("GA", "electrical") == zl.nec_edition("GA")
