"""2026-12-26: beside the AI-Prowler window Lexi opened the Service Desk at http://127.0.0.1:8000/desk/ instead of the address on
the Small Business tab."""
import io
import urllib.error
from types import SimpleNamespace

import pytest

from lexi import app_address as aa

REAL_DOMAIN = aa.domain


@pytest.fixture(autouse=True)
def fresh(monkeypatch):
    monkeypatch.setattr(aa, "_state", {"domain": "", "ok": True, "at": 0.0})
    monkeypatch.setattr(aa.threading, "Thread", lambda target, args, **kw: SimpleNamespace(start=lambda: target(*args)))


def test_the_small_business_address_is_used(monkeypatch):
    monkeypatch.setattr(aa, "domain", lambda: "shop.example.com")
    monkeypatch.setattr(aa, "answers", lambda d: True)
    assert aa.base() == "https://shop.example.com"


def test_no_internet_means_this_pc_and_it_comes_back_by_itself(monkeypatch):
    up = [False]
    clock = [1000.0]
    monkeypatch.setattr(aa.time, "monotonic", lambda: clock[0])
    monkeypatch.setattr(aa, "domain", lambda: "shop.example.com")
    monkeypatch.setattr(aa, "answers", lambda d: up[0])
    aa.base()
    assert aa.base() == ""
    up[0] = True
    assert aa.base() == ""                       # not asked again every time
    clock[0] += aa.CHECK_EVERY + 1
    aa.base()
    assert aa.base() == "https://shop.example.com"


def test_none_set_up_or_not_an_address(monkeypatch):
    import setup_wizard
    for bad in ("", "javascript:alert(1)", "a.com/x?y", "nodots"):
        monkeypatch.setattr(setup_wizard, "tunnel_domain", lambda bad=bad: bad)
        assert REAL_DOMAIN() == ""
    monkeypatch.setattr(setup_wizard, "tunnel_domain", lambda: "shop.example.com")
    assert REAL_DOMAIN() == "shop.example.com"


@pytest.mark.parametrize("code,ok", [(403, True), (404, True), (502, False), (530, False)])
def test_a_secure_link_that_is_down_doesnt_count(monkeypatch, code, ok):
    def refuse(req, timeout):
        assert req.full_url == "https://shop.example.com/health"
        raise urllib.error.HTTPError(req.full_url, code, "x", {}, io.BytesIO())
    monkeypatch.setattr(aa.urllib.request, "urlopen", refuse)
    assert aa.answers("shop.example.com") is ok


def test_no_connection(monkeypatch):
    def down(req, timeout):
        raise urllib.error.URLError("no internet")
    monkeypatch.setattr(aa.urllib.request, "urlopen", down)
    assert aa.answers("shop.example.com") is False
