"""The HR app never emails a reserved test domain (2026-12-01, David: "why do I keep getting this email error from
the HR app?" - test employees left on the server had example.com addresses, and every overnight reminder bounced
back to the owner's inbox)."""
import sys
import types

import pytest

import hr_scheduler as hs


@pytest.mark.parametrize("addr", [
    "ztest+hrtest@example.com", "ZTEST.HF1.CD9C23+hrtest@Example.COM", "a@example.net", "a@example.org",
    "a@mail.example.com", "a@shop.test", "a@nowhere.invalid", "a@box.example", "a@localhost", "a@dev.localhost",
    "Pat <pat@example.com>"])
def test_reserved_test_domains_are_undeliverable(addr):
    assert hs.is_undeliverable_address(addr), addr


@pytest.mark.parametrize("addr", [
    "david.vavro1@gmail.com", "vicki@example-company.com", "a@examples.com", "a@mytest.com", "a@contest.org",
    "", None, "not-an-address"])
def test_real_addresses_are_not_blocked(addr):
    assert not hs.is_undeliverable_address(addr), addr


def test_send_mail_skips_a_test_address_and_sends_a_real_one(monkeypatch):
    sent = []
    fake = types.ModuleType("ai_prowler_mcp")
    fake.send_email = lambda to, subject, body: sent.append(to)
    monkeypatch.setitem(sys.modules, "ai_prowler_mcp", fake)
    assert hs._send_mail("Overdue task", "<p>x</p>", "ztest+hrtest@example.com") is False
    assert sent == []                                               # nothing went out, so nothing bounces
    assert hs._send_mail("Overdue task", "<p>x</p>", "owner@vavrofieldservices.com") is True
    assert sent == ["owner@vavrofieldservices.com"]
