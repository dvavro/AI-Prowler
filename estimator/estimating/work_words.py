"""What a project is made of, in the owner's words: trades (construction) and services (2026-12-29: "I notice it says 1 trade, but this is a
service quote, it should track both")."""
from __future__ import annotations


def _reg(registry=None):
    from estimator.modules import get_registry
    return registry or get_registry()


def kinds(ids, registry=None) -> dict:
    """{module id: "service" | "construction"}; lines added by hand are neither."""
    mods = _reg(registry).modules
    return {i: mods[i].category for i in ids if i in mods and i != "custom"}


def count(ids, registry=None) -> str:
    """"1 service", "2 trades", "1 trade and 2 services"."""
    k = list(kinds(dict.fromkeys(ids), registry).values())
    services = k.count("service")
    trades = len(k) - services
    said = [f"{n} {w}{'' if n == 1 else 's'}" for n, w in ((trades, "trade"), (services, "service")) if n]
    return " and ".join(said) or "0 trades"


def heading(ids, registry=None) -> str:
    k = set(kinds(ids, registry).values())
    return "Services" if k == {"service"} else "Trades and services" if "service" in k else "Trades"
