"""Lexi tool policy registry (Sprint 0).

Machine-readable policy for every MCP tool, generated into
policy_data.json from 'Tool Classification - Voice and B0.md' (399 tools)
plus David's 97 rulings, cross-checked against mcp_tool_catalog (431
tools at generation; tools added after classification are default-deny
'unclassified' entries). Unknown tools are never offered.
"""
from __future__ import annotations

import json
from pathlib import Path

_DATA = Path(__file__).with_name("policy_data.json")
_cache = None

ROLE_RANK = {"field_crew": 0, "staff": 1, "manager": 2, "owner": 3}
TAP_REQUIRED_ABOVE_USD = 500


def load_registry(path=None) -> dict:
    global _cache
    if path is None and _cache is not None:
        return _cache
    data = json.loads(Path(path or _DATA).read_text(encoding="utf-8"))
    if path is None:
        _cache = data
    return data


def tools_by_name(path=None) -> dict:
    return {t["name"]: t for t in load_registry(path)["tools"]}


def get_tool(name: str, path=None):
    return tools_by_name(path).get(name)


def is_offered(name: str, *, mode: str = "printed", role: str = "staff",
               phase: int = 1, path=None, install_mode=None) -> bool:
    """Server-side offering check: class, role, and phase all gate.
    install_mode ("personal" / "server", 2026-12-23): also only tools that
    kind of install has, and on a server the stricter server roles."""
    t = get_tool(name, path)
    if t is None:
        return False  # unknown tool: default deny
    channel = "voice" if mode in ("voice", "both") else "printed"
    if not t["lexi_offered"].get(channel):
        return False
    role_min = t["role_min"]
    if install_mode:
        if t.get("modes") and install_mode not in t["modes"]:
            return False
        if install_mode == "server":
            from . import server_limits
            if name in server_limits.SERVER_NEVER:
                return False
            role_min = server_limits.tool_role_min(name, role_min)
    if ROLE_RANK.get(role, -1) < ROLE_RANK.get(role_min, 99):
        return False
    if t["phase_available"] is None or t["phase_available"] > phase:
        return False
    return True


def offered_tools(*, mode: str = "printed", role: str = "staff",
                  phase: int = 1, path=None, install_mode=None) -> list:
    return [t for t in load_registry(path)["tools"]
            if is_offered(t["name"], mode=mode, role=role, phase=phase, path=path,
                          install_mode=install_mode)]


def validate_registry(path=None) -> list:
    """Return a list of policy errors; empty means the Sprint 0 gate holds."""
    errors = []
    reg = load_registry(path)
    seen = set()
    for t in reg["tools"]:
        n = t["name"]
        if n in seen:
            errors.append(f"duplicate tool {n}")
        seen.add(n)
        for field in ("voice_class", "effect", "confirmation", "fencing",
                      "role_min", "phase_available", "lexi_offered", "hints"):
            if field not in t:
                errors.append(f"{n}: missing {field}")
        if t["effect"] == "destructive" and t["hints"].get("read_only"):
            errors.append(f"{n}: destructive tool marked read-only")
        if t["effect"] in ("destructive", "state-modifying", "unknown") \
                and t["hints"].get("read_only"):
            errors.append(f"{n}: non-read-only effect with readOnlyHint")
        if t["confirmation"] == "never" and any(t["lexi_offered"].values()):
            errors.append(f"{n}: confirmation=never but offered")
        if t["voice_class"] == "not-for-voice" and t["lexi_offered"].get("voice"):
            errors.append(f"{n}: not-for-voice but offered by voice")
        if t["voice_class"] == "unclassified" and any(t["lexi_offered"].values()):
            errors.append(f"{n}: unclassified but offered")
        if t["effect"] == "destructive" and t["confirmation"] not in ("tap_required", "never"):
            errors.append(f"{n}: destructive without tap/never confirmation")
        if t["outsider_text"] and t["fencing"] == "none":
            errors.append(f"{n}: outsider text without fencing")
    if reg.get("tool_count") != len(reg["tools"]):
        errors.append("tool_count does not match tools list")
    return errors
