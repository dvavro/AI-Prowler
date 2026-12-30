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


# People's private records and phone calls: shown on the screen, never read out loud.
SCREEN_ONLY = frozenset({
    "hr_get_employee", "hr_list_employees", "hr_list_tasks", "hr_get_task_digest", "hr_list_documents", "hr_verify_document",
    "hr_get_form", "hr_get_report", "hr_create_employee", "hr_update_employee", "hr_initiate_termination", "hr_restore_employee",
    "hr_agent", "get_call_transcript", "crm_credentials",
    "hr_my_time_off", "hr_my_time_off_request", "hr_my_hours", "hr_my_info", "hr_my_message"})
SCREEN_ONLY_WORDS = "That's private, so I'll show it on your screen and not read it out loud."
SCREEN_ONLY_CARD = "Before I do that, please check the card on your screen."

# These need eyes on a drawing, or a place picked on it: she opens the app there. Everything else she does herself.
NEEDS_EYES = frozenset({
    "plan_get_sheet_image", "plan_get_crop", "plan_upload", "plan_scale_from_dimension", "review_highlight", "symbol_define",
    "symbol_find_similar", "takeoff_manual", "takeoff_import", "takeoff_edit"})


def spoken_needs_card(meta: dict, mode: str) -> bool:
    """Heard, not typed, a change to one of these is shown on a card before it runs: speech can be misheard."""
    return mode in ("voice", "both") and (meta or {}).get("effect") != "read-only" and \
        not ((meta or {}).get("lexi_offered") or {}).get("voice", True)


def is_offered(name: str, *, mode: str = "printed", role: str = "staff",
               phase: int = 1, path=None, install_mode=None) -> bool:
    """Server-side offering check: class, role, and phase all gate.
    install_mode ("personal" / "server", 2026-12-23): also only tools that
    kind of install has, and on a server the stricter server roles."""
    t = get_tool(name, path)
    if t is None:
        return False  # unknown tool: default deny
    # The same tools talking or typing (David, 2026-12-25: "one and two"). What a tool's voice flag still decides: a change
    # asked for by voice gets a card first (spoken_needs_card), and private results are shown, not read out (SCREEN_ONLY).
    if not any(t["lexi_offered"].values()):
        return False
    role_min = t["role_min"]
    if install_mode:
        if t.get("modes") and install_mode not in t["modes"]:
            return False
        if install_mode == "server":
            from . import server_limits
            if name in server_limits.SERVER_NEVER:
                return False
            if role == "field_crew":
                return name in server_limits.CREW_TOOLS and t["phase_available"] is not None and t["phase_available"] <= phase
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
