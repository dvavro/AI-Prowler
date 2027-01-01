"""What Lexi sends to the AI on this PC, in the order that lets it remember (2026-12-31, the owner: "Since we added Qwen4 Lexi is very slow").

An AI company reads 8,000 tokens in a blink. A PC needs 15 to 30 seconds for them, and it keeps only what stays the same from the very first
word. Her page and the tools that fit the question were in front of the question, and changed with each one, so all of it was read again every
time. Here the front is always the same: who she is, her own abilities, the few tools that are always there, and use_tool. What changes comes
after the question: the page, and the tools that fit, in short. The PC then reads a few hundred tokens instead of 8,000.

pack() turns what the loop has into what is sent, unpack() turns use_tool back into the tool it names. Nothing else in Lexi knows about it:
the checks, the approvals and the limits get the same calls as from any AI. Pure functions."""
from __future__ import annotations

import json
import re

WHERE = "\nCurrent app: "              # actions._system: from here on it's about the page they are on
USE = "use_tool"
USE_TOOL = {"name": USE, "description": "Run one of the AI-Prowler tools listed under TOOLS after the user's words, or added by lexi_find_tools. Give its exact "
                                        "name, and its arguments as the list shows them. A * marks what it needs.",
            "parameters": {"type": "object", "properties": {"name": {"type": "string", "description": "The tool's exact name."},
                                                            "arguments": {"type": "object", "description": "Its arguments. {} for none."}},
                           "required": ["name", "arguments"]}}
ADDED = "Added tools: "                # actions._loop's answer to lexi_find_tools
SAY = 260                              # of a tool's description
FIT = 18                               # tools for one question, the six that are always there included; lexi_find_tools adds more


def _kind(p: dict) -> str:
    if p.get("enum"):
        return "|".join(str(x) for x in p["enum"][:12])
    one = p.get("type") or next((x.get("type") for x in p.get("anyOf") or [] if x.get("type") not in (None, "null")), "")
    return {"string": "text", "integer": "number", "boolean": "true|false", "array": "list", "object": "object"}.get(one, one or "text")


def _short(text, limit: int = SAY) -> str:
    """The first sentences of a tool's description, without its headings."""
    t = re.split(r"\n\s*(?:Args|Returns|Parameters|Voice examples|Example)", str(text or ""))[0]
    t = re.sub(r"\s+", " ", re.sub(r"[═─*#`]+", " ", t)).strip()
    if len(t) <= limit:
        return t
    cut = t[:limit]
    end = max(cut.rfind(". "), cut.rfind("; "))
    return cut[:end + 1] if end > 80 else cut.rsplit(" ", 1)[0] + "..."


def line(fn: dict) -> str:
    """One tool in one line: create_job(customer*: text, date: text) - Make a new job."""
    p = fn.get("parameters") or {}
    need = set(p.get("required") or [])
    args = ", ".join(f"{k}{'*' if k in need else ''}: {_kind(v if isinstance(v, dict) else {})}" for k, v in (p.get("properties") or {}).items())
    return f"- {fn['name']}({args}) - {_short(fn.get('description'))}"


def _always(name: str, core) -> bool:
    return name.startswith("lexi_") or name in core


def pack(system: str, messages: list, fns: list, core=()) -> tuple:
    """(messages with the system's words first, the tools to send). messages are in the "chat completions" form; none of them is changed."""
    front, _, where = system.partition(WHERE)
    fixed = sorted((f for f in fns if _always(f["name"], core)), key=lambda f: f["name"])
    others = {f["name"]: f for f in fns if not _always(f["name"], core)}
    out, told = [{"role": "system", "content": front.rstrip()}], set()
    turns = [dict(m) for m in messages]
    for m in turns:                                # what lexi_find_tools added is explained where it was added
        if m.get("role") == "tool" and str(m.get("content") or "").startswith(ADDED):
            new = [n for n in str(m["content"])[len(ADDED):].split(", ") if n in others and n not in told]
            told |= set(new)
            m["content"] = "Added tools. Run one with use_tool:\n" + "\n".join(line(others[n]) for n in new)
    last = max((i for i, m in enumerate(turns) if m.get("role") == "user" and isinstance(m.get("content"), str)), default=None)
    note = (["[Where they are now: " + where.strip() + "]"] if where.strip() else [])
    rest = [f for n, f in others.items() if n not in told]
    if rest:
        note.append("[TOOLS that may fit, run with use_tool:\n" + "\n".join(line(f) for f in rest) + "]")
    if note:
        text = "\n\n".join(note)
        if last is None:
            turns.append({"role": "user", "content": text})
        else:
            turns[last]["content"] = turns[last]["content"] + "\n\n" + text
    return out + turns, fixed + [USE_TOOL]


def unpack(calls: list) -> list:
    """use_tool(name, arguments) as the call it stands for. One without a name is told what's missing; nothing is run for it."""
    out = []
    for c in calls:
        if c.get("name") != USE or c.get("bad"):
            out.append(c)
            continue
        a = c.get("args") or {}
        name, args = str(a.get("name") or "").strip(), a.get("arguments")
        if args is None:                           # written beside the name instead of inside "arguments"
            args = {k: v for k, v in a.items() if k != "name"}
        if isinstance(args, str):
            try:
                args = json.loads(args or "{}")
            except ValueError:
                args = None
        bad = "" if name and name != USE and isinstance(args, dict) else \
            'use_tool needs "name", one of the listed tools, and "arguments", a JSON object. Nothing was run. Send the call again'
        out.append({**c, "name": name or USE, "args": args if isinstance(args, dict) else {}, "bad": bad})
    return out
