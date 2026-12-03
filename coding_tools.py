"""
coding_tools.py
===============
Coding tools for Claude, Muse, or Grok working on code through AI-Prowler
(v10.0.0, 2026-12-03, David). Personal installs only: every tool here is in
ai_prowler_mcp._TIER_A_SUPPRESSED, so none of them is registered in server mode.

What is here, and why:

  apply_patch          Edit a file with a unified diff. Context lines are
                       checked, the file's encoding / line endings / BOM are
                       kept byte for byte, and a uniform indentation slip in
                       the patch (the tool-call padding bug that breaks
                       str_replace_in_file and line_replace_in_file) is
                       detected and corrected. A .py edit that would stop
                       the file parsing is refused. All hunks or nothing.
  run_tests            Targeted pytest run with a short summary (counts, the
                       first failure, duration). Refuses a full regression
                       unless full=True. GUI E2E paths default to --human.
  tests_for_file       Which test files cover a source file / symbol.
  find_definition      Where a Python (or JS) symbol is defined.
  find_references      Every place a symbol is used (AST for .py, word match
                       for .js/.html/.bat/.iss).
  call_graph           Callers and callees of a Python function.
  git_status / git_diff / git_log / git_blame   Read-only git.
  checkpoint_files / list_checkpoints / rollback_checkpoint
                       Snapshot files before a risky change, restore later.
  tail_log             Tail AI-Prowler's own logs (mcp_server, startup, audit).
  http_probe           Hit a localhost endpoint after a change.
  pwa_check            Headless Playwright load of a localhost page: console
                       errors, page errors, failed requests, a screenshot.
  project_overview     One-call map of a project + its coding notes file.

Design: this module never imports ai_prowler_mcp (no circular import). It is
handed a hooks object by register(mcp, hooks) that supplies AI-Prowler's own
allowlist checks, backup, write counter, atomic writer and re-index scheduler,
so every write here goes through exactly the same gates as str_replace_in_file.
Tests call set_hooks() with a fake and use the *_impl functions directly.
"""

from __future__ import annotations

import ast
import datetime as _dt
import difflib
import hashlib
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Optional

_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

_H: Optional[SimpleNamespace] = None


def set_hooks(hooks) -> None:
    global _H
    _H = hooks


def _hooks():
    if _H is None:
        raise RuntimeError("coding_tools hooks not set — call register() or set_hooks() first")
    return _H


def _python_exe() -> str:
    h = _H
    if h is not None and getattr(h, "python_exe", None):
        return h.python_exe
    cand = os.path.join(os.environ.get("LocalAppData", ""), "Programs", "Python", "Python311", "python.exe")
    return cand if os.path.isfile(cand) else sys.executable


def _split_list(value: str) -> list:
    """Split a comma / semicolon / newline separated string. A single item with
    spaces that does not exist as a path is split on whitespace too."""
    if not value:
        return []
    items = [p.strip().strip('"') for p in re.split(r"[,;\n]", value) if p.strip()]
    if len(items) == 1 and " " in items[0] and not os.path.exists(items[0]):
        items = [p for p in items[0].split() if p]
    return items


def _clip(lines: list, n: int, note: str = "lines") -> list:
    if len(lines) <= n:
        return lines
    return lines[:n] + [f"... ({len(lines) - n} more {note} not shown)"]


# ══════════════════════════════════════════════════════════════════════════════
# 1. apply_patch
# ══════════════════════════════════════════════════════════════════════════════
_HUNK_RE = re.compile(r"^@@\s+-(\d+)(?:,(\d+))?\s+\+(\d+)(?:,(\d+))?\s+@@")


class PatchError(Exception):
    pass


def parse_patch(patch: str) -> list:
    """Parse unified-diff text into hunks: [{"hint": int|None, "lines": [(tag, text)]}].
    File headers (---, +++, diff, index) are ignored. A blank line inside a hunk
    is read as a blank context line (editors and transports often strip the
    single leading space)."""
    text = patch.replace("\r\n", "\n").replace("\r", "\n")
    hunks, cur = [], None
    for raw in text.split("\n"):
        if raw.startswith(("--- ", "+++ ", "diff ", "index ", "new file mode", "deleted file mode")) and (
                cur is None or not cur["lines"] or raw.startswith(("diff ", "index "))):
            continue
        m = _HUNK_RE.match(raw)
        if m:
            cur = {"hint": int(m.group(1)), "lines": []}
            hunks.append(cur)
            continue
        if raw.startswith("\\ No newline"):
            continue
        if cur is None:
            if raw[:1] in ("+", "-", " "):
                cur = {"hint": None, "lines": []}
                hunks.append(cur)
            else:
                continue
        if raw == "":
            cur["lines"].append((" ", ""))
        elif raw[0] in (" ", "+", "-"):
            cur["lines"].append((raw[0], raw[1:]))
        else:
            raise PatchError(f"unexpected line in hunk {len(hunks)}: {raw[:80]!r} "
                             f"(every hunk line must start with ' ', '+' or '-')")
    # Trailing blank "context" lines produced by the final newline of the patch text
    for h in hunks:
        while h["lines"] and h["lines"][-1] == (" ", ""):
            h["lines"].pop()
        if not any(t in "+-" for t, _ in h["lines"]):
            raise PatchError("a hunk has no '+' or '-' lines")
    if not hunks:
        raise PatchError("no hunks found — pass a unified diff with @@ headers or +/- lines")
    return hunks


def _indent(s: str) -> int:
    return len(s) - len(s.lstrip(" "))


def _match_at(file_lines: list, pos: int, old: list, level: int):
    """Return the indent shift (int) if old matches file_lines at pos at this
    level, else None. level 0 exact, 1 trailing whitespace ignored, 2 uniform
    space-indent shift (tabs never shifted)."""
    if pos < 0 or pos + len(old) > len(file_lines):
        return None
    shift = None
    for i, o in enumerate(old):
        f = file_lines[pos + i]
        if level == 0:
            if f != o:
                return None
        elif level == 1:
            if f.rstrip() != o.rstrip():
                return None
        else:
            if not o.strip() and not f.strip():
                continue
            if f.strip() != o.strip():
                return None
            if "\t" in f[:_indent(f) + 1] or "\t" in o[:_indent(o) + 1]:
                if f.rstrip() != o.rstrip():
                    return None
                continue
            d = _indent(f) - _indent(o)
            if shift is None:
                shift = d
            elif d != shift:
                return None
    return shift or 0


def _shift_line(line: str, shift: int) -> str:
    if shift > 0 and line.strip():
        return " " * shift + line
    if shift < 0 and line.strip():
        k = min(-shift, _indent(line))
        return line[k:]
    return line


def apply_hunks(text: str, hunks: list) -> tuple:
    """Apply parsed hunks to LF-normalised text. Returns (new_text, report).
    Raises PatchError (nothing applied) if any hunk fails."""
    trailing_nl = text.endswith("\n")
    lines = text.split("\n")
    if trailing_nl:
        lines = lines[:-1]
    report, offset = [], 0
    for n, h in enumerate(hunks, 1):
        old = [t for tag, t in h["lines"] if tag in (" ", "-")]
        new_tagged = [(tag, t) for tag, t in h["lines"] if tag in (" ", "+")]
        hint = (h["hint"] - 1 + offset) if h["hint"] else None
        if not old:
            if hint is None:
                raise PatchError(f"hunk {n} only adds lines and has no @@ line number to place them")
            # "@@ -N,0 ..." means: insert AFTER old line N, i.e. at index N.
            pos = max(0, min(len(lines), h["hint"] + offset))
            added = [t for _, t in new_tagged]
            lines[pos:pos] = added
            offset += len(added)
            report.append(f"hunk {n}: inserted {len(added)} line(s) at line {pos + 1}")
            continue
        found = None
        for level in (0, 1, 2):
            cands = []
            for pos in range(0, len(lines) - len(old) + 1):
                sh = _match_at(lines, pos, old, level)
                if sh is not None:
                    cands.append((pos, sh))
            if not cands:
                continue
            if len(cands) > 1:
                if hint is None:
                    raise PatchError(
                        f"hunk {n} matches {len(cands)} places (lines "
                        f"{', '.join(str(c[0] + 1) for c in cands[:8])}) and has no @@ line "
                        f"number — add an @@ header or more context lines")
                cands.sort(key=lambda c: abs(c[0] - hint))
            found = (cands[0][0], cands[0][1], level, len(cands))
            break
        if found is None:
            new_only = [t for _, t in new_tagged]
            if new_only and any(_match_at(lines, p, new_only, 1) is not None
                                for p in range(0, len(lines) - len(new_only) + 1)):
                raise PatchError(f"hunk {n} did not match, but its result is already in the file "
                                 f"— the change looks applied already")
            raise PatchError(f"hunk {n} did not match the file. First expected line: "
                             f"{old[0][:100]!r}" + (f" (near line {hint + 1})" if hint is not None else "")
                             + " — re-read the file and rebuild the hunk")
        pos, shift, level, ncand = found
        out, fi = [], pos
        for tag, t in h["lines"]:
            if tag == " ":
                out.append(lines[fi]); fi += 1          # keep the file's own context bytes
            elif tag == "-":
                fi += 1
            else:
                out.append(_shift_line(t, shift))
        lines[pos:pos + len(old)] = out
        offset += len(out) - len(old)
        how = ("exact" if level == 0 else "ignoring trailing whitespace" if level == 1
               else f"indentation corrected by {shift:+d} space(s)")
        extra = f", nearest of {ncand} matches" if ncand > 1 else ""
        report.append(f"hunk {n}: applied at line {pos + 1} ({how}{extra})")
    new_text = "\n".join(lines) + ("\n" if trailing_nl else "")
    return new_text, report


def apply_patch_impl(filepath: str, patch: str, dry_run: bool = False,
                     allow_syntax_errors: bool = False) -> str:
    H = _hooks()
    if not patch or not patch.strip():
        return "⚠️  patch is empty."
    resolved, deny = H.resolve_write(filepath, not dry_run)
    if not resolved:
        return deny
    p = Path(resolved)
    if not p.is_file():
        return f"⚠️  File does not exist: {resolved}  (use create_file for new files)"
    try:
        text, line_ending, enc = H.read_text(resolved)
    except Exception as exc:
        return f"⚠️  Read failed: {exc}"
    try:
        hunks = parse_patch(patch)
        new_text, report = apply_hunks(text, hunks)
    except PatchError as exc:
        return f"❌ Patch not applied (file unchanged): {exc}"
    if new_text == text:
        return "ℹ️  Patch produced no change."

    warn = []
    if resolved.lower().endswith((".py", ".pyw")):
        try:
            ast.parse(text)
            old_ok = True
        except SyntaxError:
            old_ok = False
        try:
            ast.parse(new_text)
        except SyntaxError as exc:
            msg = f"line {exc.lineno}: {exc.msg}"
            if old_ok and not allow_syntax_errors:
                ctx = new_text.split("\n")
                lo, hi = max(0, (exc.lineno or 1) - 4), min(len(ctx), (exc.lineno or 1) + 3)
                show = [f"  {i + 1:>6}  {ctx[i]}" for i in range(lo, hi)]
                return ("❌ Patch refused (file unchanged): the result would not parse as Python — "
                        f"{msg}\n" + "\n".join(show) +
                        "\nFix the hunk, or pass allow_syntax_errors=True for a deliberate multi-step edit.")
            warn.append(f"⚠️  Result does not parse as Python ({msg}).")

    diff = list(difflib.unified_diff(text.split("\n"), new_text.split("\n"),
                                     fromfile=f"a/{p.name}", tofile=f"b/{p.name}", lineterm="", n=2))
    if dry_run:
        return "\n".join([f"🔎 DRY RUN — {resolved} not changed", *report, *warn, "",
                          *_clip(diff, 200, "diff lines"), "", "To apply: call again with dry_run=False."])

    ok, msg = H.write_counter()
    if not ok:
        return msg
    data = H.apply_le(new_text, line_ending).encode(enc, errors="strict" if enc.startswith("utf") else "replace")
    bak, berr = H.make_backup(resolved)
    if berr:
        return f"⚠️  Aborting — could not create backup: {berr}"
    try:
        H.overwrite(resolved, data)
    except Exception as exc:
        return f"⚠️  Write failed (backup kept at {bak}): {exc}"
    idx = H.schedule_reindex(resolved)
    added = sum(1 for l in diff if l.startswith("+") and not l.startswith("+++"))
    removed = sum(1 for l in diff if l.startswith("-") and not l.startswith("---"))
    return "\n".join([f"✅ Patched {resolved}  (+{added} / -{removed})",
                      *report, *warn,
                      f"   Encoding {enc}, line endings {'CRLF' if line_ending == chr(13) + chr(10) else 'LF'} kept",
                      f"   Backup: {bak}", f"   Index: {idx}", "",
                      *_clip(diff, 80, "diff lines")])


# ══════════════════════════════════════════════════════════════════════════════
# 2. run_tests / tests_for_file
# ══════════════════════════════════════════════════════════════════════════════
def find_project_root(start: str) -> Optional[Path]:
    p = Path(start).resolve()
    if p.is_file():
        p = p.parent
    for cand in [p, *p.parents][:8]:
        if (cand / "pytest.ini").is_file() and (cand / "tests").is_dir():
            return cand
    for cand in [p, *p.parents][:8]:
        if (cand / "pytest.ini").is_file() or (cand / "setup.cfg").is_file() or (cand / "pyproject.toml").is_file():
            return cand
    return None


_SUMMARY_RE = re.compile(r"=+ (.*\b(passed|failed|error|errors|skipped|no tests ran)\b.*) =+\s*$")


def summarize_pytest(output: str, max_fail_lines: int = 60) -> dict:
    lines = output.splitlines()
    summary = ""
    for l in reversed(lines):
        m = _SUMMARY_RE.match(l.strip())
        if m:
            summary = m.group(1)
            break
        if re.match(r"^\d+ (passed|failed)", l.strip()):
            summary = l.strip()
            break
    counts = {k: int(v) for v, k in re.findall(r"(\d+) (passed|failed|errors?|skipped|xfailed|xpassed|deselected)", summary)}
    failed_ids = [l[len("FAILED "):].strip() for l in lines if l.startswith("FAILED ")]
    errored = [l[len("ERROR "):].strip() for l in lines if l.startswith("ERROR ")]
    first = []
    for marker in ("= FAILURES =", "= ERRORS ="):
        idx = next((i for i, l in enumerate(lines) if marker in l), None)
        if idx is not None:
            block = []
            for l in lines[idx + 1:]:
                if block and (re.match(r"^_{3,} .* _{3,}$", l) or l.startswith("=")):
                    break
                block.append(l)
            first = block[:max_fail_lines]
            break
    return {"summary": summary, "counts": counts, "failed": failed_ids, "errors": errored, "first_failure": first}


def build_pytest_argv(paths: list, keyword: str, markers: str, human: bool, extra_args: str) -> list:
    argv = [_python_exe(), "-m", "pytest", *paths, "-q", "-rfE", "--tb=short", "--color=no"]
    if keyword:
        argv += ["-k", keyword]
    if markers:
        argv += ["-m", markers]
    if human:
        argv.append("--human")
    if extra_args:
        argv += extra_args.split()
    return argv


def _is_gui_e2e(path: str) -> bool:
    low = path.replace("\\", "/").lower()
    return "/gui_" in low and "e2e" in low


def run_tests_impl(paths: str, keyword: str = "", markers: str = "", human: Optional[bool] = None,
                   extra_args: str = "", timeout_sec: int = 600, full: bool = False) -> str:
    H = _hooks()
    items = _split_list(paths)
    if not items and not full:
        return ("🛑 No test paths given. A full regression takes ~45 minutes, so run_tests only runs "
                "targeted tests. Use tests_for_file() to find the right ones, or pass full=True "
                "only when the user has asked for the full run.")
    if not items:
        return "⚠️  full=True still needs the project root: pass paths='<project>\\tests'."
    resolved, node_ids = [], []
    for it in items:
        path_part, sep, node = it.partition("::")      # keep pytest node ids' case
        r, err = H.resolve_read(path_part)
        if not r:
            return err
        resolved.append(r)
        node_ids.append(sep + node)
    root = find_project_root(resolved[0])
    if root is None:
        return f"⚠️  No pytest.ini found above {resolved[0]} — cannot tell where the project root is."
    if human is None:
        human = any(_is_gui_e2e(r) for r in resolved)
    rel = []
    for r, node in zip(resolved, node_ids):
        try:
            rel.append(str(Path(r).relative_to(root)) + node)
        except ValueError:
            rel.append(r + node)
    argv = build_pytest_argv(rel, keyword, markers, human, extra_args)
    env = dict(os.environ)
    env["AIPROWLER_TEST_STATE_DIR"] = tempfile.mkdtemp(prefix="ai_prowler_test_")
    env["PYTHONIOENCODING"] = "utf-8"
    t0 = time.time()
    try:
        proc = subprocess.run(argv, cwd=str(root), env=env, capture_output=True, text=True,
                              encoding="utf-8", errors="replace", timeout=max(30, int(timeout_sec)),
                              creationflags=_NO_WINDOW)
        out, rc = (proc.stdout or "") + (proc.stderr or ""), proc.returncode
    except subprocess.TimeoutExpired as exc:
        partial = (exc.stdout or "") if isinstance(exc.stdout, str) else ""
        return (f"⏱️  Tests timed out after {timeout_sec}s.\n"
                f"For long runs use run_script_start('{root}\\run_tests.bat', args='{' '.join(rel)}').\n"
                + "\n".join(partial.splitlines()[-30:]))
    secs = time.time() - t0
    s = summarize_pytest(out)
    icon = "✅" if rc == 0 else ("⚠️" if rc == 5 else "❌")
    head = [f"{icon} pytest rc={rc} in {secs:.1f}s — {s['summary'] or 'no summary line'}",
            f"   cwd {root}", f"   {' '.join(argv[3:])}"]
    if human:
        head.append("   (human mode: visible browser, slowed clicks)")
    if rc == 5:
        head.append("   No tests were collected — check the path or the -k filter.")
    body = []
    if s["failed"]:
        body += ["", "Failed:"] + [f"  {f}" for f in _clip(s["failed"], 25, "failures")]
    if s["errors"]:
        body += ["", "Errors:"] + [f"  {e}" for e in _clip(s["errors"], 15, "errors")]
    if s["first_failure"]:
        body += ["", "─── First failure ───"] + s["first_failure"]
    if rc not in (0, 5) and not s["failed"] and not s["errors"]:
        body += ["", "─── Output tail ───"] + out.splitlines()[-40:]
    return "\n".join(head + body)


_SKIP_DIRS = {"__pycache__", ".git", "node_modules", "venv", ".venv", "backup", "Output",
              "retired_tests", "test_logs", ".pytest_cache", "build", "dist"}


def _iter_files(root: Path, exts: tuple):
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            if fn.endswith(exts) and ".bak" not in fn:
                yield Path(dirpath) / fn


def tests_for_file_impl(filepath: str, symbol: str = "", max_results: int = 10) -> str:
    H = _hooks()
    r, err = H.resolve_read(filepath)
    if not r:
        return err
    root = find_project_root(r)
    if root is None or not (root / "tests").is_dir():
        return f"⚠️  No tests folder found for {r}."
    stem = Path(r).stem
    word = re.compile(r"\b" + re.escape(stem) + r"\b")
    imp = re.compile(r"^\s*(from\s+" + re.escape(stem) + r"\b|import\s+.*\b" + re.escape(stem) + r"\b)", re.M)
    sym = re.compile(r"\b" + re.escape(symbol) + r"\b") if symbol else None
    scored = []
    for tf in _iter_files(root / "tests", (".py",)):
        if not tf.name.startswith("test_"):
            continue
        try:
            src = tf.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        score, why = 0, []
        if stem.lower() in tf.stem.lower():
            score += 10; why.append("name")
        ni = len(imp.findall(src))
        if ni:
            score += 6 * ni; why.append("imports")
        nw = len(word.findall(src))
        if nw:
            score += min(nw, 10); why.append(f"{nw} mention(s)")
        if sym is not None:
            ns = len(sym.findall(src))
            if not ns:
                continue
            score += 4 * min(ns, 10); why.append(f"'{symbol}' x{ns}")
        if score:
            scored.append((score, tf, why))
    scored.sort(key=lambda x: -x[0])
    if not scored:
        return f"No test files reference {stem}" + (f" / {symbol}" if symbol else "") + "."
    top = scored[:max_results]
    out = [f"🧪 Tests most likely to cover {stem}" + (f".{symbol}" if symbol else "") + ":"]
    for sc, tf, why in top:
        out.append(f"  {sc:>3}  {tf.relative_to(root)}   ({', '.join(why)})")
    paths = ",".join(str(t.relative_to(root)) for _, t, _ in top[:3])
    out += ["", f"Suggested: run_tests(paths=r'{root}\\{paths.split(',')[0]}'"
                + (f", keyword='{symbol}'" if symbol else "") + ")"]
    return "\n".join(out)


# ══════════════════════════════════════════════════════════════════════════════
# 3. Code intelligence (Python AST, cached by mtime; word match elsewhere)
# ══════════════════════════════════════════════════════════════════════════════
_AST_CACHE: dict = {}
_AST_LOCK = threading.Lock()
_LAST_ROOT = {"root": ""}
_TEXT_EXTS = (".js", ".mjs", ".html", ".htm", ".bat", ".cmd", ".iss", ".ps1", ".json", ".md", ".css")


class _ModIndex:
    __slots__ = ("defs", "calls", "refs", "lines")

    def __init__(self):
        self.defs = []    # (qualname, name, kind, line, end_line)
        self.calls = []   # (caller_qualname, callee_name, line)
        self.refs = []    # (name, line)
        self.lines = []


def _index_module(path: Path) -> Optional[_ModIndex]:
    try:
        st = path.stat()
    except OSError:
        return None
    key = str(path)
    with _AST_LOCK:
        hit = _AST_CACHE.get(key)
        if hit and hit[0] == (st.st_mtime_ns, st.st_size):
            return hit[1]
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
        tree = ast.parse(src, filename=key)
    except (SyntaxError, ValueError, OSError):
        return None
    mi = _ModIndex()
    mi.lines = src.split("\n")

    def visit(node, prefix, owner):
        for ch in ast.iter_child_nodes(node):
            if isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                q = f"{prefix}{ch.name}"
                kind = "class" if isinstance(ch, ast.ClassDef) else "def"
                mi.defs.append((q, ch.name, kind, ch.lineno, getattr(ch, "end_lineno", ch.lineno)))
                visit(ch, q + ".", q)
            else:
                if isinstance(ch, ast.Call):
                    f = ch.func
                    nm = f.id if isinstance(f, ast.Name) else f.attr if isinstance(f, ast.Attribute) else None
                    if nm:
                        mi.calls.append((owner or "<module>", nm, ch.lineno, isinstance(f, ast.Attribute)))
                if isinstance(ch, ast.Name):
                    mi.refs.append((ch.id, ch.lineno))
                elif isinstance(ch, ast.Attribute):
                    mi.refs.append((ch.attr, ch.lineno))
                elif isinstance(ch, ast.alias):
                    mi.refs.append(((ch.asname or ch.name).split(".")[-1], getattr(ch, "lineno", 0) or 0))
                    if ch.asname:
                        mi.refs.append((ch.name.split(".")[-1], getattr(ch, "lineno", 0) or 0))
                elif isinstance(ch, ast.keyword) and ch.arg:
                    mi.refs.append((ch.arg, getattr(ch, "lineno", 0) or 0))
                if prefix == "" and isinstance(ch, (ast.Assign, ast.AnnAssign)):
                    tgts = ch.targets if isinstance(ch, ast.Assign) else [ch.target]
                    for t in tgts:
                        if isinstance(t, ast.Name):
                            mi.defs.append((t.id, t.id, "var", ch.lineno, getattr(ch, "end_lineno", ch.lineno)))
                visit(ch, prefix, owner)

    visit(tree, "", "")
    with _AST_LOCK:
        _AST_CACHE[key] = ((st.st_mtime_ns, st.st_size), mi)
    return mi


def _resolve_root(root: str) -> tuple:
    H = _hooks()
    root = root or _LAST_ROOT["root"]
    if not root:
        return None, "⚠️  Pass root=<project folder> (it is remembered for later calls)."
    r, err = H.resolve_read(root)
    if not r:
        return None, err
    p = Path(r)
    if p.is_file():
        p = p.parent
    _LAST_ROOT["root"] = str(p)
    return p, None


def _sym_parts(symbol: str) -> tuple:
    symbol = symbol.strip()
    return symbol, symbol.split(".")[-1]


def find_definition_impl(symbol: str, root: str = "", max_results: int = 15) -> str:
    rootp, err = _resolve_root(root)
    if err:
        return err
    full, short = _sym_parts(symbol)
    hits = []
    for f in _iter_files(rootp, (".py",)):
        mi = _index_module(f)
        if not mi:
            continue
        for q, name, kind, line, end in mi.defs:
            if name == short and (full == short or q == full or q.endswith("." + full) or q.endswith(full)):
                sig = mi.lines[line - 1].strip() if 0 < line <= len(mi.lines) else ""
                doc = ""
                for nxt in mi.lines[line:line + 4]:
                    s = nxt.strip()
                    if s.startswith(('"""', "'''")):
                        doc = s.strip("\"' ")[:100]
                        break
                hits.append((kind != "var", f, q, kind, line, end, sig, doc))
    jsrx = re.compile(r"(function\s+" + re.escape(short) + r"\s*\(|\b(const|let|var)\s+" + re.escape(short)
                      + r"\s*=|\b" + re.escape(short) + r"\s*:\s*(async\s+)?function\b|^\s*(async\s+)?"
                      + re.escape(short) + r"\s*\([^)]*\)\s*\{)")
    for f in _iter_files(rootp, (".js", ".mjs", ".html", ".htm")):
        try:
            for i, l in enumerate(f.read_text(encoding="utf-8", errors="replace").split("\n"), 1):
                if jsrx.search(l):
                    hits.append((True, f, short, "js", i, i, l.strip()[:140], ""))
        except OSError:
            pass
    if not hits:
        return f"No definition of '{symbol}' under {rootp}."
    hits.sort(key=lambda h: (not h[0], str(h[1])))
    out = [f"📍 {len(hits)} definition(s) of '{symbol}':"]
    for _, f, q, kind, line, end, sig, doc in hits[:max_results]:
        rng = f"{line}-{end}" if end and end != line else f"{line}"
        out.append(f"  {f.relative_to(rootp)}:{rng}  [{kind}] {q}")
        out.append(f"      {sig[:150]}")
        if doc:
            out.append(f"      “{doc}”")
    if len(hits) > max_results:
        out.append(f"  ... {len(hits) - max_results} more")
    return "\n".join(out)


def find_references_impl(symbol: str, root: str = "", include_tests: bool = True,
                         include_non_python: bool = True, max_results: int = 80) -> str:
    rootp, err = _resolve_root(root)
    if err:
        return err
    _, short = _sym_parts(symbol)
    rows, files = [], set()
    for f in _iter_files(rootp, (".py",)):
        rel = f.relative_to(rootp)
        if not include_tests and rel.parts and rel.parts[0] == "tests":
            continue
        mi = _index_module(f)
        if not mi:
            continue
        seen = set()
        for name, line in mi.refs:
            if name == short and line not in seen:
                seen.add(line)
                rows.append((str(rel), line, mi.lines[line - 1].strip() if 0 < line <= len(mi.lines) else ""))
                files.add(str(rel))
        for q, name, kind, line, _ in mi.defs:
            if name == short and line not in seen:
                seen.add(line)
                rows.append((str(rel), line, "[definition] " + (mi.lines[line - 1].strip() if line <= len(mi.lines) else "")))
                files.add(str(rel))
    if include_non_python:
        wrx = re.compile(r"\b" + re.escape(short) + r"\b")
        for f in _iter_files(rootp, _TEXT_EXTS):
            rel = f.relative_to(rootp)
            if not include_tests and rel.parts and rel.parts[0] == "tests":
                continue
            try:
                for i, l in enumerate(f.read_text(encoding="utf-8", errors="replace").split("\n"), 1):
                    if wrx.search(l):
                        rows.append((str(rel), i, l.strip()))
                        files.add(str(rel))
            except OSError:
                pass
    if not rows:
        return f"No references to '{symbol}' under {rootp}."
    rows.sort()
    out = [f"🔗 {len(rows)} reference(s) to '{short}' in {len(files)} file(s):"]
    for rel, line, txt in rows[:max_results]:
        out.append(f"  {rel}:{line}  {txt[:140]}")
    if len(rows) > max_results:
        out.append(f"  ... {len(rows) - max_results} more (raise max_results or narrow with include_tests=False)")
    return "\n".join(out)


def call_graph_impl(function: str, root: str = "", depth: int = 1, max_results: int = 60) -> str:
    rootp, err = _resolve_root(root)
    if err:
        return err
    full, short = _sym_parts(function)
    depth = max(1, min(int(depth), 3))
    defs_by_name, calls_by_caller, callers_of = {}, {}, {}
    for f in _iter_files(rootp, (".py",)):
        mi = _index_module(f)
        if not mi:
            continue
        rel = str(f.relative_to(rootp))
        for q, name, kind, line, end in mi.defs:
            if kind != "var":
                defs_by_name.setdefault(name, []).append((rel, q, line))
        for caller, callee, line, is_attr in mi.calls:
            key = (rel, caller)
            calls_by_caller.setdefault(key, []).append((callee, line, is_attr))
            callers_of.setdefault(callee, []).append((rel, caller, line))
    targets = [d for d in defs_by_name.get(short, []) if full == short or d[1].endswith(full)]
    if not targets:
        return f"No function named '{function}' under {rootp}."
    out = []
    for rel, q, line in targets[:3]:
        out.append(f"🕸️  {q}  ({rel}:{line})")
        callees = calls_by_caller.get((rel, q), [])
        # obj.method(...) calls only count when this file defines that name, so
        # log.info / list.append don't match unrelated project functions.
        known = {}
        for c, _, is_attr in callees:
            same = [d for d in defs_by_name.get(c, []) if d[0] == rel]
            if same:
                known[c] = same[0]
            elif not is_attr and c in defs_by_name:
                known[c] = defs_by_name[c][0]
        out.append(f"  Calls ({len(known)} project function(s)):")
        for c in _clip(sorted(known), max_results, "callees"):
            loc = known[c]
            out.append(f"    → {c}   ({loc[0]}:{loc[2]})")
        out.append(f"  Called by:")
        frontier, seen, level = [q.split(".")[-1]], set(), 1
        shown = 0
        while frontier and level <= depth:
            nxt = []
            for name in frontier:
                for crel, caller, cline in callers_of.get(name, []):
                    k = (crel, caller, name)
                    if k in seen:
                        continue
                    seen.add(k)
                    if shown < max_results:
                        out.append(f"    {'  ' * (level - 1)}← {caller}  ({crel}:{cline})")
                    shown += 1
                    if caller != "<module>":
                        nxt.append(caller.split(".")[-1])
            frontier, level = nxt, level + 1
        if shown == 0:
            out.append("    (no callers found — may be called via a decorator, getattr, or from JS/HTTP)")
        elif shown > max_results:
            out.append(f"    ... {shown - max_results} more")
        out.append("  Note: calls are matched by name, so same-named methods on other classes can show up.")
    return "\n".join(out)


# ══════════════════════════════════════════════════════════════════════════════
# 4. Git (read-only)
# ══════════════════════════════════════════════════════════════════════════════
def _git(root: Path, args: list, timeout: int = 30) -> tuple:
    git = shutil.which("git")
    if not git:
        return -1, "git is not installed or not on PATH."
    try:
        p = subprocess.run([git, "-C", str(root), "--no-pager", "-c", "core.quotepath=off", *args],
                           capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, creationflags=_NO_WINDOW)
        return p.returncode, ((p.stdout or "") + (p.stderr or "")).rstrip()
    except subprocess.TimeoutExpired:
        return -2, f"git timed out after {timeout}s"


def _git_root(path: str) -> tuple:
    H = _hooks()
    r, err = H.resolve_read(path or _LAST_ROOT["root"] or "")
    if not r:
        return None, err or "⚠️  Pass a path inside the repository."
    p = Path(r)
    base = p if p.is_dir() else p.parent
    rc, out = _git(base, ["rev-parse", "--show-toplevel"])
    if rc != 0:
        return None, f"⚠️  Not a git repository: {base}"
    return Path(out.strip()), None


def git_status_impl(path: str = "") -> str:
    root, err = _git_root(path)
    if err:
        return err
    rc, branch = _git(root, ["status", "-sb", "--untracked-files=normal"])
    rc2, last = _git(root, ["log", "-1", "--format=%h %ad %s", "--date=short"])
    lines = branch.splitlines()
    return "\n".join([f"🌿 {root}", f"   last commit: {last}", *_clip(lines, 80, "files")])


def git_diff_impl(path: str = "", staged: bool = False, ref: str = "", stat_only: bool = False,
                  max_lines: int = 300) -> str:
    root, err = _git_root(path)
    if err:
        return err
    args = ["diff", "--no-color"]
    if staged:
        args.append("--cached")
    if ref:
        if not re.fullmatch(r"[\w./~^@{}-]+", ref):
            return "⚠️  ref may only contain letters, digits and . / ~ ^ @ { } - _"
        args.append(ref)
    if stat_only:
        args.append("--stat")
    rel = ""
    if path:
        pp = Path(_hooks().resolve_read(path)[0] or path)
        if pp.is_file():
            rel = str(pp.relative_to(root)) if str(pp).lower().startswith(str(root).lower()) else str(pp)
            args += ["--", rel]
    rc, out = _git(root, args, timeout=60)
    if rc != 0:
        return f"❌ git diff failed: {out[:500]}"
    if not out.strip():
        return f"No differences{(' in ' + rel) if rel else ''}."
    return "\n".join(_clip(out.splitlines(), max_lines, "diff lines"))


def git_log_impl(path: str = "", n: int = 15) -> str:
    root, err = _git_root(path)
    if err:
        return err
    args = ["log", f"-{max(1, min(int(n), 100))}", "--format=%h %ad %an  %s", "--date=short"]
    if path:
        pp = Path(_hooks().resolve_read(path)[0] or path)
        if pp.is_file():
            args += ["--follow", "--", str(pp)]
    rc, out = _git(root, args)
    return out if rc == 0 else f"❌ git log failed: {out[:500]}"


def git_blame_impl(filepath: str, start_line: int, end_line: int = 0) -> str:
    H = _hooks()
    r, err = H.resolve_read(filepath)
    if not r:
        return err
    root, gerr = _git_root(r)
    if gerr:
        return gerr
    end_line = end_line or start_line + 20
    if end_line - start_line > 200:
        end_line = start_line + 200
    rc, out = _git(root, ["blame", "--date=short", "-L", f"{int(start_line)},{int(end_line)}", "--", r], timeout=60)
    if rc != 0:
        return f"❌ git blame failed: {out[:500]}"
    shas = sorted({l.split()[0].lstrip("^") for l in out.splitlines() if l.strip()})[:8]
    subjects = []
    for s in shas:
        if set(s) == {"0"}:
            continue
        _, subj = _git(root, ["log", "-1", "--format=%h %s", s])
        subjects.append("  " + subj)
    return out + ("\n\nCommits in this range:\n" + "\n".join(subjects) if subjects else
                  "\n\n(lines not yet committed)")


# ══════════════════════════════════════════════════════════════════════════════
# 5. Checkpoints (work with or without git)
# ══════════════════════════════════════════════════════════════════════════════
def _ckpt_dir() -> Path:
    d = Path(_hooks().state_dir) / "checkpoints"
    d.mkdir(parents=True, exist_ok=True)
    return d


def checkpoint_files_impl(filepaths: str, name: str = "", note: str = "") -> str:
    H = _hooks()
    items = _split_list(filepaths)
    if not items:
        return "⚠️  Pass filepaths (comma separated)."
    if len(items) > 50:
        return "⚠️  At most 50 files per checkpoint."
    safe = re.sub(r"[^\w.-]+", "_", name or "checkpoint")[:40]
    cid = f"{_dt.datetime.now().strftime('%Y%m%d_%H%M%S')}_{safe}"
    d = _ckpt_dir() / cid
    d.mkdir(parents=True)
    manifest = {"id": cid, "created": _dt.datetime.now().isoformat(timespec="seconds"), "note": note, "files": []}
    for i, it in enumerate(items):
        r, err = H.resolve_read(it)
        if not r:
            shutil.rmtree(d, ignore_errors=True)
            return err
        if not Path(r).is_file():
            shutil.rmtree(d, ignore_errors=True)
            return f"⚠️  Not a file: {r}"
        stored = f"{i:02d}_{Path(r).name}"
        shutil.copy2(r, d / stored)
        manifest["files"].append({"path": r, "stored": stored,
                                  "sha256": hashlib.sha256((d / stored).read_bytes()).hexdigest()})
    (d / "manifest.json").write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return (f"📌 Checkpoint {cid}: {len(items)} file(s) saved.\n"
            f"   Restore with rollback_checkpoint('{cid}').")


def list_checkpoints_impl(n: int = 15) -> str:
    rows = []
    for d in sorted(_ckpt_dir().iterdir(), reverse=True):
        mf = d / "manifest.json"
        if not mf.is_file():
            continue
        try:
            m = json.loads(mf.read_text(encoding="utf-8"))
        except Exception:
            continue
        files = ", ".join(Path(f["path"]).name for f in m.get("files", [])[:4])
        more = len(m.get("files", [])) - 4
        rows.append(f"  {m['id']}  {m.get('note', '')}\n      {files}{f' +{more} more' if more > 0 else ''}")
        if len(rows) >= n:
            break
    return "📌 Checkpoints (newest first):\n" + "\n".join(rows) if rows else "No checkpoints yet."


def rollback_checkpoint_impl(checkpoint_id: str, filepaths: str = "", dry_run: bool = False) -> str:
    H = _hooks()
    if not re.fullmatch(r"[\w.-]+", checkpoint_id or ""):
        return "⚠️  Invalid checkpoint id."
    d = _ckpt_dir() / checkpoint_id
    try:
        m = json.loads((d / "manifest.json").read_text(encoding="utf-8"))
    except Exception:
        return f"⚠️  Checkpoint not found: {checkpoint_id}. See list_checkpoints()."
    want = {os.path.normcase(os.path.abspath(p)) for p in _split_list(filepaths)}
    out = [f"{'🔎 DRY RUN — ' if dry_run else ''}Rollback {checkpoint_id}:"]
    for f in m["files"]:
        if want and os.path.normcase(f["path"]) not in want:
            continue
        data = (d / f["stored"]).read_bytes()
        cur = Path(f["path"]).read_bytes() if Path(f["path"]).is_file() else None
        if cur == data:
            out.append(f"  = {f['path']} (already matches)")
            continue
        if dry_run:
            out.append(f"  ↺ {f['path']} would be restored")
            continue
        r, deny = H.resolve_write(f["path"], True)
        if not r:
            out.append(f"  ✗ {f['path']}: {deny.splitlines()[0]}")
            continue
        ok, msg = H.write_counter()
        if not ok:
            out.append(msg)
            break
        bak = None
        if cur is not None:
            bak, berr = H.make_backup(r)
            if berr:
                out.append(f"  ✗ {r}: backup failed ({berr}) — skipped")
                continue
        H.overwrite(r, data)
        H.schedule_reindex(r)
        out.append(f"  ↺ {r} restored" + (f" (current version backed up to {bak})" if bak else ""))
    return "\n".join(out)


# ══════════════════════════════════════════════════════════════════════════════
# 6. Runtime feedback: tail_log, http_probe
# ══════════════════════════════════════════════════════════════════════════════
_LOG_ALIASES = {"mcp": "mcp_server.log", "mcp_server": "mcp_server.log", "server": "mcp_server.log",
                "startup": "startup.log", "install": "install_log.txt", "hang": "hang_dump.log"}


def _log_candidates() -> dict:
    H = _hooks()
    logs = Path(H.log_dir)
    cands = {}
    if logs.is_dir():
        for p in logs.iterdir():
            if p.is_file() and (p.suffix in (".log", ".txt")):
                cands[p.name] = p
    audit = Path(H.state_dir) / "autonomous_run_audit.log"
    if audit.is_file():
        cands["autonomous_run_audit.log"] = audit
    return cands


def tail_log_impl(name: str = "mcp_server", lines: int = 80, filter: str = "", since_minutes: int = 0) -> str:
    cands = _log_candidates()
    key = _LOG_ALIASES.get(name.lower(), name)
    if key in ("audit",):
        key = "autonomous_run_audit.log"
    if key == "stdio":
        stdio = sorted((p for n, p in cands.items() if n.startswith("mcp_stdio_")), key=lambda p: p.stat().st_mtime)
        path = stdio[-1] if stdio else None
    else:
        path = cands.get(key) or cands.get(key + ".log")
    if path is None:
        return "⚠️  Unknown log. Available: " + ", ".join(sorted(cands)[:30]) + "  (aliases: mcp, startup, audit, stdio)"
    lines = max(1, min(int(lines), 500))
    size = path.stat().st_size
    with open(path, "rb") as fh:
        fh.seek(max(0, size - 3_000_000))
        text = fh.read().decode("utf-8", errors="replace")
    rows = text.splitlines()
    if since_minutes:
        cutoff = _dt.datetime.now() - _dt.timedelta(minutes=int(since_minutes))
        keep = []
        for l in rows:
            m = re.match(r"(\d{4}-\d{2}-\d{2}[ T]\d{2}:\d{2}:\d{2})", l)
            if m:
                try:
                    ts = _dt.datetime.fromisoformat(m.group(1).replace("T", " "))
                    if ts < cutoff:
                        keep = []
                        continue
                except ValueError:
                    pass
            keep.append(l)
        rows = keep
    if filter:
        try:
            rx = re.compile(filter, re.I)
        except re.error as exc:
            return f"⚠️  Bad filter regex: {exc}"
        rows = [l for l in rows if rx.search(l)]
    tail = [l if len(l) <= 400 else l[:400] + f" …(+{len(l) - 400} chars)" for l in rows[-lines:]]
    mtime = _dt.datetime.fromtimestamp(path.stat().st_mtime).strftime("%Y-%m-%d %H:%M:%S")
    return "\n".join([f"📜 {path}  ({size:,} bytes, modified {mtime}) — last {len(tail)} line(s)"
                      + (f" matching /{filter}/" if filter else ""), *tail]) if tail else \
        f"No matching lines in {path.name}."


_LOCAL_HOSTS = {"localhost", "127.0.0.1", "::1", "[::1]"}


def _local_url(url: str) -> Optional[str]:
    from urllib.parse import urlparse
    u = urlparse(url)
    if u.scheme not in ("http", "https"):
        return "⚠️  Only http:// or https:// URLs."
    if (u.hostname or "").lower() not in _LOCAL_HOSTS:
        return "🚫 Only localhost / 127.0.0.1 URLs are allowed (this tool checks your own running servers)."
    return None


def _local_token() -> str:
    for p in (Path(_hooks().state_dir) / "config.json",
              Path(os.environ.get("APPDATA", "")) / "AI-Prowler" / "config.json"):
        try:
            cfg = json.loads(p.read_text(encoding="utf-8"))
            tok = cfg.get("remote_token") or cfg.get("bearer_token")
            if tok:
                return str(tok)
        except Exception:
            continue
    return ""


def http_probe_impl(url: str, method: str = "GET", body: str = "", expect_status: int = 0,
                    auth: str = "none", timeout_sec: int = 15, max_chars: int = 2000) -> str:
    bad = _local_url(url)
    if bad:
        return bad
    method = method.upper()
    if method not in ("GET", "POST", "HEAD", "PUT", "DELETE", "OPTIONS", "PATCH"):
        return "⚠️  Unsupported method."
    import urllib.request
    import urllib.error
    data = body.encode("utf-8") if body else None
    req = urllib.request.Request(url, data=data, method=method)
    if body:
        req.add_header("Content-Type", "application/json" if body.lstrip()[:1] in "{[" else "text/plain")
    if auth == "local":
        tok = _local_token()
        if not tok:
            return "⚠️  auth='local' but no remote_token / bearer_token in config.json."
        req.add_header("Authorization", f"Bearer {tok}")
    t0 = time.time()
    try:
        with urllib.request.urlopen(req, timeout=max(1, int(timeout_sec))) as resp:
            status, headers, raw = resp.status, dict(resp.headers), resp.read(max_chars * 4)
    except urllib.error.HTTPError as e:
        status, headers, raw = e.code, dict(e.headers or {}), (e.read(max_chars * 4) if e.fp else b"")
    except Exception as exc:
        return f"❌ {method} {url} failed after {time.time() - t0:.2f}s: {exc}"
    ms = (time.time() - t0) * 1000
    ok = (status == expect_status) if expect_status else (200 <= status < 400)
    txt = raw.decode("utf-8", errors="replace")
    return "\n".join([f"{'✅' if ok else '❌'} {method} {url} → {status} in {ms:.0f} ms"
                      + (f" (expected {expect_status})" if expect_status else ""),
                      f"   content-type: {headers.get('Content-Type', headers.get('content-type', '?'))}",
                      "", txt[:max_chars] + (" …(truncated)" if len(txt) > max_chars else "")])


# ══════════════════════════════════════════════════════════════════════════════
# 7. pwa_check (headless Playwright in a subprocess)
# ══════════════════════════════════════════════════════════════════════════════
_PWA_RUNNER = r'''
import json, sys
from playwright.sync_api import sync_playwright
a = json.loads(sys.argv[1])
res = {"console": [], "pageerrors": [], "failed": [], "bad_status": [], "title": "", "final_url": ""}
with sync_playwright() as p:
    b = p.chromium.launch(headless=True)
    vp = {"width": 390, "height": 844} if a["viewport"] == "mobile" else {"width": 1366, "height": 900}
    ctx = b.new_context(viewport=vp, ignore_https_errors=True)
    pg = ctx.new_page()
    pg.on("console", lambda m: res["console"].append(f"{m.type}: {m.text}"[:300]) if m.type in ("error", "warning") else None)
    pg.on("pageerror", lambda e: res["pageerrors"].append(str(e)[:400]))
    pg.on("requestfailed", lambda r: res["failed"].append(f"{r.method} {r.url} — {r.failure}"[:300]))
    pg.on("response", lambda r: res["bad_status"].append(f"{r.status} {r.url}"[:300]) if r.status >= 400 else None)
    try:
        pg.goto(a["url"], wait_until="load", timeout=a["timeout_ms"])
        pg.wait_for_timeout(a["wait_ms"])
        res["title"] = pg.title(); res["final_url"] = pg.url
        if a.get("click"):
            try:
                pg.click(a["click"], timeout=5000); pg.wait_for_timeout(a["wait_ms"])
            except Exception as e:
                res["pageerrors"].append(f"click {a['click']!r} failed: {e}"[:300])
        if a["shot"]:
            pg.screenshot(path=a["shot"], full_page=False)
    except Exception as e:
        res["pageerrors"].append(f"navigation failed: {e}"[:400])
    b.close()
print("@@RESULT@@" + json.dumps(res))
'''


def pwa_check_impl(url: str, wait_ms: int = 1500, viewport: str = "mobile", click: str = "",
                   screenshot: bool = True, timeout_sec: int = 60) -> str:
    bad = _local_url(url)
    if bad:
        return bad
    d = Path(_hooks().state_dir) / "pwa_checks"
    d.mkdir(parents=True, exist_ok=True)
    runner = d / "_pwa_runner.py"
    if not runner.is_file() or runner.read_text(encoding="utf-8") != _PWA_RUNNER:
        runner.write_text(_PWA_RUNNER, encoding="utf-8")
    shot = str(d / f"pwa_{_dt.datetime.now().strftime('%Y%m%d_%H%M%S')}.png") if screenshot else ""
    args = {"url": url, "wait_ms": max(0, int(wait_ms)), "viewport": viewport, "click": click,
            "shot": shot, "timeout_ms": max(5, int(timeout_sec)) * 1000}
    try:
        p = subprocess.run([_python_exe(), str(runner), json.dumps(args)], capture_output=True, text=True,
                           encoding="utf-8", errors="replace", timeout=int(timeout_sec) + 30,
                           creationflags=_NO_WINDOW)
    except subprocess.TimeoutExpired:
        return f"⏱️  pwa_check timed out after {timeout_sec}s."
    m = re.search(r"@@RESULT@@(.*)", p.stdout or "")
    if not m:
        return f"❌ pwa_check failed (rc={p.returncode}):\n" + "\n".join(((p.stderr or "") + (p.stdout or "")).splitlines()[-25:])
    res = json.loads(m.group(1))
    problems = len(res["pageerrors"]) + len([c for c in res["console"] if c.startswith("error")]) + len(res["failed"])
    out = [f"{'✅' if not problems else '❌'} {url} — “{res['title']}”  ({viewport})",
           f"   final URL: {res['final_url']}"]
    for label, keyname in (("Page errors (uncaught JS)", "pageerrors"), ("Console errors / warnings", "console"),
                           ("Failed requests", "failed"), ("HTTP 4xx/5xx", "bad_status")):
        if res[keyname]:
            out += ["", f"{label}:"] + [f"  {x}" for x in _clip(res[keyname], 20, "entries")]
    if shot and Path(shot).is_file():
        out += ["", f"📸 Screenshot: {shot}"]
    return "\n".join(out)


# ══════════════════════════════════════════════════════════════════════════════
# 8. project_overview
# ══════════════════════════════════════════════════════════════════════════════
NOTES_FILES = ("AI_PROWLER_CODING_NOTES.md", "CLAUDE.md", "CODING_NOTES.md")


def project_overview_impl(root: str = "") -> str:
    rootp, err = _resolve_root(root)
    if err:
        return err
    out = [f"🗺️  Project: {rootp}"]
    ver = rootp / "VERSION"
    if ver.is_file():
        out.append(f"   VERSION {ver.read_text(encoding='utf-8', errors='replace').strip()}")
    rc, br = _git(rootp, ["status", "-sb"])
    if rc == 0:
        lines = br.splitlines()
        out.append(f"   git: {lines[0] if lines else ''}  ({max(0, len(lines) - 1)} changed/untracked)")
    # folders
    dirs = []
    for d in sorted(p for p in rootp.iterdir() if p.is_dir() and p.name not in _SKIP_DIRS and not p.name.startswith(".")):
        n = sum(1 for _ in _iter_files(d, (".py", ".js", ".html", ".json", ".md", ".bat")))
        dirs.append(f"{d.name}/ ({n})")
    out += ["", "Folders: " + ", ".join(dirs)]
    # modules
    mods = []
    for f in rootp.glob("*.py"):
        if ".bak" in f.name:
            continue
        try:
            src = f.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        doc = ""
        m = re.search(r'^\s*(?:#.*\n|\s*\n)*\s*[rRuU]?("""|\'\'\')\s*(.*?)\s*$', src[:3000], re.M)
        if m:
            doc = m.group(2).strip()
            if not doc or doc.endswith(".py") or set(doc) <= set("=-"):
                after = src[m.end():m.end() + 600].split("\n")
                doc = next((l.strip() for l in after if l.strip() and set(l.strip()) - set("=-")), "")
        main = "__main__" in src
        mods.append((f.stat().st_size, f.name, src.count("\n") + 1, doc[:90], main))
    mods.sort(reverse=True)
    out += ["", f"Python modules at top level ({len(mods)}), largest first:"]
    for size, name, nl, doc, main in mods[:40]:
        out.append(f"  {name:<32} {nl:>7,} lines{'  [entry]' if main else ''}  {doc}")
    if len(mods) > 40:
        out.append(f"  ... {len(mods) - 40} more")
    bats = sorted(p.name for p in rootp.glob("*.bat"))
    if bats:
        out += ["", "Scripts: " + ", ".join(bats)]
    tests = rootp / "tests"
    if tests.is_dir():
        groups = []
        for d in sorted(p for p in tests.iterdir() if p.is_dir() and p.name not in _SKIP_DIRS):
            n = sum(1 for _ in d.rglob("test_*.py"))
            if n:
                groups.append(f"{d.name} ({n})")
        out += ["", "Test groups: " + ", ".join(groups)]
    for nf in NOTES_FILES:
        p = rootp / nf
        if p.is_file():
            out += ["", f"═══ {nf} (project rules — follow these) ═══",
                    *_clip(p.read_text(encoding="utf-8", errors="replace").splitlines(), 150)]
            break
    else:
        out += ["", f"(No {NOTES_FILES[0]} in this project — create one to pin rules for every coding session.)"]
    return "\n".join(out)


# ══════════════════════════════════════════════════════════════════════════════
# Registration
# ══════════════════════════════════════════════════════════════════════════════
TOOL_NAMES = (
    "apply_patch", "run_tests", "tests_for_file",
    "find_definition", "find_references", "call_graph",
    "git_status", "git_diff", "git_log", "git_blame",
    "checkpoint_files", "list_checkpoints", "rollback_checkpoint",
    "tail_log", "http_probe", "pwa_check", "project_overview",
)


async def _thread(fn, *a, **k):
    import asyncio
    return await asyncio.to_thread(fn, *a, **k)


async def apply_patch(filepath: str, patch: str, dry_run: bool = False,
                      allow_syntax_errors: bool = False) -> str:
    """
    CODE TOOLS — Edit a file by applying a unified diff. PREFERRED edit tool for code.

    Use it instead of str_replace_in_file / line_replace_in_file for any code edit:
      • Context (' ') and removed ('-') lines are checked against the file, so a
        stale view of the file fails cleanly instead of editing the wrong place.
      • Encoding, BOM and CRLF/LF are kept exactly; the file's own context lines
        are kept byte for byte.
      • If every line of a hunk is off by the same number of spaces (the tool-call
        indentation padding bug), the shift is detected and the '+' lines are
        corrected to match. The result reports when this happened.
      • A .py file that parsed before and would not parse after is refused
        (allow_syntax_errors=True for a deliberate multi-step edit).
      • All hunks or nothing. Backup (.bakN) before writing; the file is queued for
        re-indexing automatically when it is in an indexed folder.

    Patch format — standard unified diff; file headers optional:
        @@ -120,3 +120,4 @@
         def foo(x):
        -    return x
        +    y = x * 2
        +    return y
    The @@ line number is a hint (the nearest match wins); hunks without @@ work
    when their context is unique. Keep 2-3 context lines around each change.

    Args:
        filepath:            File to patch (must be writable-allowlisted).
        patch:               Unified diff text with one or more hunks.
        dry_run:             Show the result diff without writing.
        allow_syntax_errors: Let a .py edit leave the file unparseable.
    """
    return await _thread(apply_patch_impl, filepath, patch, dry_run, allow_syntax_errors)


async def run_tests(paths: str, keyword: str = "", markers: str = "", human: Optional[bool] = None,
                    extra_args: str = "", timeout_sec: int = 600, full: bool = False) -> str:
    """
    DEV TOOLS — Run TARGETED pytest tests and get a short summary: pass/fail counts,
    failing test ids, the first failure's traceback, and the duration.

    Use this after every code change, with only the tests that cover what changed
    (find them with tests_for_file). Never run the whole suite (~45 min) unless the
    user asked: an empty paths is refused unless full=True.

    Runs `python -m pytest <paths> -q -rfE --tb=short` from the project root (the
    folder with pytest.ini) with a throwaway AIPROWLER_TEST_STATE_DIR, so tests
    never touch the real database — same as run_tests.bat.

    GUI E2E tests (paths under a tests\\gui_*e2e* folder) run in human mode
    (--human: visible browser, slowed clicks, key-by-key typing) unless human=False.

    Args:
        paths:       Test files / folders / node ids, comma separated
                     (e.g. "tests\\mcp_tests\\test_apply_patch.py").
        keyword:     pytest -k expression.
        markers:     pytest -m expression.
        human:       Force human mode on/off; default: on for GUI E2E paths only.
        extra_args:  Extra pytest arguments (space separated), e.g. "-x --lf".
        timeout_sec: Kill after this many seconds (default 600). For longer runs use
                     run_script_start with run_tests.bat.
        full:        Allow a full-suite run (only when the user asked for it).
    """
    return await _thread(run_tests_impl, paths, keyword, markers, human, extra_args, timeout_sec, full)


async def tests_for_file(filepath: str, symbol: str = "", max_results: int = 10) -> str:
    """
    DEV TOOLS — Find the test files most likely to cover a source file (and,
    optionally, a function or class in it), ranked by name match, imports and
    mentions. Use before run_tests to pick targeted tests.

    Args:
        filepath:    Source file that changed.
        symbol:      Optional function/class name — only tests that mention it.
        max_results: How many test files to list (default 10).
    """
    return await _thread(tests_for_file_impl, filepath, symbol, max_results)


async def find_definition(symbol: str, root: str = "", max_results: int = 15) -> str:
    """
    CODE INTELLIGENCE — Where is a symbol defined? Parses Python with ast (cached,
    always current — reads files on disk, so it never sees a stale index), and
    matches JS function definitions in .js/.html.

    Args:
        symbol: Name, or dotted name for a method ("ClassName.method").
        root:   Project folder to search (remembered after the first call).
        max_results: Cap on results.
    Returns file:line ranges, the def line and the first docstring line.
    """
    return await _thread(find_definition_impl, symbol, root, max_results)


async def find_references(symbol: str, root: str = "", include_tests: bool = True,
                          include_non_python: bool = True, max_results: int = 80) -> str:
    """
    CODE INTELLIGENCE — Every place a name is used: Python names, attributes,
    imports and keyword arguments (from the AST, so comments and strings in .py are
    skipped), plus whole-word matches in .js/.html/.bat/.iss/.json/.md/.css files.
    Run this BEFORE renaming or changing a function's signature or behaviour.

    Args:
        symbol:             Name to look for (last part of a dotted name is used).
        root:               Project folder (remembered after the first call).
        include_tests:      Include the tests folder (default True).
        include_non_python: Include JS/HTML/BAT/ISS etc. (default True).
        max_results:        Cap on listed lines.
    """
    return await _thread(find_references_impl, symbol, root, include_tests, include_non_python, max_results)


async def call_graph(function: str, root: str = "", depth: int = 1, max_results: int = 60) -> str:
    """
    CODE INTELLIGENCE — Callers and callees of a Python function: which project
    functions it calls, and who calls it (depth 1-3 levels up). Calls are matched by
    name, so read the listed sites before relying on them.

    Args:
        function: Function name or "Class.method".
        root:     Project folder (remembered after the first call).
        depth:    Caller levels to follow (1-3, default 1).
    """
    return await _thread(call_graph_impl, function, root, depth, max_results)


async def git_status(path: str = "") -> str:
    """GIT (read-only) — Branch, last commit and changed/untracked files for the repo containing path."""
    return await _thread(git_status_impl, path)


async def git_diff(path: str = "", staged: bool = False, ref: str = "", stat_only: bool = False,
                   max_lines: int = 300) -> str:
    """
    GIT (read-only) — Uncommitted changes. path = a file (diff just that file) or a
    folder inside the repo (whole repo). staged=True for the index; ref to compare
    against a commit/branch (e.g. "HEAD~3"); stat_only=True for a file summary.
    """
    return await _thread(git_diff_impl, path, staged, ref, stat_only, max_lines)


async def git_log(path: str = "", n: int = 15) -> str:
    """GIT (read-only) — Recent commits; give a file path to see that file's history (follows renames)."""
    return await _thread(git_log_impl, path, n)


async def git_blame(filepath: str, start_line: int, end_line: int = 0) -> str:
    """
    GIT (read-only) — Who changed these lines, when, and in which commit (with each
    commit's message). Use it to learn WHY code looks the way it does before changing it.
    end_line defaults to start_line + 20 (max 200 lines).
    """
    return await _thread(git_blame_impl, filepath, start_line, end_line)


async def checkpoint_files(filepaths: str, name: str = "", note: str = "") -> str:
    """
    CODE TOOLS — Snapshot files before a risky multi-file change (works with or
    without git). Saved under ~/.ai-prowler/checkpoints/. Restore with
    rollback_checkpoint.

    Args:
        filepaths: Comma separated files (max 50).
        name:      Short label.
        note:      What you are about to change.
    """
    return await _thread(checkpoint_files_impl, filepaths, name, note)


async def list_checkpoints(n: int = 15) -> str:
    """CODE TOOLS — List saved checkpoints, newest first."""
    return await _thread(list_checkpoints_impl, n)


async def rollback_checkpoint(checkpoint_id: str, filepaths: str = "", dry_run: bool = False) -> str:
    """
    CODE TOOLS — Restore files from a checkpoint. Each current file is backed up
    (.bakN) first, and the normal write allowlist applies. filepaths limits the
    restore to some of the checkpoint's files; dry_run shows what would change.
    """
    return await _thread(rollback_checkpoint_impl, checkpoint_id, filepaths, dry_run)


async def tail_log(name: str = "mcp_server", lines: int = 80, filter: str = "", since_minutes: int = 0) -> str:
    """
    DEV TOOLS — Tail one of AI-Prowler's own logs to see what really happened at run time.

    Args:
        name:          mcp_server (alias mcp), startup, audit, stdio (newest stdio log),
                       hang, install, or any file name in ~/.ai-prowler/logs.
        lines:         Lines to return (max 500).
        filter:        Case-insensitive regex, e.g. "error|traceback|/remote/".
        since_minutes: Only lines from the last N minutes (timestamped logs).
    """
    return await _thread(tail_log_impl, name, lines, filter, since_minutes)


async def http_probe(url: str, method: str = "GET", body: str = "", expect_status: int = 0,
                     auth: str = "none", timeout_sec: int = 15, max_chars: int = 2000) -> str:
    """
    DEV TOOLS — Call an endpoint on THIS machine (localhost / 127.0.0.1 only) and
    report status, time, content type and the start of the body. Use it after
    changing an HTTP handler (/jobs/, /remote/, /pwa-api, /health …).

    Args:
        url:           e.g. "http://127.0.0.1:8000/health".
        method:        GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS.
        body:          Request body (JSON is detected).
        expect_status: Mark success only for this status (default: any 2xx/3xx).
        auth:          "local" adds the install's own bearer token (never shown).
    """
    return await _thread(http_probe_impl, url, method, body, expect_status, auth, timeout_sec, max_chars)


async def pwa_check(url: str, wait_ms: int = 1500, viewport: str = "mobile", click: str = "",
                    screenshot: bool = True, timeout_sec: int = 60) -> str:
    """
    DEV TOOLS — Load a localhost page in headless Chromium (Playwright) and report
    uncaught JS errors, console errors/warnings, failed requests and 4xx/5xx
    responses, with a screenshot. Catches PWA bugs (bad escaping in onclick
    handlers, missing assets) right after an edit.

    Args:
        url:        localhost URL, e.g. "http://127.0.0.1:8000/jobs/".
        wait_ms:    Extra wait after load for scripts to run (default 1500).
        viewport:   "mobile" (390x844) or "desktop".
        click:      Optional CSS selector to click once, then wait again.
        screenshot: Save a PNG under ~/.ai-prowler/pwa_checks/ (default True).
    """
    return await _thread(pwa_check_impl, url, wait_ms, viewport, click, screenshot, timeout_sec)


async def project_overview(root: str = "") -> str:
    """
    CODE TOOLS — One-call orientation for a coding session: version, git state,
    folders, top-level modules (size, entry points, one-line purpose), scripts,
    test groups, and the project's coding-rules file (AI_PROWLER_CODING_NOTES.md /
    CLAUDE.md). Call it FIRST in any coding session on a project.

    Args:
        root: Project folder (remembered for the code-intelligence tools).
    """
    return await _thread(project_overview_impl, root)


_TOOL_FUNCS = (apply_patch, run_tests, tests_for_file, find_definition, find_references, call_graph,
               git_status, git_diff, git_log, git_blame, checkpoint_files, list_checkpoints,
               rollback_checkpoint, tail_log, http_probe, pwa_check, project_overview)


def register(mcp, hooks) -> list:
    """Register every coding tool on mcp (AI-Prowler's counting/gating mcp.tool)."""
    set_hooks(hooks)
    for fn in _TOOL_FUNCS:
        mcp.tool()(fn)
    return [fn.__name__ for fn in _TOOL_FUNCS]
