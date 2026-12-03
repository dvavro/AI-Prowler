"""
tests/mcp_tests/test_coding_tools.py — coding_tools.py (v10.0.0, 2026-12-03)

CT-01..CT-09  apply_patch engine + apply_patch_impl (encoding, CRLF, BOM,
              indentation correction, all-or-nothing, syntax guard, dry run)
CT-10..CT-13  run_tests / summarize_pytest / tests_for_file
CT-14..CT-16  find_definition / find_references / call_graph
CT-17..CT-18  checkpoints, tail_log
CT-19..CT-21  http_probe, git tools, project_overview
CT-22         pwa_check (headless; skipped without Playwright)
CT-23..CT-26  wiring into ai_prowler_mcp: Tier A, catalog, instructions,
              auto re-index queue

The tools run against throwaway folders with fake hooks; read_text /
apply_le are AI-Prowler's real helpers so encoding behaviour is the real one.
Run: run_tests(paths="tests\\mcp_tests\\test_coding_tools.py")
"""
from __future__ import annotations

import http.server
import json
import shutil
import subprocess
import sys
import textwrap
import threading
from pathlib import Path
from types import SimpleNamespace

import pytest

_SRC = Path(__file__).resolve().parent.parent.parent
if str(_SRC) not in sys.path:
    sys.path.insert(0, str(_SRC))

import coding_tools as ct


@pytest.fixture(scope="module")
def mcp_mod():
    import ai_prowler_mcp as ap
    ap._prewarm_event.set()
    return ap


@pytest.fixture
def hooks(tmp_path, mcp_mod):
    root = tmp_path / "proj"
    root.mkdir()
    state = tmp_path / "state"
    (state / "logs").mkdir(parents=True)
    calls = SimpleNamespace(backups=[], writes=[], reindexed=[], counter=0)

    def _inside(p):
        rp = Path(p).resolve()
        try:
            rp.relative_to(tmp_path.resolve())
            return str(rp), None
        except ValueError:
            return None, f"🚫 Access denied — '{p}'"

    def _backup(p):
        b = str(p) + f".bak{len(calls.backups) + 1}"
        shutil.copy2(p, b)
        calls.backups.append(b)
        return b, None

    def _counter():
        calls.counter += 1
        return True, ""

    def _overwrite(p, data):
        Path(p).write_bytes(data)
        calls.writes.append(p)

    def _reindex(p):
        calls.reindexed.append(p)
        return "queued"

    h = SimpleNamespace(
        resolve_read=_inside,
        resolve_write=lambda p, queue=True: _inside(p),
        read_text=mcp_mod._read_text_preserving_endings,
        apply_le=mcp_mod._apply_line_ending,
        make_backup=_backup, write_counter=_counter, overwrite=_overwrite,
        schedule_reindex=_reindex, state_dir=str(state), log_dir=str(state / "logs"),
        python_exe=sys.executable,
    )
    ct.set_hooks(h)
    ct._LAST_ROOT["root"] = ""
    yield SimpleNamespace(root=root, state=state, calls=calls, h=h, tmp=tmp_path)
    ct.set_hooks(None)


SRC = textwrap.dedent("""\
    def add(a, b):
        return a + b


    class Calc:
        def total(self, xs):
            out = 0
            for x in xs:
                out = add(out, x)
            return out
    """)


# ── CT-01..09 apply_patch ────────────────────────────────────────────────────
def test_CT01_exact_hunk():
    patch = "@@ -1,2 +1,3 @@\n def add(a, b):\n-    return a + b\n+    s = a + b\n+    return s\n"
    new, rep = ct.apply_hunks(SRC, ct.parse_patch(patch))
    assert "    s = a + b\n    return s\n" in new
    assert "exact" in rep[0]


def test_CT02_uniform_indent_slip_is_corrected():
    # Whole hunk written 2 spaces too far left (the tool-call padding bug, reversed):
    # the file has 4/8/8/12 spaces, the patch 2/6/6/10.
    patch = ("@@ -6,4 +6,4 @@\n"
             " " + "  def total(self, xs):\n"
             " " + "      out = 0\n"
             " " + "      for x in xs:\n"
             "-" + "          out = add(out, x)\n"
             "+" + "          out = add(out, x * 2)\n")
    new, rep = ct.apply_hunks(SRC, ct.parse_patch(patch))
    assert "            out = add(out, x * 2)\n" in new
    assert "indentation corrected by +2" in rep[0]


def test_CT03_trailing_whitespace_tolerated():
    src = "a = 1   \nb = 2\n"
    new, rep = ct.apply_hunks(src, ct.parse_patch("@@ -1,2 +1,2 @@\n a = 1\n-b = 2\n+b = 3\n"))
    assert new == "a = 1   \nb = 3\n"           # file's own context bytes kept
    assert "trailing whitespace" in rep[0]


def test_CT04_ambiguous_needs_hint_and_nearest_wins():
    src = "x = 1\ny = 0\nx = 1\ny = 0\n"
    with pytest.raises(ct.PatchError, match="matches 2 places"):
        ct.apply_hunks(src, ct.parse_patch(" x = 1\n-y = 0\n+y = 9\n"))
    new, _ = ct.apply_hunks(src, ct.parse_patch("@@ -3,2 +3,2 @@\n x = 1\n-y = 0\n+y = 9\n"))
    assert new == "x = 1\ny = 0\nx = 1\ny = 9\n"


def test_CT05_already_applied_and_no_match():
    with pytest.raises(ct.PatchError, match="already"):
        ct.apply_hunks("a\nb2\n", ct.parse_patch(" a\n-b\n+b2\n"))
    with pytest.raises(ct.PatchError, match="did not match"):
        ct.apply_hunks("a\nc\n", ct.parse_patch(" a\n-b\n+b2\n"))


def test_CT06_pure_insertion_goes_after_the_numbered_line():
    new, _ = ct.apply_hunks("l1\nl2\nl3\n", ct.parse_patch("@@ -2,0 +3,1 @@\n+NEW\n"))
    assert new == "l1\nl2\nNEW\nl3\n"


def test_CT07_crlf_bom_kept_backup_counter_reindex(hooks):
    f = hooks.root / "w.py"
    f.write_bytes(b"\xef\xbb\xbf" + SRC.replace("\n", "\r\n").encode("utf-8"))
    out = ct.apply_patch_impl(str(f), "@@ -2 +2 @@\n-    return a + b\n+    return b + a  # é\n")
    assert out.startswith("✅"), out
    raw = f.read_bytes()
    assert raw.startswith(b"\xef\xbb\xbf")
    assert b"return b + a  # \xc3\xa9\r\n" in raw
    assert b"\n" not in raw.replace(b"\r\n", b"")         # still pure CRLF
    assert hooks.calls.backups and hooks.calls.counter == 1
    assert hooks.calls.reindexed == [str(f.resolve())]


def test_CT08_all_or_nothing_and_dry_run(hooks):
    f = hooks.root / "m.py"
    f.write_text(SRC, encoding="utf-8")
    bad = ("@@ -2 +2 @@\n-    return a + b\n+    return a - b\n"
           "@@ -9 +9 @@\n-                out = nothing\n+                out = 0\n")
    out = ct.apply_patch_impl(str(f), bad)
    assert out.startswith("❌") and "hunk 2" in out
    assert f.read_text(encoding="utf-8") == SRC and not hooks.calls.writes
    out = ct.apply_patch_impl(str(f), "@@ -2 +2 @@\n-    return a + b\n+    return a - b\n", dry_run=True)
    assert "DRY RUN" in out and "+    return a - b" in out
    assert f.read_text(encoding="utf-8") == SRC


def test_CT09_python_syntax_guard(hooks):
    f = hooks.root / "s.py"
    f.write_text(SRC, encoding="utf-8")
    broken = "@@ -1,2 +1,2 @@\n-def add(a, b):\n+def add(a, b)\n     return a + b\n"
    out = ct.apply_patch_impl(str(f), broken)
    assert out.startswith("❌ Patch refused") and f.read_text(encoding="utf-8") == SRC
    out = ct.apply_patch_impl(str(f), broken, allow_syntax_errors=True)
    assert out.startswith("✅") and "does not parse" in out


# ── CT-10..13 tests ──────────────────────────────────────────────────────────
def test_CT10_summarize_pytest():
    out = textwrap.dedent("""\
        ..F
        =================================== FAILURES ===================================
        ___________________________________ test_b ___________________________________
            def test_b():
        >       assert 1 == 2
        E       assert 1 == 2
        tests/test_x.py:5: AssertionError
        ___________________________________ test_c ___________________________________
        =========================== short test summary info ============================
        FAILED tests/test_x.py::test_b - assert 1 == 2
        1 failed, 2 passed in 0.12s
        """)
    s = ct.summarize_pytest(out)
    assert s["counts"] == {"failed": 1, "passed": 2}
    assert s["failed"] == ["tests/test_x.py::test_b - assert 1 == 2"]
    assert any("assert 1 == 2" in l for l in s["first_failure"])
    assert not any("test_c" in l for l in s["first_failure"])


def test_CT11_run_tests_refuses_full_and_picks_human(hooks, monkeypatch):
    assert "No test paths" in ct.run_tests_impl("")
    (hooks.root / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    gui = hooks.root / "tests" / "gui_jobs_e2e"
    gui.mkdir(parents=True)
    (gui / "test_g.py").write_text("def test_g():\n    pass\n", encoding="utf-8")
    seen = {}

    def fake_run(argv, **kw):
        seen["argv"], seen["env"], seen["cwd"] = argv, kw["env"], kw["cwd"]
        return SimpleNamespace(returncode=0, stdout="1 passed in 0.01s\n", stderr="")
    monkeypatch.setattr(ct.subprocess, "run", fake_run)
    out = ct.run_tests_impl(str(gui / "test_g.py") + "::test_g")
    assert out.startswith("✅") and "human mode" in out
    assert "--human" in seen["argv"] and seen["argv"][3].endswith("test_g.py::test_g")
    assert seen["env"]["AIPROWLER_TEST_STATE_DIR"] and Path(seen["cwd"]) == hooks.root.resolve()
    ct.run_tests_impl(str(gui / "test_g.py"), human=False)
    assert "--human" not in seen["argv"]


def test_CT12_run_tests_real_pytest(hooks):
    (hooks.root / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    t = hooks.root / "tests"
    t.mkdir()
    (t / "test_x.py").write_text("def test_a():\n    assert True\n\ndef test_b():\n    assert 1 == 2\n",
                                 encoding="utf-8")
    out = ct.run_tests_impl(str(t / "test_x.py"), timeout_sec=120)
    assert out.startswith("❌"), out
    assert "1 failed, 1 passed" in out and "test_x.py::test_b" in out and "assert 1 == 2" in out


def test_CT13_tests_for_file(hooks):
    (hooks.root / "pytest.ini").write_text("[pytest]\n", encoding="utf-8")
    (hooks.root / "calc.py").write_text(SRC, encoding="utf-8")
    t = hooks.root / "tests"
    t.mkdir()
    (t / "test_calc.py").write_text("import calc\n\ndef test_t():\n    calc.Calc().total([1])\n", encoding="utf-8")
    (t / "test_other.py").write_text("def test_o():\n    pass\n", encoding="utf-8")
    out = ct.tests_for_file_impl(str(hooks.root / "calc.py"))
    assert "test_calc.py" in out and "test_other.py" not in out
    assert "test_calc.py" in ct.tests_for_file_impl(str(hooks.root / "calc.py"), symbol="total")


# ── CT-14..16 code intelligence ──────────────────────────────────────────────
def _codebase(root: Path):
    (root / "calc.py").write_text(SRC, encoding="utf-8")
    (root / "app.py").write_text("from calc import Calc, add\n\ndef run():\n    return Calc().total([add(1, 2)])\n",
                                 encoding="utf-8")
    (root / "ui.js").write_text("function runCalc() { return 1; }\n// calls add later\n", encoding="utf-8")


def test_CT14_find_definition(hooks):
    _codebase(hooks.root)
    out = ct.find_definition_impl("Calc.total", root=str(hooks.root))
    assert "calc.py:6-10" in out and "[def] Calc.total" in out
    assert "ui.js:1" in ct.find_definition_impl("runCalc")          # root remembered


def test_CT15_find_references(hooks):
    _codebase(hooks.root)
    out = ct.find_references_impl("add", root=str(hooks.root))
    assert "calc.py:1" in out and "calc.py:9" in out and "app.py:1" in out and "app.py:4" in out
    assert "ui.js:2" in out
    assert "ui.js" not in ct.find_references_impl("add", root=str(hooks.root), include_non_python=False)


def test_CT16_call_graph(hooks):
    _codebase(hooks.root)
    out = ct.call_graph_impl("add", root=str(hooks.root), depth=2)
    assert "← Calc.total" in out and "← run" in out
    assert "→ add" in ct.call_graph_impl("Calc.total", root=str(hooks.root))


# ── CT-17..18 checkpoints, tail_log ──────────────────────────────────────────
def test_CT17_checkpoint_and_rollback(hooks):
    a, b = hooks.root / "a.txt", hooks.root / "b.txt"
    a.write_text("A1", encoding="utf-8")
    b.write_text("B1", encoding="utf-8")
    out = ct.checkpoint_files_impl(f"{a},{b}", name="before change", note="test")
    cid = out.split("Checkpoint ")[1].split(":")[0]
    a.write_text("A2", encoding="utf-8")
    assert cid in ct.list_checkpoints_impl()
    assert "would be restored" in ct.rollback_checkpoint_impl(cid, dry_run=True)
    assert a.read_text(encoding="utf-8") == "A2"
    out = ct.rollback_checkpoint_impl(cid)
    assert a.read_text(encoding="utf-8") == "A1" and "already matches" in out
    assert hooks.calls.backups                                       # A2 kept as .bakN
    assert "Invalid" in ct.rollback_checkpoint_impl("../x")


def test_CT18_tail_log(hooks):
    log = hooks.state / "logs" / "mcp_server.log"
    log.write_text("".join(f"2026-12-03 10:00:{i:02d} INFO line {i}\n" for i in range(50))
                   + "2026-12-03 10:01:00 ERROR boom\n", encoding="utf-8")
    out = ct.tail_log_impl("mcp", lines=5)
    assert "ERROR boom" in out and "line 46" in out and "line 40" not in out
    assert ct.tail_log_impl("mcp", filter="error").count("\n") == 1
    assert "Unknown log" in ct.tail_log_impl("C:/Windows/win.ini")


# ── CT-19..21 http_probe, git, project_overview ──────────────────────────────
def test_CT19_http_probe(hooks):
    assert ct.http_probe_impl("https://example.com/").startswith("🚫")

    class H(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            body = b'{"ok": true}' if self.path == "/health" else b"nope"
            self.send_response(200 if self.path == "/health" else 404)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        port = srv.server_address[1]
        ok = ct.http_probe_impl(f"http://127.0.0.1:{port}/health")
        assert ok.startswith("✅") and "→ 200" in ok and '"ok": true' in ok
        assert ct.http_probe_impl(f"http://127.0.0.1:{port}/x").startswith("❌")
        assert ct.http_probe_impl(f"http://127.0.0.1:{port}/x", expect_status=404).startswith("✅")
    finally:
        srv.shutdown()


@pytest.mark.skipif(shutil.which("git") is None, reason="git not installed")
def test_CT20_git_tools(hooks):
    r = hooks.root
    g = lambda *a: subprocess.run(["git", "-C", str(r), *a], capture_output=True, text=True, check=True)
    g("init", "-q")
    g("config", "user.email", "t@example.com")
    g("config", "user.name", "Tester")
    (r / "f.py").write_text("x = 1\n", encoding="utf-8")
    g("add", "f.py")
    g("commit", "-q", "-m", "first commit")
    (r / "f.py").write_text("x = 2\n", encoding="utf-8")
    assert "f.py" in ct.git_status_impl(str(r)) and "first commit" in ct.git_status_impl(str(r))
    assert "+x = 2" in ct.git_diff_impl(str(r / "f.py"))
    assert "first commit" in ct.git_log_impl(str(r / "f.py"))
    assert "Tester" in ct.git_blame_impl(str(r / "f.py"), 1, 1) or "Not Committed" in ct.git_blame_impl(str(r / "f.py"), 1, 1)
    assert "ref may only" in ct.git_diff_impl(str(r), ref="HEAD; rm -rf")


def test_CT21_project_overview(hooks):
    _codebase(hooks.root)
    (hooks.root / "VERSION").write_text("10.0.0", encoding="utf-8")
    out = ct.project_overview_impl(str(hooks.root))
    assert "VERSION 10.0.0" in out and "calc.py" in out and "No AI_PROWLER_CODING_NOTES.md" in out
    (hooks.root / "AI_PROWLER_CODING_NOTES.md").write_text("# Rules\n- Never run RAG_RUN.bat\n", encoding="utf-8")
    assert "Never run RAG_RUN.bat" in ct.project_overview_impl()


# ── CT-22 pwa_check ──────────────────────────────────────────────────────────
@pytest.mark.slow
def test_CT22_pwa_check_reports_js_errors(hooks):
    pytest.importorskip("playwright")
    page = hooks.root / "index.html"
    page.write_text("<html><head><title>T</title></head><body><script>"
                    "console.error('bad thing'); undefinedFn();</script></body></html>", encoding="utf-8")

    class H(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *a, **k):
            super().__init__(*a, directory=str(hooks.root), **k)

        def log_message(self, *a):
            pass
    srv = http.server.HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        out = ct.pwa_check_impl(f"http://127.0.0.1:{srv.server_address[1]}/index.html", wait_ms=300)
    finally:
        srv.shutdown()
    if "Executable doesn't exist" in out:
        pytest.skip("Playwright browsers not installed")
    assert out.startswith("❌") and "undefinedFn" in out and "bad thing" in out and "Screenshot" in out


# ── CT-23..26 wiring into ai_prowler_mcp ─────────────────────────────────────
def test_CT23_every_tool_is_tier_a_and_catalogued(mcp_mod):
    from mcp_tool_catalog import TOOL_CATALOG, PERSONAL
    names = [fn.__name__ for fn in ct._TOOL_FUNCS]
    assert tuple(names) == ct.TOOL_NAMES
    for n in names:
        assert n in mcp_mod._TIER_A_SUPPRESSED, n
        assert n in TOOL_CATALOG and TOOL_CATALOG[n].modes == PERSONAL, n
        assert TOOL_CATALOG[n].category == "file_code_tools"


def test_CT24_registered_through_counting_wrapper(mcp_mod):
    seen = []
    fake = SimpleNamespace(tool=lambda *a, **k: (lambda fn: seen.append(fn.__name__) or fn))
    old = ct._H
    try:
        assert ct.register(fake, old) == list(ct.TOOL_NAMES) and seen == list(ct.TOOL_NAMES)
    finally:
        ct.set_hooks(old)
    hooks = mcp_mod._coding_tools_hooks()
    for attr in ("resolve_read", "resolve_write", "read_text", "apply_le", "make_backup",
                 "write_counter", "overwrite", "schedule_reindex", "state_dir", "log_dir", "python_exe"):
        assert getattr(hooks, attr), attr


def test_CT25_instructions_carry_coding_workflow(mcp_mod):
    if mcp_mod._IS_SERVER_MODE:
        assert "CODING WORKFLOW" not in mcp_mod._INSTRUCTIONS
    else:
        assert "CODING WORKFLOW" in mcp_mod._INSTRUCTIONS
        for word in ("project_overview", "apply_patch", "find_references", "run_tests", "tests_for_file"):
            assert word in mcp_mod._CODING_INSTRUCTIONS_MARK


def test_CT26_auto_reindex_only_queues_indexed_files(mcp_mod, tmp_path, monkeypatch):
    indexed, other = tmp_path / "indexed", tmp_path / "other"
    indexed.mkdir()
    other.mkdir()
    import rag_preprocessor
    monkeypatch.setattr(rag_preprocessor, "load_auto_update_list", lambda: [str(indexed)])
    monkeypatch.setattr(mcp_mod, "_auto_reindex_pending", {})
    assert "not in an indexed folder" in mcp_mod._auto_reindex_schedule(str(other / "x.py"))
    st = mcp_mod._auto_reindex_schedule(str(indexed / "x.py"))
    assert st.startswith("queued") and "under pytest" in st
    assert str((indexed / "x.py").resolve()) in mcp_mod._auto_reindex_pending
    assert mcp_mod._reindex_file_after_write(str(indexed / "y.py")).startswith("queued")
