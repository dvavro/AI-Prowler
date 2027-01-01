"""
AI-Prowler 6.0.0 — pytest harness conftest.py
=============================================

Shared fixtures used by every functional test.

Design goals
------------
1. **Total isolation per test** — every test gets a brand-new ChromaDB,
   a brand-new tracking JSON, and a brand-new auto-update list. Tests
   never see each other's state.

2. **No cross-talk with the user's real install** — the user keeps their
   real database at ~/AI-Prowler/rag_database and ~/.rag_file_tracking.json.
   We MUST NOT touch those. Every fixture redirects the module-level
   globals to per-test temp paths BEFORE any indexing runs.

3. **Cache invalidation** — rag_preprocessor caches the ChromaDB client
   at module level (_chroma_client_cache). Pointing CHROMA_DB_PATH at a
   new temp dir is not enough; we have to call invalidate_chroma_cache()
   too. Otherwise test #2 reuses test #1's client and writes to the wrong
   directory.

4. **Don't load the embedding model 50 times** — it takes ~3-8 seconds.
   We accept this cost once per test in exchange for total isolation,
   but if the test suite gets too slow we can scope the heavy fixture
   to "module" instead of "function" and reset the *collection* between
   tests rather than the whole client.
"""
from __future__ import annotations

import json
import os
import gc
import shutil
import sys

# ── Raise the Windows CRT stdio handle limit ─────────────────────────────────
# Python on Windows defaults to 512 open file descriptors (the CRT _setmaxstdio
# default). A 1,400+ test suite that creates a ChromaDB PersistentClient per
# test exhausts this rapidly — leading to OSError [Errno 24] "Too many open
# files" late in the run even after the per-test invalidate_chroma_cache()
# teardown. Raising to 2048 (the CRT maximum) gives the GC headroom to reclaim
# handles before the limit is hit. This is a no-op on non-Windows platforms.
try:
    import ctypes as _ctypes
    _crt = _ctypes.cdll.msvcrt
    _new_limit = _crt._setmaxstdio(2048)
    print(f"\n[conftest] _setmaxstdio(2048) returned {_new_limit} "
          f"(2048=success, negative=error)", flush=True)
except (AttributeError, OSError) as _e:
    print(f"\n[conftest] _setmaxstdio failed: {_e}", flush=True)
from pathlib import Path

# ── Never write in Lexi's real activity or debug log (2026-12-26) ────────────
# The tests had put 235,000 made-up lines (100 MB) in ~/.ai-prowler/lexi_audit.jsonl. Set before lexi is
# imported: her session picks its log file once, when it loads. Programs a test starts inherit it.
if not os.environ.get("LEXI_AUDIT_PATH"):
    import atexit as _atexit
    import tempfile as _tempfile
    _lexi_logs = _tempfile.mkdtemp(prefix="lexi_test_logs_")
    _atexit.register(shutil.rmtree, _lexi_logs, ignore_errors=True)
    os.environ["LEXI_AUDIT_PATH"] = os.path.join(_lexi_logs, "lexi_audit.jsonl")
    os.environ.setdefault("LEXI_DEBUG_PATH", os.path.join(_lexi_logs, "lexi_debug.jsonl"))

# ── Lexi never moves the real browser's tabs in a test (lexi/open_tab.py, 2026-12-27) ──
os.environ.setdefault("AIPROWLER_LEXI_TABS", "0")

# ── A test window's Tcl is never thrown away by another thread (2026-12-31) ──────────
# A closed window waits for Python's garbage collector. When that ran in a background thread of a later test, Tcl
# stopped the whole run ("async handler deleted by the wrong thread", exit code 0x80000003) with no results. Its
# interpreter is kept until the tests end. (The app itself has one window, open until it closes.)
TK_KEPT: list = []
try:
    import tkinter as _tkinter
    _tk_init = _tkinter.Tk.__init__

    def _tk_init_kept(self, *a, **k):
        _tk_init(self, *a, **k)
        TK_KEPT.append(self.tk)

    if not getattr(_tkinter.Tk, "_kept_for_tests", False):
        _tkinter.Tk.__init__, _tkinter.Tk._kept_for_tests = _tk_init_kept, True
        _tkinter.Tk._kept_list = TK_KEPT

        # Its leftover variables and pictures: from another thread each waits a second for the window's loop, then gives up
        def _only_here(old):
            def __del__(self):
                import threading
                if threading.current_thread() is threading.main_thread():
                    old(self)
            return __del__

        for _c in (_tkinter.Variable, _tkinter.Image):
            _c.__del__ = _only_here(_c.__del__)
except ImportError:
    pass

# ── Never touch the real task-queue key / token files (2026-10-12) ───────────
# The Grok GUI tests had no isolation and overwrote the REAL
# ~/.ai-prowler/claude_api_key.txt and grok_api_key.txt with test values.
# Safety net for EVERY test: task_queue_automation's credential paths point
# into the test's own tmp folder. (Modules that set their own fake HOME keep
# doing so — their monkeypatches run after this and win.)
import pytest as _pytest_keys


@_pytest_keys.fixture(autouse=True)
def _never_touch_real_tqa_credentials(tmp_path, monkeypatch):
    try:
        import task_queue_automation as _tqa_iso
    except Exception:
        yield
        return
    _home = tmp_path / "_tqa_cred_isolation"
    for _name, _rel in (("API_KEY_PATH", "claude_api_key.txt"),
                        ("GROK_API_KEY_PATH", "grok_api_key.txt"),
                        ("OAUTH_TOKEN_PATH", "claude_oauth_token.json"),
                        ("OAUTH_TOKEN_PLAIN_PATH", "claude_oauth_token.txt"),
                        # 2026-10-22: what retire_cli_ai_routing() cleans up / the
                        # running-server config — never the real ~/.ai-prowler
                        ("RETIRED_AI_ROUTING_DIR", "ai_routing"),
                        ("RETIRED_AI_ROUTING_MARKER", "cli_ai_routing_retired.marker"),
                        ("RUNNING_SERVER_MCP_CONFIG_PATH", "claude_mcp_config_running.json"),
                        # 2026-11-01 API-key-only Task Queue: its run records (shared budget),
                        # scheduler state, run lock, and the old-CLI cleanup folder
                        ("RUNS_DB_PATH", "agent_database/task_queue.db"),
                        ("SCHED_STATE_PATH", "task_queue_scheduler.json"),
                        ("RUN_LOCK_PATH", "task_queue_run.lock"),
                        ("LEGACY_HOME", "legacy_home"),
                        # 2026-11-02: the AI Analysis Tasks run log (tests wrote the real one)
                        ("AUDIT_LOG_PATH", "autonomous_run_audit.log")):
        if hasattr(_tqa_iso, _name):
            monkeypatch.setattr(_tqa_iso, _name, _home / _rel)
    # The MCP server also writes every tool call to that log. It's heavy to import, so patch it only
    # once some test has loaded it (it stays loaded for the rest of the run).
    import sys as _sys_iso
    _apm_iso = _sys_iso.modules.get("ai_prowler_mcp")
    if _apm_iso is not None and hasattr(_apm_iso, "_AUDIT_LOG_PATH"):
        monkeypatch.setattr(_apm_iso, "_AUDIT_LOG_PATH", _home / "autonomous_run_audit.log")
    try:                                    # 2026-11-01: the retired queue file + its one-time move marker,
        import custom_tasks_manager as _ctm_iso   # and the tasks themselves (each runs on its own schedule)
        monkeypatch.setattr(_ctm_iso, "LEGACY_QUEUE_PATH", _home / "pending_tasks.json")
        monkeypatch.setattr(_ctm_iso, "QUEUE_RETIRED_MARKER", _home / "task_queue_retired.marker")
        monkeypatch.setattr(_ctm_iso, "CUSTOM_TASKS_PATH", _home / "custom_analysis_tasks.json")
    except Exception:
        pass
    try:                                    # 2026-11-01: the agents' own key files (desk_agent_providers)
        import desk_agent_providers as _prov_iso
        monkeypatch.setattr(_prov_iso, "AGENT_KEY_DIR", _home / "agent_keys")
    except Exception:
        pass
    try:                                    # 2026-11-01: the agents' budget-alert state (desk_agent_budget)
        import desk_agent_budget as _ab_iso
        monkeypatch.setattr(_ab_iso, "STATE_PATH", _home / "agent_budget_alerts.json")
        monkeypatch.setattr(_ab_iso, "send_fn", lambda *a, **k: [])
        monkeypatch.setattr(_ab_iso, "saved_budget_on", lambda: True)      # never this PC's own switch (2026-12-25)
    except Exception:
        pass
    try:                                    # 2026-12-26: the daily Jobs backup, on by default: never of the real jobs
        import db_backup_ops as _dbo_iso
        monkeypatch.setattr(_dbo_iso, "db_scheduled_backup", lambda db_path: (None, "not in tests"))
    except Exception:
        pass
    try:                                    # 2026-11-02: Proactive Alerts' "already emailed this" memory
        import scheduler_jobs as _sj_iso
        monkeypatch.setattr(_sj_iso, "_STATE_PATH", _home / "scheduler_alert_state.json")
    except Exception:
        pass
    # 2026-11-02 (David's View Log screenshot): every GUI test builds the app, and the Proactive
    # Alerts panel read the REAL scheduler_config.json — with real alerts switched on it started the
    # real engine, which wrote "Scheduler started/stopped" + "no default recipient" into the REAL
    # scheduler_log.txt (and could have emailed real alerts if a recipient had been found). Now the
    # engine's config, log and last-run file are throwaway ones for every test, and any engine a test
    # left running is stopped before the next test.
    _se_iso = None
    try:
        import scheduler_engine as _se_iso
        _home.mkdir(parents=True, exist_ok=True)
        if _se_iso.is_running():
            _se_iso.stop()
        monkeypatch.setattr(_se_iso, "CONFIG_PATH", _home / "scheduler_config.json")
        monkeypatch.setattr(_se_iso, "LOG_PATH", _home / "scheduler_log.txt")
        if hasattr(_se_iso, "_LAST_RUN_PATH"):
            monkeypatch.setattr(_se_iso, "_LAST_RUN_PATH", _home / "scheduler_last_run.json")
        monkeypatch.setattr(_se_iso, "_last_run", {})
        if hasattr(_se_iso, "_send_sms"):          # 2026-11-02: an alert test never sends a real text
            monkeypatch.setattr(_se_iso, "_send_sms", lambda to, text: True)
    except Exception:
        _se_iso = None
    yield
    if _se_iso is not None:
        try:
            if _se_iso.is_running():
                _se_iso.stop()          # stop while the paths still point at the test folder
        except Exception:
            pass


# ── Default-off groups (2026-10-12, David) ───────────────────────────────────
# "Job Tracker & Routing" and "SMS & WhatsApp" start OFF on a NEW install. The
# suite's throwaway state dir looks like a new install, which would switch off
# the Jobs app and every jobs/SMS tool the existing tests exercise. Record both
# groups as ON there (both modes) BEFORE ai_prowler_mcp is imported, so the
# suite keeps testing an install that uses them. The default-off behaviour
# itself is tested in its own folders (tests/unit/test_default_off_groups.py).
_tsd = os.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip()
if _tsd:
    try:
        _tc_path = Path(_tsd) / "tool_config.json"
        Path(_tsd).mkdir(parents=True, exist_ok=True)
        _tc_data = {}
        if _tc_path.exists():
            _tc_data = json.loads(_tc_path.read_text(encoding="utf-8-sig") or "{}")
        _tc_data.setdefault("schema_version", 1)
        _og = _tc_data.setdefault("optional_groups", {})
        for _m in ("personal", "server"):
            _sec = _og.setdefault(_m, {})
            for _g in ("job_tracker", "sms_whatsapp", "crm"):     # + the CRM (2026-12-10)
                _sec.setdefault(_g, True)
        _tc_path.write_text(json.dumps(_tc_data, indent=2), encoding="utf-8")
    except Exception as _e:
        print(f"\n[conftest] could not pre-enable default-off groups: {_e}", flush=True)

import pytest

# ──────────────────────────────────────────────────────────────────────────────
# Path setup: tell Python where rag_preprocessor.py lives.
#
# The user's repo layout is expected to be:
#
#   AI-Prowler/
#   ├── rag_preprocessor.py
#   ├── ai_prowler_mcp.py
#   ├── rag_gui.py
#   └── tests/
#       ├── conftest.py          <-- you are here
#       ├── unit/
#       └── ...
#
# So tests/.. is the source root. If your layout differs, set
# AI_PROWLER_SRC=/path/to/source in your environment before running pytest.
# ──────────────────────────────────────────────────────────────────────────────
_SRC = os.environ.get("AI_PROWLER_SRC")
if _SRC:
    SRC_ROOT = Path(_SRC).resolve()
else:
    SRC_ROOT = Path(__file__).resolve().parent.parent

if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


# ──────────────────────────────────────────────────────────────────────────────
# Windows console-signal guard (2026-10-01).
# On Windows, os.kill(pid, 0) and os.kill(pid, 1) do NOT probe a process: 0 is
# CTRL_C_EVENT and 1 is CTRL_BREAK_EVENT, sent to the whole console. One test
# doing that (WCS-01) killed run_tests.bat's PowerShell Tee-Object pipe, so full
# runs never showed pytest's end summary of failures and warnings. Any test that
# tries it now fails loudly instead of silently cutting off the run. Tests that
# mock os.kill (patch("os.kill")) are unaffected.
# ──────────────────────────────────────────────────────────────────────────────
if sys.platform == "win32":
    _real_os_kill = os.kill

    def _guarded_os_kill(pid, sig):
        if sig in (0, 1):
            raise RuntimeError(
                f"Test tried os.kill({pid}, {sig}) — on Windows that sends "
                f"{'Ctrl+C' if sig == 0 else 'Ctrl+Break'} to the console and kills "
                f"run_tests.bat's output. Mock os.kill instead.")
        return _real_os_kill(pid, sig)

    os.kill = _guarded_os_kill


# ──────────────────────────────────────────────────────────────────────────────
# Installed-files guard (2026-10-09). No test may change David's installed
# ~/.ai-prowler/config.json (or users.json, email_config.json,
# remote_access.json, license_seats.json): a test-run left his personal
# install's config.json reduced to a server-mode stub. Installed here, at
# import, before any test module or product module loads. See
# tests/installed_files_guard.py for how it works.
# ──────────────────────────────────────────────────────────────────────────────
import datetime as _dt_today
import importlib.util as _ilu_guard

_RUN_STARTED_ON = _dt_today.date.today()
if "installed_files_guard" not in sys.modules:
    _spec_guard = _ilu_guard.spec_from_file_location(
        "installed_files_guard", os.path.join(os.path.dirname(__file__), "installed_files_guard.py"))
    _guard_mod = _ilu_guard.module_from_spec(_spec_guard)
    sys.modules["installed_files_guard"] = _guard_mod
    _spec_guard.loader.exec_module(_guard_mod)
import installed_files_guard  # noqa: E402
installed_files_guard.install()


@pytest.fixture(autouse=True)
def _installed_files_guard(request):
    """Fails any test that tried to change an installed AI-Prowler file, and
    puts back any that a subprocess changed."""
    installed_files_guard.set_current_test(request.node.nodeid)
    installed_files_guard.take_violations()      # start clean
    yield
    installed_files_guard.clear_all_redirects()
    refused = installed_files_guard.take_violations()
    restored = installed_files_guard.check_and_restore()
    if refused or restored:
        pytest.fail("INSTALLED FILES GUARD — this test tried to change your installed "
                    "AI-Prowler files:\n  " + "\n  ".join(refused + restored), pytrace=False)


@pytest.fixture(autouse=True)
def _today_is_today(request):
    """A module's TODAY = date.today() is read when tests are collected. A full run that starts in the evening
    gets to some of them after midnight, and then it's yesterday (2026-12-30). Moves only a TODAY that was the
    day the run started; one set to a fixed date stays."""
    mod = getattr(request, "module", None)
    now = _dt_today.date.today()
    if mod is not None and type(getattr(mod, "TODAY", None)) is _dt_today.date and mod.TODAY == _RUN_STARTED_ON != now:
        mod.TODAY = now
    yield


@pytest.fixture(autouse=True)
def _no_leftover_tk_default_root():
    """2026-12-03 (full regression, David): a test that opens a Tk window and never closes it leaves it as Tk's
    default window. Every later tk.StringVar() / BooleanVar() made without a window (the settings builders do this)
    then lives in that dead test's interpreter, while the boxes live in the new test's - so a box and the value it
    saves read two different variables, and tests fail only in a long run, in whatever order. After each test, a
    default window that test left behind is closed and the default put back."""
    tkm = sys.modules.get("tkinter")
    before = getattr(tkm, "_default_root", None) if tkm else None
    yield
    tkm = sys.modules.get("tkinter")
    if tkm is None:
        return
    now = getattr(tkm, "_default_root", None)
    if now is not None and now is not before:
        try:
            now.destroy()
        except Exception:  # noqa: BLE001 - already gone
            pass
        tkm._default_root = before if before is not None else None


def pytest_sessionfinish(session, exitstatus):
    """Last line of defence: anything still changed at the end is put back."""
    installed_files_guard.set_current_test("(end of run)")
    for msg in installed_files_guard.check_and_restore():
        print(f"\n[installed-files guard] {msg}", flush=True)
    # 2026-12-20: test data must never stay in the REAL index (see module doc).
    try:
        _spec_rig = _ilu_guard.spec_from_file_location(
            "real_index_guard", os.path.join(os.path.dirname(__file__), "real_index_guard.py"))
        real_index_guard = _ilu_guard.module_from_spec(_spec_rig)
        _spec_rig.loader.exec_module(real_index_guard)
        real_index_guard.check(session)
    except Exception as exc:  # noqa: BLE001 - the guard must never break a run
        print(f"\n[real-index guard] skipped: {exc}", flush=True)


# ──────────────────────────────────────────────────────────────────────────────
# Module import — done lazily inside a fixture so that ANY pytest collection
# error (e.g. missing chromadb) shows up as a fixture failure for one test
# rather than a collection failure for the whole suite.
# ──────────────────────────────────────────────────────────────────────────────
@pytest.fixture(scope="session")
def rag():
    """Import rag_preprocessor exactly once per test session and return the module.

    Importing it has side effects (env vars, stdout wrapping, suppressing
    warnings) so we do it in a fixture rather than at the top of conftest —
    this keeps the import errors local to the tests that actually need it.
    """
    import rag_preprocessor as rag_module
    return rag_module


# ──────────────────────────────────────────────────────────────────────────────
# Per-test isolation fixture.
#
# This is the workhorse. Every functional test depends on it (directly or
# transitively). It:
#
#   1. Creates four temp paths (db dir, tracking JSON, auto-update JSON,
#      email index JSON) under pytest's tmp_path.
#   2. Saves the rag module's current globals so we can restore them.
#   3. Patches the globals to point at the temp paths.
#   4. Invalidates the ChromaDB client cache so the next get_chroma_client()
#      call opens a fresh client on the new path.
#   5. Yields the temp paths to the test.
#   6. On teardown: restores globals, invalidates cache again so the next
#      test starts clean.
#
# The reason we restore globals (rather than just leaving the temp ones in
# place) is so a developer running pytest can also have a normal AI-Prowler
# install on the same machine without it getting clobbered.
# ──────────────────────────────────────────────────────────────────────────────
@pytest.fixture
def isolated_env(tmp_path, rag, monkeypatch):
    """Yield a namespace containing per-test paths; auto-restores on teardown."""
    db_dir       = tmp_path / "chroma_db"
    tracking_db  = tmp_path / "tracking.json"
    auto_update  = tmp_path / "auto_update.json"
    email_index  = tmp_path / "email_index.json"
    sample_root  = tmp_path / "samples"

    db_dir.mkdir()
    sample_root.mkdir()
    # Touch the JSON files as empty so load_*_database() returns {} cleanly
    tracking_db.write_text("{}", encoding="utf-8")
    email_index.write_text("{}", encoding="utf-8")
    auto_update.write_text(json.dumps({"directories": []}), encoding="utf-8")

    # Patch module globals — monkeypatch handles restore for us.
    # NOTE: we patch by attribute name on the module, NOT by re-importing,
    # because the rag module's own functions reference these as module-scope
    # globals (not via 'from module import X' aliases).
    monkeypatch.setattr(rag, "CHROMA_DB_PATH", str(db_dir))
    monkeypatch.setattr(rag, "TRACKING_DB",    tracking_db)
    monkeypatch.setattr(rag, "AUTO_UPDATE_LIST", auto_update)
    monkeypatch.setattr(rag, "EMAIL_INDEX_DB", email_index)

    # v9.0.1: default the ChromaDB cold-init settle delay (see
    # get_chroma_client()'s docstring) to 0 for every isolated_env-backed
    # test. isolated_env is the thing that forces a fresh cold client init
    # per test via invalidate_chroma_cache() below, so without this every
    # test in the suite would pay the real ~1.5s delay on top of the model
    # load it already pays. tests/unit/test_chroma_cold_init_settle.py
    # overrides this back to a small nonzero value in its own tests to
    # actually exercise the delay.
    monkeypatch.setattr(rag, "_CHROMA_COLD_INIT_SETTLE_SECONDS", 0)

    # Cache invalidation — must run AFTER the patch so the next call rebuilds
    # against the new path.
    rag.invalidate_chroma_cache()

    # ── Production-database guard ─────────────────────────────────────────────
    # Record the real production database path and its mtime BEFORE the test
    # runs so teardown can assert it was never written to.  This turns a silent
    # corruption event into a loud, immediately-actionable test failure.
    # The index in use may be rag_database_v2 (index_upgrade.py, 2026-12-30).
    _real_db_path = Path.home() / "AI-Prowler" / "rag_database"
    try:
        import index_upgrade as _ixu_guard
        _real_db_path = Path(_ixu_guard.active_path(_real_db_path))
    except Exception:
        pass
    _real_db_mtime_before: float | None = None
    if _real_db_path.exists():
        try:
            _real_db_mtime_before = _real_db_path.stat().st_mtime
        except OSError:
            pass

    # Record every database folder THIS test process opens (2026-10-01).
    # The mtime check alone can't tell who changed the folder: the live
    # AI-Prowler on the same PC (file watcher, MCP re-index) writes to it too,
    # and whichever test happened to be running got blamed. rag_preprocessor
    # opens ChromaDB in exactly one place — chromadb.PersistentClient(path=...)
    # — so wrapping it shows whether this test really touched the real database.
    _opened_db_paths: list[str] = []
    try:
        import chromadb as _chromadb
        _real_persistent_client = _chromadb.PersistentClient

        def _recording_persistent_client(*args, **kwargs):
            _opened_db_paths.append(str(kwargs.get("path", args[0] if args else "")))
            return _real_persistent_client(*args, **kwargs)

        monkeypatch.setattr(_chromadb, "PersistentClient", _recording_persistent_client)
    except Exception:
        pass   # chromadb missing — the rag fixture reports that on its own

    class Env:
        pass
    env = Env()
    env.db_dir       = db_dir
    env.tracking_db  = tracking_db
    env.auto_update  = auto_update
    env.email_index  = email_index
    env.sample_root  = sample_root
    env.tmp_path     = tmp_path
    env.rag          = rag

    yield env

    # Teardown — invalidate the cache one more time so the NEXT test gets a
    # fresh client, not the one we just opened against the now-deleted tmp dir.
    # invalidate_chroma_cache() now also calls clear_system_cache() + gc.collect()
    # internally to release Rust-side SQLite/HNSW file handles promptly.
    # Without this, 1,400+ tests accumulate orphaned PersistentClient objects
    # faster than the GC can reclaim them, exhausting the OS file-handle limit
    # (Errno 24 "Too many open files") late in the full suite run.
    rag.invalidate_chroma_cache()
    # Belt-and-suspenders: run gc.collect() three times — each pass may
    # free more cyclic garbage that the previous pass made unreachable.
    # This is especially important for ChromaDB's Rust-backed PersistentClient
    # which holds ~35 kernel handles that only close when Python GC drops the
    # object. Three generations ensures even long-lived cyclic structures
    # are collected before the next test creates a new client.
    gc.collect()
    gc.collect()
    gc.collect()

    # ── Post-test production-database integrity check ─────────────────────────
    # If the real production database directory was modified during this test,
    # something bypassed the isolation sandbox and wrote to the live install.
    # Fail loudly NOW (at teardown) so pytest identifies the exact test
    # responsible, rather than letting the corruption silently accumulate and
    # only surface as a crash when the user next clicks Reindex in the GUI.
    if _real_db_mtime_before is not None and _real_db_path.exists():
        try:
            _real_db_mtime_after = _real_db_path.stat().st_mtime
        except OSError:
            _real_db_mtime_after = _real_db_mtime_before   # can't stat — don't crash teardown
        if _real_db_mtime_after != _real_db_mtime_before:
            def _is_real(p):
                try:
                    return Path(p).resolve() == _real_db_path.resolve()
                except Exception:
                    return False
            _this_test_opened_real = (any(_is_real(p) for p in _opened_db_paths)
                                      or _is_real(rag.CHROMA_DB_PATH))
            assert not _this_test_opened_real, (
                f"\n\n*** PRODUCTION DATABASE CORRUPTED BY THIS TEST ***\n"
                f"    Path:   {_real_db_path}\n"
                f"    Before: {_real_db_mtime_before}\n"
                f"    After:  {_real_db_mtime_after}\n"
                f"This test opened the real ~/AI-Prowler/rag_database and it changed.\n"
                f"Fix: ensure the test uses `isolated_env` and that\n"
                f"rag_preprocessor.CHROMA_DB_PATH was patched before any ChromaDB call,\n"
                f"OR ensure AIPROWLER_TEST_STATE_DIR is set in the environment\n"
                f"(run_tests.bat sets this automatically)."
            )
            # This test never opened the real database, so another program —
            # normally the AI-Prowler running on this PC (file watcher, an MCP
            # re-index) — changed it during the test. Report it, don't blame
            # the test.
            import warnings
            warnings.warn(
                f"{_real_db_path} changed during this test, but the test never opened "
                f"it — another program (most likely the AI-Prowler running on this PC) "
                f"wrote to it. Not a test failure.",
                UserWarning,
            )


# ──────────────────────────────────────────────────────────────────────────────
# Sample-file builders.
#
# Tests that need "a folder with one of every supported extension" get it
# via this fixture rather than building it inline. Keeps tests short and
# means if a new extension is added we update one place.
# ──────────────────────────────────────────────────────────────────────────────
@pytest.fixture
def sample_files(isolated_env):
    """Populate isolated_env.sample_root with a deterministic test corpus.

    Returns a dict {extension: Path} so tests can assert on specific files.
    Only formats with a pure-Python writer are produced here. PDFs, DOCXs,
    XLSXs etc. are produced by helpers.sample_files only when the test
    actually needs them, because building one is much slower than a .txt.
    """
    from tests.helpers import sample_files as builders
    root = isolated_env.sample_root

    files = {}
    files[".txt"] = builders.make_txt(root / "alpha.txt",
                                      "The quick brown fox jumps over the lazy dog. " * 60)
    files[".md"]  = builders.make_md(root / "bravo.md",
                                     "# Heading\n\n"
                                     "Body paragraph with some **bold** text. " * 60)
    files[".csv"] = builders.make_csv(root / "charlie.csv",
                                      [["name", "score"], ["Alice", "90"], ["Bob", "82"]])
    files[".json"] = builders.make_txt(root / "delta.json",
                                       json.dumps({"key": "value", "list": [1, 2, 3]}))
    files[".py"]  = builders.make_txt(root / "echo.py",
                                      "def hello():\n    return 'world'\n" * 30)
    files[".html"] = builders.make_txt(root / "foxtrot.html",
                                       "<html><body><p>Hello world</p></body></html>")
    return files


@pytest.fixture
def small_text_file(isolated_env):
    """Just a single .txt file — for tests that don't need a whole corpus."""
    from tests.helpers import sample_files as builders
    return builders.make_txt(
        isolated_env.sample_root / "single.txt",
        "Lorem ipsum dolor sit amet, consectetur adipiscing elit. " * 80,
    )


@pytest.fixture
def mbox_file(isolated_env):
    """A small deterministic .mbox file — 5 messages, stable Message-IDs."""
    from tests.helpers import mbox_builder
    return mbox_builder.make_mbox(
        isolated_env.sample_root / "test.mbox",
        n_messages=5,
    )


# ──────────────────────────────────────────────────────────────────────────────
# Markers
# ──────────────────────────────────────────────────────────────────────────────
def pytest_addoption(parser):
    """Add --fd-track option for the handle leak tracker."""
    try:
        parser.addoption(
            "--fd-track",
            action="store_true",
            default=False,
            help="Enable per-test OS handle leak tracking (writes fd_track.log).",
        )
    except ValueError:
        pass  # already registered (e.g. if fd_tracker.py is also on sys.path)


def pytest_configure(config):
    """Register custom markers so `pytest --strict-markers` doesn't complain."""
    config.addinivalue_line(
        "markers",
        "slow: tests that take >5 seconds (embedding model load, OCR, etc.)",
    )
    config.addinivalue_line(
        "markers",
        "ocr: tests requiring Tesseract on PATH",
    )
    config.addinivalue_line(
        "markers",
        "regression: 10-minute smoke test (Section 8 of the test plan)",
    )

    # Load and register the fd_tracker plugin when --fd-track is requested.
    # We do this here (rather than via -p fd_tracker on the command line) so
    # pytest can find it without sys.path gymnastics — it lives in tests/.
    if config.getoption("--fd-track", default=False):
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location(
            "fd_tracker",
            Path(__file__).parent / "fd_tracker.py",
        )
        _mod = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_mod)
        # Instantiate and register the plugin directly; pytest_addoption was
        # already handled above so FdTrackerPlugin can safely call getoption.
        config.pluginmanager.register(
            _mod.FdTrackerPlugin(config), "fd_tracker_plugin"
        )


# ──────────────────────────────────────────────────────────────────────────────
# Server cleanup reminder (2026-10-25, Vicki): every run — run_tests.bat, the
# E2E launchers, the runs Claude starts — ends by saying whether the AI-Prowler
# Server needs its test data removed, why, and the command
# (tests/server_cleanup/pending.py). Never affects the run's result.
# ──────────────────────────────────────────────────────────────────────────────
def pytest_terminal_summary(terminalreporter, exitstatus, config):
    if os.environ.get("AIPROWLER_NO_CLEANUP_REMINDER", "") == "1":
        return
    try:
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_e2e_server_cleanup_pending",
                                             Path(__file__).parent / "server_cleanup" / "pending.py")
        _p = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_p)
        lines = _p.reminder_lines()
    except Exception as e:                      # a reminder must never break a run
        lines = [f"(server cleanup reminder unavailable: {type(e).__name__}: {e})"]
    terminalreporter.write_sep("-", "AI-Prowler Server test-data cleanup")
    for line in lines:
        terminalreporter.write_line(line)


@pytest.fixture(autouse=True)
def _agents_have_a_saved_key(request, monkeypatch):
    """David 2026-11-05: an agent with no saved key doesn't run. These tests check what a running agent does, so they run
    with a key; a test about having none says @pytest.mark.no_agent_key."""
    if "no_agent_key" in request.keywords:
        return
    import sys as _sys
    if "desk_agent" in _sys.modules or any(n in str(request.fspath) for n in ("agent", "desk", "hr_", "booking")):
        import desk_agent as _da
        monkeypatch.setattr(_da, "_has_key", lambda s: True)
