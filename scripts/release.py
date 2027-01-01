#!/usr/bin/env python3
"""
AI-Prowler release helper.

Bumps the version, runs tests, compiles the Inno Setup installer, and prints
the manual checklist (git tag, GitHub release, subscription push, emails) that
follows. Designed to be RUN FROM ITS OWN LOCATION inside the work-folder repo
that should be released.

Layout assumption (Option B — file-location is the truth):

    <work_folder>/AI-Prowler/
    ├── release.bat                # thin wrapper (in repo root)
    ├── VERSION                    # single source of truth (e.g. "6.0.2")
    ├── rag_gui.py                 # reads VERSION at import
    ├── AI-Prowler-Setup.iss       # reads VERSION via #define
    ├── COMPLETE_USER_GUIDE.md     # bumper updates the **Version X.Y.Z** line
    ├── tests/                     # pytest tree
    ├── Output/                    # Inno Setup writes AI-Prowler_INSTALL.exe here
    └── scripts/
        └── release.py             # this file

The script is intentionally *not* a one-button "do everything". It bumps,
tests, compiles. Tagging / pushing / GitHub release / notification push stay
human-gated. See the checklist printed at the end.

Usage:
    py scripts\\release.py 6.0.2
    py scripts\\release.py 6.0.2 --skip-tests          # rare; only for hotfix iterations
    py scripts\\release.py 6.0.2 --skip-compile        # bump only, don't build installer
    py scripts\\release.py 6.0.2 --refactor-only       # one-shot: introduce VERSION-as-truth
    py scripts\\release.py --check                     # validate repo state without bumping

Exit codes:
    0  success
    1  user aborted
    2  validation failure (bad version, dirty git, etc.)
    3  tests failed
    4  Inno Setup compile failed
"""
from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Optional

# ── Locate the repo ──────────────────────────────────────────────────────────
# Option B: this file's parent's parent IS the repo root. No CWD guessing.
SCRIPT_PATH = Path(__file__).resolve()
REPO_ROOT = SCRIPT_PATH.parent.parent

VERSION_FILE = REPO_ROOT / "VERSION"
RAG_GUI = REPO_ROOT / "rag_gui.py"
SETUP_ISS = REPO_ROOT / "AI-Prowler-Setup.iss"
USER_GUIDE = REPO_ROOT / "COMPLETE_USER_GUIDE.md"
TESTS_DIR = REPO_ROOT / "tests"
ISS_OUTPUT_DIR = REPO_ROOT / "Output"
INSTALLER_NAME = "AI-Prowler_INSTALL.exe"
RELEASE_DRAFTS = REPO_ROOT / "release-drafts"
LOCAL_CONFIG = REPO_ROOT / ".release-config.json"  # gitignored, admin-repo paths

# ── Sibling admin-repo paths (Worker test suites) ────────────────────────────
# These live OUTSIDE this repo (separate Cloudflare Worker projects), so they
# can't be resolved via SCRIPT_PATH the way REPO_ROOT is. Defaults match what
# release_gate.bat hardcodes; override any of them via LOCAL_CONFIG
# (.release-config.json, gitignored) with keys "subs_root", "subscription_root",
# "telemetry_root" if your machine's layout differs.
_ADMIN_ROOT_DEFAULT = Path(r"C:\Users\david\AI-Prowler-ADMIN-V9")   # as in release_gate.bat
SUBS_ROOT_DEFAULT = _ADMIN_ROOT_DEFAULT / "ai-prowler-subs"
SUBSCRIPTION_ROOT_DEFAULT = _ADMIN_ROOT_DEFAULT / "ai-prowler-subscription"
TELEMETRY_ROOT_DEFAULT = _ADMIN_ROOT_DEFAULT / "ai-prowler-telemetry"


def load_local_config() -> dict:
    """Read .release-config.json if present. Never fatal — a missing or
    malformed config just means every admin-repo path falls back to its
    default. Previously this file was defined (LOCAL_CONFIG) but never
    actually read anywhere — this is the first real use of it."""
    if not LOCAL_CONFIG.exists():
        return {}
    try:
        return json.loads(LOCAL_CONFIG.read_text(encoding="utf-8"))
    except Exception as e:
        warn(f"Could not parse {LOCAL_CONFIG.name} ({e}) — using defaults.")
        return {}


def admin_repo_paths() -> tuple[Path, Path, Path]:
    """Return (subs_root, subscription_root, telemetry_root), honoring any
    LOCAL_CONFIG overrides."""
    cfg = load_local_config()
    subs = Path(cfg["subs_root"]) if cfg.get("subs_root") else SUBS_ROOT_DEFAULT
    sub = (Path(cfg["subscription_root"]) if cfg.get("subscription_root")
           else SUBSCRIPTION_ROOT_DEFAULT)
    tel = (Path(cfg["telemetry_root"]) if cfg.get("telemetry_root")
           else TELEMETRY_ROOT_DEFAULT)
    return subs, sub, tel

VERSION_RE = re.compile(r"^\d+\.\d+\.\d+$")
APP_VERSION_LINE_RE = re.compile(r'^APP_VERSION\s*=\s*"(\d+\.\d+\.\d+)"', re.M)
ISS_APPVERSION_RE = re.compile(r"^AppVersion=(\d+\.\d+\.\d+)", re.M)
GUIDE_VERSION_RE = re.compile(r"^##\s+Version\s+(\d+\.\d+\.\d+)", re.M)
README_VERSION_RE = re.compile(r"^(\*\*Version\s+)\d+\.\d+\.\d+", re.M)

# Inno Setup compiler — standard locations. Override via env ISCC_EXE.
ISCC_CANDIDATES = [
    os.environ.get("ISCC_EXE", ""),
    r"C:\Program Files (x86)\Inno Setup 6\ISCC.exe",
    r"C:\Program Files\Inno Setup 6\ISCC.exe",
]


# ── Tiny console helpers ─────────────────────────────────────────────────────
def info(msg: str) -> None:
    print(f"  {msg}")


def step(msg: str) -> None:
    print(f"\n── {msg} " + "─" * max(0, 70 - len(msg)))


def ok(msg: str) -> None:
    print(f"  ✅ {msg}")


def warn(msg: str) -> None:
    print(f"  ⚠️  {msg}")


def err(msg: str) -> None:
    print(f"  ❌ {msg}", file=sys.stderr)


def fatal(msg: str, code: int = 2) -> None:
    err(msg)
    sys.exit(code)


def confirm(prompt: str, default_yes: bool = False) -> bool:
    suffix = " [Y/n]: " if default_yes else " [y/N]: "
    ans = input(prompt + suffix).strip().lower()
    if not ans:
        return default_yes
    return ans in ("y", "yes")


# ── Repo verification (Option B safety check) ────────────────────────────────
def verify_repo() -> None:
    step("Verifying repo location")
    info(f"Computed repo root: {REPO_ROOT}")
    problems = []
    if not (REPO_ROOT / ".git").exists():
        problems.append("No .git folder — this doesn't look like a git repo.")
    if not RAG_GUI.exists():
        problems.append(f"rag_gui.py not found at {RAG_GUI}")
    if not SETUP_ISS.exists():
        problems.append(f"AI-Prowler-Setup.iss not found at {SETUP_ISS}")
    if problems:
        for p in problems:
            err(p)
        fatal(
            "Repo verification failed. release.py expects to live at "
            "<repo>/scripts/release.py."
        )
    ok("Repo looks like AI-Prowler.")


def confirm_repo_choice() -> None:
    print()
    print(f"  About to operate on repo: {REPO_ROOT}")
    if not confirm("  Proceed?", default_yes=False):
        info("Aborted by user.")
        sys.exit(1)


# ── Version reading / writing ────────────────────────────────────────────────
def read_current_version() -> str:
    """Return the current version. Prefer VERSION file; fall back to rag_gui.py."""
    if VERSION_FILE.exists():
        v = VERSION_FILE.read_text(encoding="utf-8").strip()
        if VERSION_RE.match(v):
            return v
        fatal(f"VERSION file contains invalid value: {v!r}")
    # Pre-refactor fallback
    text = RAG_GUI.read_text(encoding="utf-8")
    m = APP_VERSION_LINE_RE.search(text)
    if not m:
        fatal(
            "Could not find APP_VERSION in rag_gui.py and no VERSION file exists. "
            "Run with --refactor-only first."
        )
    return m.group(1)


def parse_version(v: str) -> tuple[int, int, int]:
    if not VERSION_RE.match(v):
        fatal(f"Version must be X.Y.Z (e.g. 6.0.2). Got: {v!r}")
    return tuple(int(x) for x in v.split("."))  # type: ignore[return-value]


def is_newer(new: str, old: str) -> bool:
    return parse_version(new) > parse_version(old)


# ── Git checks ───────────────────────────────────────────────────────────────
def run(cmd: list[str], cwd: Path = REPO_ROOT, check: bool = True,
        capture: bool = True) -> subprocess.CompletedProcess:
    """Run a subprocess and surface its output clearly."""
    return subprocess.run(
        cmd,
        cwd=str(cwd),
        check=check,
        text=True,
        capture_output=capture,
    )


def git_status_clean() -> bool:
    r = run(["git", "status", "--porcelain"], check=False)
    return r.returncode == 0 and r.stdout.strip() == ""


def git_current_branch() -> str:
    r = run(["git", "rev-parse", "--abbrev-ref", "HEAD"], check=False)
    return r.stdout.strip() if r.returncode == 0 else "?"


def git_tag_exists(tag: str) -> bool:
    r = run(["git", "rev-parse", "--verify", "--quiet", f"refs/tags/{tag}"],
            check=False)
    return r.returncode == 0


def git_preflight(new_version: str, auto_yes: bool = False) -> None:
    step("Git pre-flight")
    branch = git_current_branch()
    info(f"Branch: {branch}")
    release_branches = {"main", "master"}
    if branch not in release_branches:
        warn(f"You're not on a release branch (currently {branch}; expected main or master).")
        if not auto_yes and not confirm("  Continue anyway?", default_yes=False):
            sys.exit(1)
    if not git_status_clean():
        warn("Working tree has uncommitted changes:")
        r = run(["git", "status", "--short"], check=False)
        print(r.stdout)
        if not auto_yes and not confirm(
            "  Continue anyway? (script will add its own changes on top)",
            default_yes=False,
        ):
            sys.exit(1)
    else:
        ok("Working tree is clean.")
    if git_tag_exists(f"v{new_version}"):
        fatal(
            f"Tag v{new_version} already exists. Delete it first if you really want "
            f"to re-release: git tag -d v{new_version} && "
            f"git push origin --delete v{new_version}"
        )
    ok(f"Tag v{new_version} does not yet exist — good.")


# ── Refactor: introduce VERSION as the single source of truth ────────────────
def refactor_to_version_file(current_version: str) -> list[tuple[Path, str]]:
    """
    Return a list of (path, new_content) tuples that, when written, will
    make VERSION the single source of truth.

    Idempotent — safe to run even if the refactor has been applied before.
    """
    changes: list[tuple[Path, str]] = []

    # 1) VERSION file
    if not VERSION_FILE.exists():
        changes.append((VERSION_FILE, current_version + "\n"))

    # 2) rag_gui.py — replace hardcoded APP_VERSION = "x.y.z" with a reader
    gui_text = RAG_GUI.read_text(encoding="utf-8")
    if APP_VERSION_LINE_RE.search(gui_text):
        # Replace the constant line with a reader that loads VERSION at import.
        new_block = (
            'APP_VERSION = (Path(__file__).parent / "VERSION").read_text('
            'encoding="utf-8").strip()'
        )
        # Make sure Path is imported. rag_gui.py is huge; just check.
        if "from pathlib import Path" not in gui_text:
            warn(
                "rag_gui.py does not import pathlib.Path at the top. "
                "Add `from pathlib import Path` manually before the refactor, "
                "or accept the bumper-only path below."
            )
            if not confirm("  Skip refactor of rag_gui.py?", default_yes=True):
                sys.exit(1)
        else:
            gui_new = APP_VERSION_LINE_RE.sub(new_block, gui_text, count=1)
            if gui_new != gui_text:
                changes.append((RAG_GUI, gui_new))

    # 3) AI-Prowler-Setup.iss — use a #define that reads VERSION via ReadIni
    #    Inno Setup preprocessor: #define MyAppVersion ReadIni(...) is awkward
    #    for a plain text file; the simplest reliable pattern is:
    #       #define MyAppVersion = Trim(ReadFileLine(SourcePath + "VERSION", 0))
    #    and then AppVersion={#MyAppVersion}
    iss_text = SETUP_ISS.read_text(encoding="utf-8")
    if "{#MyAppVersion}" not in iss_text:
        # Insert preprocessor #define near the top, BEFORE [Setup]
        define_block = (
            '#define MyAppVersion Trim(ReadFileLine(SourcePath + "VERSION", 0))\n'
        )
        # Place it just before [Setup]
        if "[Setup]" not in iss_text:
            warn("No [Setup] block found in .iss — skipping refactor for .iss.")
        else:
            iss_new = iss_text.replace(
                "[Setup]",
                f"; ── Version is read from VERSION file (single source of truth) ──\n"
                f"{define_block}\n[Setup]",
                1,
            )
            # Replace AppVersion=x.y.z with AppVersion={#MyAppVersion}
            iss_new = ISS_APPVERSION_RE.sub(
                "AppVersion={#MyAppVersion}", iss_new, count=1
            )
            if iss_new != iss_text:
                changes.append((SETUP_ISS, iss_new))

    return changes


# ── Bumper: when refactor is already in place, only VERSION + user guide ────
def bump_changes(new_version: str) -> list[tuple[Path, str]]:
    changes: list[tuple[Path, str]] = []

    # VERSION file is authoritative
    changes.append((VERSION_FILE, new_version + "\n"))

    # COMPLETE_USER_GUIDE.md: replace the "## Version X.Y.Z" heading if present
    if USER_GUIDE.exists():
        text = USER_GUIDE.read_text(encoding="utf-8")
        new_text, n = GUIDE_VERSION_RE.subn(f"## Version {new_version}", text, count=1)
        if n == 0:
            warn(
                f"COMPLETE_USER_GUIDE.md has no `## Version X.Y.Z` heading to "
                f"update. Please add or update it manually."
            )
        elif new_text != text:
            changes.append((USER_GUIDE, new_text))
    else:
        warn("COMPLETE_USER_GUIDE.md not found — skipping.")

    # README.md: the "**Version X.Y.Z**" line at the top (2026-12-30: it kept the old number after a release)
    readme = REPO_ROOT / "README.md"
    if readme.exists():
        text = readme.read_text(encoding="utf-8")
        new_text, n = README_VERSION_RE.subn(rf"\g<1>{new_version}", text, count=1)
        if n == 0:
            warn("README.md has no `**Version X.Y.Z**` line to update.")
        elif new_text != text:
            changes.append((readme, new_text))

    # If rag_gui.py still has a hardcoded APP_VERSION (refactor not done yet),
    # bump that line too so this script works pre-refactor as well.
    gui_text = RAG_GUI.read_text(encoding="utf-8")
    if APP_VERSION_LINE_RE.search(gui_text):
        gui_new, _ = APP_VERSION_LINE_RE.subn(
            f'APP_VERSION = "{new_version}"', gui_text, count=1
        )
        if gui_new != gui_text:
            changes.append((RAG_GUI, gui_new))

    # Same for .iss if it still has a hardcoded AppVersion
    iss_text = SETUP_ISS.read_text(encoding="utf-8")
    if ISS_APPVERSION_RE.search(iss_text):
        iss_new, _ = ISS_APPVERSION_RE.subn(
            f"AppVersion={new_version}", iss_text, count=1
        )
        if iss_new != iss_text:
            changes.append((SETUP_ISS, iss_new))

    return changes


# ── Diff preview ─────────────────────────────────────────────────────────────
def show_diff_preview(changes: list[tuple[Path, str]]) -> None:
    step("Preview of changes")
    if not changes:
        info("(no changes to apply)")
        return
    import difflib
    for path, new_content in changes:
        old = path.read_text(encoding="utf-8") if path.exists() else ""
        diff = list(
            difflib.unified_diff(
                old.splitlines(keepends=False),
                new_content.splitlines(keepends=False),
                fromfile=f"a/{path.relative_to(REPO_ROOT)}",
                tofile=f"b/{path.relative_to(REPO_ROOT)}",
                lineterm="",
                n=2,
            )
        )
        print()
        if not diff:
            info(f"{path.relative_to(REPO_ROOT)}: (no textual diff — new file?)")
            print(new_content[:400] + ("..." if len(new_content) > 400 else ""))
            continue
        for line in diff[:80]:  # cap per-file for screen sanity
            print("  " + line)
        if len(diff) > 80:
            info(f"... ({len(diff) - 80} more diff lines suppressed)")


def apply_changes(changes: list[tuple[Path, str]]) -> None:
    step("Writing changes")
    for path, new_content in changes:
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(new_content, encoding="utf-8")
        ok(f"wrote {path.relative_to(REPO_ROOT)}")


# ── Tests ────────────────────────────────────────────────────────────────────
def run_tests() -> None:
    step("Running tests (py -m pytest tests)")
    if not TESTS_DIR.exists():
        warn("No tests/ directory — skipping.")
    else:
        # Stream output so the user sees progress live instead of a long silence
        proc = subprocess.Popen(
            [sys.executable, "-m", "pytest", str(TESTS_DIR)],
            cwd=str(REPO_ROOT),
        )
        rc = proc.wait()
        if rc != 0:
            err(f"Tests failed (exit {rc}). Aborting before any irreversible step.")
            sys.exit(3)
        ok("Main suite: all tests passed.")

    run_worker_tests()


def run_worker_tests() -> None:
    """Run the Vitest suites in the two Cloudflare Worker repos
    (ai-prowler-subscription, ai-prowler-telemetry). Added because this
    script previously had ZERO knowledge of either repo — a version bump
    could sail straight through to compiling the installer even with a
    completely broken newsletter/subscription Worker, since only the main
    pytest suite was ever run here. release_gate.bat already covers both
    Worker suites; this brings the one-shot release.py path to parity.

    A missing repo WARNS and skips rather than aborting the release — the
    two admin repos are optional siblings, not part of this repo, and not
    every environment running this script will have them checked out.
    A test FAILURE inside a repo that IS present, however, aborts exactly
    like the main suite does.
    """
    subs_root, subscription_root, telemetry_root = admin_repo_paths()

    for label, root in (
        ("ai-prowler-subscription", subscription_root),
        ("ai-prowler-telemetry", telemetry_root),
    ):
        step(f"Running {label} Worker suite (npm test)")
        if not (root / "package.json").exists():
            warn(f"{label} not found at {root} — skipping "
                 f"(override via .release-config.json if it moved).")
            continue
        proc = subprocess.Popen(
            ["npm", "test"], cwd=str(root), shell=(os.name == "nt"),
        )
        rc = proc.wait()
        if rc != 0:
            err(f"{label} Worker suite failed (exit {rc}). "
                f"Aborting before any irreversible step.")
            sys.exit(3)
        ok(f"{label}: all tests passed.")

    if not (subs_root / "subs_client.py").exists():
        warn(f"ai-prowler-subs not found at {subs_root} — nothing to check "
             f"there anyway (no automated suite exists for it yet).")


# ── Inno Setup compile ───────────────────────────────────────────────────────
def find_iscc() -> Optional[Path]:
    for candidate in ISCC_CANDIDATES:
        if candidate and Path(candidate).exists():
            return Path(candidate)
    # PATH fallback
    found = shutil.which("ISCC")
    return Path(found) if found else None


def compile_installer(new_version: str) -> Optional[Path]:
    step("Compiling Inno Setup installer")
    iscc = find_iscc()
    if iscc is None:
        warn(
            "ISCC.exe (Inno Setup Compiler) not found. Looked in:\n"
            "  - $ISCC_EXE env var\n"
            "  - C:\\Program Files (x86)\\Inno Setup 6\\ISCC.exe\n"
            "  - C:\\Program Files\\Inno Setup 6\\ISCC.exe\n"
            "  - PATH\n"
            "Install Inno Setup 6 from https://jrsoftware.org/isdl.php, "
            "or set ISCC_EXE to the full path. Skipping compile."
        )
        return None
    info(f"Using compiler: {iscc}")

    # Output dir is Inno's default {SourcePath}\Output unless overridden in .iss
    ISS_OUTPUT_DIR.mkdir(exist_ok=True)
    proc = subprocess.Popen(
        [str(iscc), str(SETUP_ISS)],
        cwd=str(REPO_ROOT),
    )
    rc = proc.wait()
    if rc != 0:
        err(f"Inno Setup compile failed (exit {rc}).")
        sys.exit(4)

    installer = ISS_OUTPUT_DIR / INSTALLER_NAME
    if not installer.exists():
        warn(
            f"Compile reported success but {INSTALLER_NAME} not found in "
            f"{ISS_OUTPUT_DIR}. Check OutputDir / OutputBaseFilename in .iss."
        )
        return None

    size_mb = installer.stat().st_size / (1024 * 1024)
    ok(f"Built {installer.relative_to(REPO_ROOT)} ({size_mb:.1f} MB)")
    return installer


# ── Update manifest (update_manifest.json) ──────────────────────────────────
# The auto-updater in rag_gui.py fetches this file from the release tag and
# downloads every file it lists. This is the single source of truth for "what
# files make up an install" — add a file here and the next auto-update ships
# it, with no code change to the updater. Each entry carries a SHA256 so the
# updater can (now or later) verify integrity after download.
#
# IMPORTANT: keep this list complete. A file that a running install needs but
# that is missing from the manifest will go stale on auto-updated clients
# (this is exactly the bug that motivated the manifest — the old hardcoded
# 5-file list never shipped the user guide).
MANIFEST_FILES = [
    # Core application files — must match [Files] section in AI-Prowler-Setup.iss
    "rag_gui.py",
    "rag_preprocessor.py",
    "ai_prowler_mcp.py",
    "package_check.py",           # 2026-12-30: rag_gui.py's main() offers the packages an in-app update doesn't install
    "mcp_diagnostics.py",
    # Added 2026-09-24: single source of truth for the Settings tab's MCP
    # Tool Configuration panel (categories, descriptions, locked/PWA-
    # dependency flags for every @mcp.tool()). ai_prowler_mcp.py imports
    # this unconditionally at module load — omitting it here is exactly
    # the failure mode this comment block warns about: an auto-updated
    # client would receive the ai_prowler_mcp.py that imports it but never
    # receive the module itself, crash-looping the MCP server on every
    # restart (confirmed directly — see the crash log this fix came from).
    "mcp_tool_catalog.py",
    # 2026-10-03: safe-save module for Settings -> MCP Tool Configuration ->
    # Save (rag_gui.py imports it and refuses to save without it). Was only
    # deployed by update_install*.bat, so in-app updates never received it.
    "tool_config_store.py",
    # 2026-10-19: crash-safe / reader-safe saves (temp file + atomic swap) for
    # settings, allowlists, task queue, tokens, licences. Imported by rag_gui,
    # ai_prowler_mcp, rag_preprocessor, task_queue_automation, scheduler_engine,
    # custom_tasks_manager, subscription_client (each falls back to a plain write
    # if it's missing, but every install must get it).
    "safe_save.py",
    # Moves the search index to a better format in the background (2026-12-30).
    "index_upgrade.py",
    # An open AI model on this PC (2026-12-31); the agents, AI tasks and Lexi ask it when it's switched on.
    "open_model.py", "open_model_setup.py", "open_model_trial.py",
    # Claude connector sign-ins that survive a restart (2026-10-28). Imported by
    # ai_prowler_mcp when the HTTP server starts - no fallback, it must ship.
    "oauth_store.py",
    "self_learning.py",
    "RAG_RUN.bat",
    "create_shortcut.py",
    "requirements.txt",
    # (2026-10-02: claude_desktop_config_example.json removed — no longer
    # shipped; the installer writes the real Claude Desktop config itself.)
    "subscription_instructions.txt",
    # (2026-10-02: README.md removed — it's the GitHub project page and stays in
    # the repository, but nothing in an install reads it, so updates no longer
    # copy it into the program folder.)
    "COMPLETE_USER_GUIDE.md",
    "VERSION",
    # Added 2026-07-09: these were already in AI-Prowler-Setup.iss's [Files]
    # section (i.e. every fresh/full install already gets them) but had never
    # been added here, so every in-app auto-update silently skipped them —
    # auto-updated clients kept running old code in these files indefinitely
    # while everything else updated. Found by diffing MANIFEST_FILES against
    # the installer's actual [Files] entries; this list should always be a
    # superset match of that section for every .py/.bat app file.
    "scope_resolver.py",
    "scope_lookup.py",
    "file_watchdog.py",
    "subscription_client.py",
    "mobile_activator.py",
    "cloudflared_service_helper.py",
    # v9.5.0 cloudflared security upgrade (eMudhra advisory)
    "cloudflared_upgrade.py",
    "upgrade_cloudflared.ps1",
    "sms_backends.py",
    "sms_inbox.py",
    # 2026-12-05: CRM add-on, loaded by ai_prowler_mcp.py from CRM/ (matches
    # the CRM\ entries in AI-Prowler-Setup.iss [Files]; tests not shipped).
    "crm/crm_schema.py",
    "crm/crm_db.py",
    "crm/crm_timeline.py",
    "crm/crm_service.py",
    "crm/crm_comm_sync.py",
    "crm/crm_messages.py",
    "crm/crm_insights.py",
    "crm/crm_mcp_tools.py",
    "crm/crm_pwa_api.py",
    "crm/crm_sales.py",
    "crm/crm_sales_tools.py",
    "crm/crm_marketing.py",
    "crm/crm_marketing_tools.py",
    "crm/crm_pwa_growth.py",
    "crm/crm_software.py",
    "crm/crm_seasonal.py",
    "crm/crm_pwa_extras.py",
    "crm/crm_customers.py",
    "crm/crm_today.py",
    # 2026-12-09: shared compliance package (CRM bid screen + Estimator License & permit review)
    "compliance/__init__.py",
    "compliance/schema.py",
    "compliance/geo.py",
    "compliance/rules.py",
    "compliance/credentials.py",
    "compliance/check.py",
    "compliance/seed_florida.py",
    "compliance/service.py",
    "compliance/agencies.py",
    "compliance/ai.py",
    "compliance/web.py",
    "compliance/official_pages.py",
    "compliance/proposals.py",
    "compliance/research.py",
    "compliance/watch.py",
    "compliance/scheduler.py",
    "compliance/screen.py",
    "crm/crm_extras_tools.py",
    "crm/crm_compliance_tools.py",
    "crm/crm_lead_intake.py",
    "crm/crm_lead_mail.py",
    "crm/crm_webhooks.py",
    "crm/crm_bids.py",
    "crm/crm_bid_scout.py",
    # 2026-12-18: were missing here (in the installer since 2026-12-13/15, or not at all) - crm_pwa_bids
    # imports crm_bid_docs, so an in-app update without it broke the CRM's bids.
    "crm/crm_bid_mail.py",
    "crm/crm_bid_docs.py",
    "crm/crm_bid_cleanup.py",
    "crm/crm_gui_credentials.py",
    "crm/crm_leads_bids_tools.py",
    "crm/crm_pwa_bids.py",
    "crm/crm_secrets.py",
    "crm/crm_lead_catalog.py",
    "crm/crm_request.py",
    "crm/crm_pwa_leadsources.py",
    "crm/crm_pwa_agent.py",
    "crm/request.html",
    "crm/crm_trials.py",
    "crm/crm_bulk.py",
    "crm/README.md",
    # 2026-12-06: Business tab CRM section + the CRM app (PWA) served at /crm/
    "crm/crm_gui_links.py",
    "crm/crm_signup.py",
    "crm/signup.html",
    "crm/crm_getstarted.py",
    "crm/crm_lead_drafts.py",
    "crm/crm_inbox.py",
    "crm/crm_helpers.py",
    "crm/crm_calendar.py",
    "crm/crm_settings_phone.py",
    "crm/crm_reminders.py",
    "crm/index.html",
    "crm/manifest.json",
    "crm/sw.js",
    "crm/icon-192.png",
    "crm/icon-512.png",
    # Lexi (Sprint 0/1 + 1.5, 2026-12-19): policy registry, contracts,
    # session service, Home card, /lexi/ PWA panel + portrait/loops.
    # Speaking clips ship after 540x960 compression; confirmation
    # clip held until viseme retake approved (lexi/media_manifest.json).
    "lexi/__init__.py",
    "lexi/contracts.py",
    "lexi/gui_card.py",
    "lexi/media_manifest.json",
    "lexi/panel.py",
    "lexi/policy.py",
    "lexi/policy_data.json",
    "lexi/session.py",
    "lexi/manual.py",
    "lexi/debug_log.py",
    "lexi/language.py",
    "lexi/settings.py",
    "lexi/speech.py",
    "lexi/voice_pack.py",
    "lexi/assistant_keys.py",
    "lexi/voice/voice_server.py",
    "lexi/voice/lexi_ref.wav",
    "lexi/voice/install_voice.py",
    "lexi/voice/voice_requirements.txt",
    "lexi/voice/lexi_hi.wav",
    "lexi/voice/lexi_hi.json",
    "lexi/face_pack.py",
    "lexi/in_use.py",
    "lexi/face/face_server.py",
    "lexi/face/install_face.py",
    "lexi/face/home_points.json",
    "lexi/targets.py",
    "lexi/setup_engine.py",
    "lexi/server_limits.py",
    "lexi/summaries.py",
    "lexi/actions.py",
    "lexi/navigation.py",
    "lexi/open_tab.py",
    "lexi/key_help.py",
    "lexi/spending.py",
    "lexi/files.py",
    "lexi/gui_costs.py",
    "lexi/page_help.py",
    "lexi/app_address.py",
    "lexi/howto_apps.py",
    "lexi/howto_more.py",
    "lexi/local_ai.py",
    "lexi/room.py",
    "lexi/howto.py",
    "lexi/howto_form.py",
    "lexi/answers.py",
    "lexi/tasks.py",
    "lexi/audit.py",
    "lexi/gui_bridge.py",
    "lexi/gui_help.py",
    "lexi/gui_tour.py",
    "lexi/gui_lexi.py",
    "lexi/local_sign_in.py",
    "lexi/app_pages.py",
    "lexi/build_keyshapes_v3.py",
    "lexi/web/icon-192.png",
    "lexi/web/icon-512.png",
    "lexi/web/index.html",
    "lexi/web/manifest.json",
    "lexi/web/portrait.png",
    "lexi/web/sw.js",
    "lexi/web/media/lexi-listening-loop.mp4",
    "lexi/web/media/lexi-thinking-loop.mp4",
"lexi/web/widget.js",
    "lexi/web/window.html",
"lexi/web/media/lexi-greeting.mp4",
"lexi/web/media/lexi-morning-briefing.mp4",
"lexi/web/media/lexi-onboarding-opener.mp4",
"lexi/web/media/lexi-done-sent.mp4",
"lexi/web/media/lexi-held-nothing-sent.mp4",
"lexi/web/media/lexi-offline-line.mp4",
    "lexi/web/tour.js",
    "lexi/web/stage.js",
    "lexi/web/media/lexi-idle-loop.mp4",
    "lexi/web/media/lexi-stage-base.jpg",
    "lexi/web/media/lexi-viseme-sprite.jpg",
    "lexi/web/media/lexi-keyshapes.jpg",
    "lexi/web/media/lexi-keyshapes-v3.jpg",
    "lexi/web/media/lexi-home-pose.jpg",
    # (2026-10-02: migrate_spreadsheet.py and AI-Prowler_Job_Tracker.xlsx
    # removed. The job tracker is the SQLite database ai_prowler_jobs.db, and
    # the installer stopped shipping both files — but they were still listed
    # here, so every in-app update kept copying the old spreadsheet and its
    # migration script into the program folder. rag_gui.py only imports
    # migrate_spreadsheet inside try/except, so its absence is harmless.
    # The installer's [InstallDelete] removes old copies on upgrade.)
    "custom_tasks_manager.py",
    "scheduler_jobs.py",
    "scheduler_engine.py",
    # Added 2026-07-20: task_queue_automation.py + .claude/ — Autonomous Task
    # Queue automation. Same class of bug as the 2026-07-09 fix above: these
    # were added to AI-Prowler-Setup.iss's [Files] section but initially
    # missed here too. Caught before a release shipped, this time.
    "task_queue_automation.py",
    "task_queue_gui.py",            # 2026-11-01: the API-key-only Task Queue panel
    ".claude/settings.json",
    ".claude/hooks/log_tool_call.py",
    ".claude/skills/ai-prowler-tasks/SKILL.md",
    # Added v9.1.0: sms_consent.py — SMS opt-in consent record management.
    # Provides list_sms_consents and delete_sms_consent MCP tool implementations.
    # Was in AI-Prowler-Setup.iss [Files] from v9.1.0 but missing here, meaning
    # auto-updated clients from older versions would never receive it.
    "sms_consent.py",
    # Added 2026-09-19: the SQLite-backed Job Board data-access layer
    # (db_access.py connect/transaction primitives, db_schema.py table
    # definitions + migrations, db_read_ops.py/db_write_ops.py/
    # db_route_ops.py/db_backup_ops.py/db_export_ops.py — every db_*.py
    # module ai_prowler_mcp.py imports for the job/customer/invoice/
    # quote/route tools). Same exact bug class as every dated comment
    # above: these modules were already load-bearing (ai_prowler_mcp.py
    # cannot serve a single job/route/invoice tool call without them) but
    # had never been added to either this list OR AI-Prowler-Setup.iss's
    # [Files] section — meaning EVERY fresh install AND every auto-update
    # was missing the entire Job Board architecture. Caught while
    # reviewing the installer/manifest for completeness after this
    # session's route-mileage and job-delete work, not from a release
    # actually shipping broken — but the gap predates this session by as
    # long as these files have existed in the repo.
    "db_access.py",
    "db_schema.py",
    "db_read_ops.py",
    "db_write_ops.py",
    "db_route_ops.py",
    "db_backup_ops.py",
    "db_export_ops.py",
    # Added 2026-10-24: mileage tracker — ai_prowler_mcp.py and db_read_ops.py
    # import it. Also listed in AI-Prowler-Setup.iss [Files].
    "db_mileage_ops.py",
    "mileage_pdf.py",
    # Added 2026-10-22: 🗓️ Plan Week — ai_prowler_mcp.py imports it for the
    # week-plan tools. Also listed in AI-Prowler-Setup.iss [Files].
    "week_plan.py",
    "gui_autosave.py",          # 2026-12-02: the Small Business tab saves as you go
    "coding_tools.py",          # 2026-12-03 (v10.0.0): coding tools — ai_prowler_mcp imports it; also in the .iss
    "doc_compare.py",           # 2026-12-23: compare_documents — ai_prowler_mcp imports it; also in the .iss
    "doc_compare_addenda.py",
    "doc_compare_media.py",
    # (cli_signin_relay.py / console_inject.py were removed 2026-10-22 with the
    # Jobs app's Claude CLI AI Route.)
    # Added v9.1.0: Jobs PWA — field crew job management interface served at
    # /jobs/ by the HTTP MCP server. All six files are needed for the PWA to
    # work as a home-screen installable app on iPhone and Android.
    "jobs/index.html",
    "jobs/manifest.json",
    "jobs/sw.js",
    "jobs/icon-192.png",
    "jobs/icon-512.png",
    "jobs/icon.png",
    # Added v9.1.0: Remote PWA — field crew interface for Business Server mode,
    # served at /remote/. Identical layout to Jobs PWA but per-user scoped.
    "remote/index.html",
    "remote/manifest.json",
    "remote/sw.js",
    "remote/icon-192.png",
    "remote/icon-512.png",
    # Added 2026-10-14 (V9.2 install/manifest audit): files already in
    # AI-Prowler-Setup.iss [Files] (and in update_install*.bat) but missing
    # here, so in-app updates never delivered them. setup_wizard.py backs the
    # Setup Center and every Settings-tab QR button; startup_log.py is rag_gui's
    # startup log. Both are imported inside try/except, so a client without
    # them doesn't crash -- those features just silently disappear.
    "setup_wizard.py",
    "startup_log.py",
    # HR apps (AI-Prowler Server only, but shipped in every install, same as the
    # installer). hr_task_tracking.json is NOT listed: it is mutable state that
    # hr_scheduler.py keeps in the per-user state folder, not {app}.
    "hr_scheduler.py",
    "hr_state_rules.json",
    "hr_task_templates.json",
    "hr_forms_library.json",
    "hr_admin/index.html",
    "hr_admin/manifest.json",
    "hr_admin/sw.js",
    "hr_admin/icon-192.png",
    "hr_admin/icon-512.png",
    "hr_portal/index.html",
    "hr_portal/employee_manifest.json",
    "hr_portal/icon-192.png",
    "hr_portal/icon-512.png",
    # Globs are expanded by write_update_manifest() -- they mirror the .iss
    # "hr_portal\docs\*.html" / "*.pdf" lines so new policy/training docs ship
    # without editing this list. (The .docx specs in docs\ are dev-only.)
    "hr_portal/docs/*.html",
    "hr_portal/docs/*.pdf",
    # v9.6.0 Service Desk — mirrors the .iss "desk_*.py" and desk\ lines.
    "desk_*.py",
    # 2026-10-29: the "request service" link on invoices/receipts. The four send
    # tools import it inside try/except, so without it the link silently never shows.
    "service_link.py",
    # 2026-10-30: service booking (booking-spec.md) — engine + Jobs-database layer.
    "booking_slots.py",
    "booking_db.py",
    "booking_flow.py",
    "booking_calendar.py",
    "booking_followup.py",
    "desk/index.html",
    "desk/support.html",
    "desk/manifest.json",
    "desk/sw.js",
    "desk/icon-192.png",
    "desk/icon-512.png",
    # 2026-11-13 (David): the Estimator. AI-Prowler-Setup.iss has shipped the whole estimator\ package since
    # Sprint 26, and update_install*.bat / deploy_to_install.py copy the folder whole, but it was never in this
    # list - so in-app auto-updates never delivered a single Estimator file (an updated ai_prowler_mcp.py could
    # meet an old Estimator, and new modules such as estimator/project_sync.py never arrived). One glob per file
    # type, so every runtime file ships and a new one is never missed; *.py never matches the *.py.bak<N> edit
    # backups or __pycache__\*.pyc. tests/estimator/unit/test_installer_estimator_block.py keeps these globs
    # covering exactly the installer's estimator files.
    "estimator/**/*.py",
    "estimator/**/*.yaml",
    "estimator/**/*.md",
    "estimator/**/*.csv",
    "estimator/**/*.js",
    "estimator/**/*.css",
    "estimator/**/*.html",
    "estimator/ui/web/manifest.json",   # 2026-12-23: the home-screen app and which pages are its own
    "estimator/**/*.png",
    "estimator/**/*.svg",          # 2026-11-30: a trade's built-in drawings (windows_doors/pictures)
    "estimator/estimating/assembly_starters.json",   # 2026-12-03: the company assemblies' starter kits
    # NOTE: rag_icon.ico and python-3.11.8-amd64.exe are intentionally excluded.
    # rag_icon.ico rarely changes and is large binary noise in the update.
    # python-3.11.8-amd64.exe is the bundled Python installer — it is never
    # auto-updated (users already have Python installed after first install).
]


def not_in_git(paths: list) -> list:
    """The ones git doesn't track. [] when git can't be asked (no repository: nothing to compare with)."""
    r = subprocess.run(["git", "ls-files", "-z"], cwd=REPO_ROOT, capture_output=True)
    if r.returncode:
        return []
    have = set(r.stdout.decode("utf-8", "replace").split("\0"))
    return [p for p in paths if p not in have]


def write_update_manifest(new_version: str) -> None:
    step("Writing update manifest")
    import hashlib

    entries = []
    missing = []
    # Expand glob entries (e.g. "hr_portal/docs/*.html") into concrete,
    # sorted, forward-slash paths; a glob that matches nothing is reported
    # as missing just like a plain file.
    _rels = []
    for rel in MANIFEST_FILES:
        if any(c in rel for c in "*?["):
            hits = sorted(p.relative_to(REPO_ROOT).as_posix()
                          for p in REPO_ROOT.glob(rel) if p.is_file())
            if hits:
                _rels.extend(hits)
            else:
                missing.append(rel)
        else:
            _rels.append(rel)
    for rel in _rels:
        fp = REPO_ROOT / rel
        if not fp.exists():
            missing.append(rel)
            continue
        raw_bytes = fp.read_bytes()
        # Hash the LF-normalized bytes, not the raw local-disk bytes.
        #
        # This repo has core.autocrlf=true and no .gitattributes overrides,
        # so git stores every text file as LF internally and converts to
        # CRLF only on checkout to the local Windows working tree. Without
        # this normalization, hashlib.sha256(fp.read_bytes()) hashes the
        # CRLF version that happens to be sitting on THIS machine right
        # now -- which is NOT the byte sequence GitHub actually serves at
        # raw.githubusercontent.com/.../v{tag}/{path} (that's the LF git
        # blob). Every hash in the manifest was silently wrong as a result:
        # harmless today only because the client doesn't verify sha256 yet,
        # but it would make integrity verification fail 100% of the time
        # the moment that check gets added, and the "bytes" field was also
        # reporting the wrong (CRLF, larger) size compared to what's
        # actually downloaded. Found and fixed 2026-07-09 by testing the
        # live tag URL end-to-end and comparing against a fresh `git show
        # v8.0.0:{path}` blob read, which surfaced the mismatch.
        # Binary files (PNG, ICO, EXE, etc.) must NOT be LF-normalized —
        # they can contain the byte sequence 0x0D 0x0A as valid binary data,
        # and replacing it corrupts both the hash and the byte count. The
        # updater hashes binary files raw, so the manifest must match.
        # Text files still need normalization: git stores LF internally but
        # Windows checkout produces CRLF, so raw local bytes != what GitHub
        # serves at the tag URL (the LF git blob).
        # Fixed 2026-08-25 after v9.1.0 PNG icons caused hash mismatches on
        # every update attempt (5 of 40 files failing every time).
        # 2026-10-14: this MUST be exactly the client's _BIN_EXTS in
        # rag_gui.py's updater -- the manifest hash has to be computed the
        # way every installed client verifies it. The old set here also had
        # .pdf/.whl/.xlsx, which clients hash LF-normalised: v9.3.0's HR
        # Portal PDFs could never verify on any client. Raw-vs-normalised is
        # only about the HASH; .gitattributes keeps every binary type's bytes
        # exact in the repo either way. tests/unit/test_release_binary_attrs.py
        # keeps the two sets identical.
        _BINARY_EXTS = {".png", ".ico", ".exe", ".jpg", ".jpeg",
                        ".gif", ".webp", ".zip"}
        is_binary = fp.suffix.lower() in _BINARY_EXTS
        normalized = raw_bytes if is_binary else raw_bytes.replace(b"\r\n", b"\n")
        digest = hashlib.sha256(normalized).hexdigest()
        entries.append({
            "path": rel,
            "sha256": digest,
            "bytes": len(normalized),
        })

    # 2026-12-30: an update stops as a whole when one listed file can't be downloaded. A file git doesn't have
    # (lexi_ref.wav was in .gitignore) is never on GitHub, so nobody could have updated.
    absent = not_in_git([e["path"] for e in entries])
    if absent:
        fatal("These files are in the update list but not in git, so they wouldn't be on GitHub and NO in-app update would work:\n"
              + "\n".join(f"      {f}" for f in absent) + "\n    Add them (check .gitignore), or take them out of MANIFEST_FILES.")

    if missing:
        for m in missing:
            warn(f"Manifest: listed file not found, skipping: {m}")
        warn("Auto-updated clients will NOT receive the skipped files. "
             "Fix MANIFEST_FILES or add the missing file before releasing.")

    manifest = {
        "version": new_version,
        "generated": datetime.now().isoformat(timespec="seconds"),
        "files": entries,
    }
    out = REPO_ROOT / "update_manifest.json"
    out.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    ok(f"Wrote {out.relative_to(REPO_ROOT)} — {len(entries)} file(s).")
    info("This file MUST be committed and pushed with the release so the "
         "updater can fetch it at the tag URL.")


# ── Release drafts (welcome_ad.json / notifications.json) ───────────────────
def write_release_drafts(new_version: str) -> None:
    step("Writing release drafts")
    RELEASE_DRAFTS.mkdir(exist_ok=True)

    notif = {
        "version": "1.0",
        "notifications": [],
        "latest_version": new_version,
        "update_url": f"https://github.com/dvavro/AI-Prowler/releases/tag/v{new_version}",
        "update_notes": (
            f"AI-Prowler v{new_version} — see GitHub release notes for details. "
            f"EDIT THIS BEFORE PUSHING."
        ),
    }
    ad = {
        "version": "1.0",
        "headline": f"AI-Prowler v{new_version}",
        "bullets": [
            "EDIT ME — first new feature",
            "EDIT ME — second new feature",
        ],
        "cta_label": "Download the new version",
        "cta_url": f"https://github.com/dvavro/AI-Prowler/releases/tag/v{new_version}",
    }
    (RELEASE_DRAFTS / "notifications.json").write_text(
        json.dumps(notif, indent=2) + "\n", encoding="utf-8"
    )
    (RELEASE_DRAFTS / "welcome_ad.json").write_text(
        json.dumps(ad, indent=2) + "\n", encoding="utf-8"
    )
    ok(f"Drafts written to {RELEASE_DRAFTS.relative_to(REPO_ROOT)}/")
    info("Review and edit before copying into the admin repo's public/ folder.")


# ── Final manual checklist ──────────────────────────────────────────────────
def print_checklist(new_version: str, installer: Optional[Path]) -> None:
    tag = f"v{new_version}"
    step(f"REMAINING MANUAL STEPS for {tag}")
    print(f"""
  All automated steps are done. The following are intentionally manual:

  1. Review the release drafts:
       {RELEASE_DRAFTS.relative_to(REPO_ROOT)}/welcome_ad.json
       {RELEASE_DRAFTS.relative_to(REPO_ROOT)}/notifications.json
     Edit the feature descriptions, then copy into your admin repo's
     ai-prowler-public/ folder and commit+push that repo.

  2. Commit the version bump in this repo:
       git add .
       git commit -m "Release {tag}"
       git push origin main

  3. Tag and push the tag:
       git tag -a {tag} -m "Release {tag}"
       git push origin {tag}

  4. Create the GitHub release at:
       https://github.com/dvavro/AI-Prowler/releases/new?tag={tag}
     Title: AI-Prowler V{new_version}
     Body:  paste the changelog
     Asset: upload {installer if installer else f'Output/{INSTALLER_NAME}'}

  5. In Subscription Manager: push the v{new_version} notification.

  6. Deploy the Workers IF their source changed since the last deploy —
     tests passing does NOT mean deployed; run_tests() only validates
     Worker logic locally, it never touches the live Workers:
       cd ai-prowler-subscription && npx wrangler deployments list
       cd ai-prowler-telemetry    && npx wrangler deployments list
     Compare the latest timestamp against your last source edit; if the
     Worker is stale, deploy it:
       npx wrangler deploy
     If ai-prowler-telemetry's schema.sql changed, also re-apply it to
     the REMOTE database (the IF NOT EXISTS guards make this safe to
     re-run even when nothing changed):
       npx wrangler d1 execute ai-prowler-telemetry --file=schema.sql --remote

  7. Send update emails to beta testers.
""")


# ── CLI ──────────────────────────────────────────────────────────────────────
def parse_args() -> argparse.Namespace:
    p = argparse.ArgumentParser(
        description="AI-Prowler release helper (bump + test + compile)."
    )
    p.add_argument("version", nargs="?", help="New version, e.g. 6.0.2")
    p.add_argument("--check", action="store_true",
                   help="Verify repo state and print current version, then exit.")
    p.add_argument("--refactor-only", action="store_true",
                   help="One-shot: introduce VERSION file and make rag_gui.py + .iss "
                        "read from it. Does not change the version number.")
    p.add_argument("--remanifest", action="store_true",
                   help="Re-cut path: regenerate update_manifest.json (and the "
                        "release drafts) for the CURRENT version without bumping. "
                        "Use when correcting an already-tagged release whose code "
                        "changed but whose version number stays the same.")
    p.add_argument("--skip-tests", action="store_true",
                   help="Skip pytest run (use only for hotfix iteration).")
    p.add_argument("--skip-compile", action="store_true",
                   help="Skip Inno Setup compile (bump only).")
    p.add_argument("-y", "--yes", action="store_true",
                   help="Auto-confirm all prompts (CI mode — use with care).")
    return p.parse_args()


def main() -> None:
    args = parse_args()

    print("AI-Prowler Release Helper")
    print(f"Script: {SCRIPT_PATH}")

    verify_repo()
    if not args.yes:
        confirm_repo_choice()

    current = read_current_version()
    info(f"Current version: {current}")

    if args.check:
        ok("Repo OK. Exiting (--check).")
        return

    if args.remanifest:
        # Re-cut path: the version is NOT changing. Regenerate the manifest
        # and drafts against whatever files are currently in the working tree,
        # so a corrected (but same-numbered) release ships accurate hashes.
        # Optionally run tests/compile via the usual flags.
        step(f"Re-manifest for current version {current} (no bump)")
        if not args.skip_tests:
            run_tests()
        else:
            warn("Skipping tests (--skip-tests).")
        write_update_manifest(current)
        write_release_drafts(current)
        if not args.skip_compile:
            compile_installer(current)
        else:
            warn("Skipping Inno Setup compile (--skip-compile).")
        ok(f"Re-manifest for {current} complete.")
        info("Next: commit the corrected files + update_manifest.json, then "
             "FORCE-MOVE the tag to the new commit:")
        info(f"    git add -A && git commit -m \"Correct v{current} — "
             f"auto-update fixes\"")
        info(f"    git tag -f v{current}")
        info(f"    git push origin main")
        info(f"    git push -f origin v{current}")
        info("Then edit the GitHub release and re-upload the corrected "
             "installer asset.")
        return

    if args.refactor_only:
        changes = refactor_to_version_file(current)
        if not changes:
            ok("Refactor already applied — nothing to do.")
            return
        show_diff_preview(changes)
        if not args.yes and not confirm("\n  Apply refactor?", default_yes=False):
            sys.exit(1)
        apply_changes(changes)
        ok("Refactor complete. Now run: py scripts/release.py <new-version>")
        return

    if not args.version:
        fatal("Provide a new version, e.g.: py scripts/release.py 6.0.2")

    new_version = args.version
    if not is_newer(new_version, current):
        fatal(f"New version {new_version} must be strictly greater than {current}.")

    git_preflight(new_version, auto_yes=args.yes)

    # If the refactor hasn't been done yet, do it as part of this release.
    refactor_changes = refactor_to_version_file(current)
    bumper_changes = bump_changes(new_version)
    # Merge — refactor changes to rag_gui.py / iss already remove the hardcoded
    # version, so bumper_changes for those files will be no-ops on those files
    # next run. For *this* run we keep both; the bumper writes VERSION to the
    # new value anyway.
    all_changes: dict[Path, str] = {}
    for path, content in refactor_changes + bumper_changes:
        all_changes[path] = content
    changes = list(all_changes.items())

    show_diff_preview(changes)
    if not args.yes and not confirm(
        f"\n  Apply {len(changes)} file change(s) to bump {current} → {new_version}?",
        default_yes=False,
    ):
        sys.exit(1)
    apply_changes(changes)

    # Generate the update manifest AFTER version files are bumped, so its
    # SHA256 hashes match exactly what will be committed and fetched at the
    # tag. Must run before tests/compile so it's part of the same working
    # tree the operator commits.
    write_update_manifest(new_version)

    if not args.skip_tests:
        run_tests()
    else:
        warn("Skipping tests (--skip-tests).")

    installer: Optional[Path] = None
    if not args.skip_compile:
        installer = compile_installer(new_version)
    else:
        warn("Skipping Inno Setup compile (--skip-compile).")

    write_release_drafts(new_version)
    print_checklist(new_version, installer)
    ok(f"Release {new_version} prepared.")


if __name__ == "__main__":
    main()
