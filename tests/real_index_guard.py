"""End-of-run guard: no test may leave data in the REAL AI-Prowler index (2026-12-20).

Why: the isolated_env fixture already fails any test that opens the real
~/AI-Prowler/rag_database directly. But a test can also reach the RUNNING
AI-Prowler on this PC through its local connection (HTTP), and the running app
then indexes the test's temp files into the real index and the real Update
Index list. That happened: a Lexi test approved an "index the guide" card on
every run (36 entries), and older runs left test.mbox files behind (47 pieces).
Nothing showed them to the user and nothing removed them.

At the end of every run this guard:
  1. Reads the real index (SQLite opened read-only) and the real tracked list
     for anything under THIS run's pytest temp folder.
  2. Removes what it found through the running AI-Prowler's own
     untrack_directory tool (the only safe writer of the index -- a second
     process writing it at the same time could corrupt it). Only paths under
     this run's temp folder are ever touched.
  3. Fails the run (exit status 1) and names the paths, so the leaking test
     gets fixed instead of the cleanup hiding it.
Set AIPROWLER_NO_REAL_INDEX_GUARD=1 to skip (e.g. no AI-Prowler on this PC).
"""
from __future__ import annotations

import json
import os
import sqlite3
from pathlib import Path


def _norm(p: str) -> str:
    return str(p).replace("/", "\\").rstrip("\\").lower()


def _under(path: str, root: str) -> bool:
    p, r = _norm(path), _norm(root)
    return p == r or p.startswith(r + "\\")


def find_leaks(basetemp: str, home: Path | None = None) -> dict:
    """Paths under basetemp in the real tracked list and the real index."""
    home = home or Path.home()
    tracked, indexed = [], []
    try:
        data = json.loads((home / ".rag_auto_update_dirs.json").read_text(encoding="utf-8"))
        dirs = data.get("directories", []) if isinstance(data, dict) else list(data)
        tracked = [d for d in dirs if _under(d, basetemp)]
    except Exception:  # noqa: BLE001 - no list on this PC
        pass
    db = home / "AI-Prowler" / "rag_database"
    try:                                     # the index in use may be rag_database_v2
        import index_upgrade
        db = Path(index_upgrade.active_path(db))
    except Exception:  # noqa: BLE001
        pass
    db = db / "chroma.sqlite3"
    if db.exists():
        try:
            con = sqlite3.connect(f"file:{db}?mode=ro", uri=True, timeout=5)
            try:
                rows = con.execute(
                    "SELECT DISTINCT string_value FROM embedding_metadata "
                    "WHERE key='filepath'").fetchall()
            finally:
                con.close()
            indexed = sorted({r[0] for r in rows if r[0] and _under(r[0], basetemp)})
        except Exception:  # noqa: BLE001 - locked/unreadable: report nothing
            pass
    return {"tracked": tracked, "indexed": indexed}


def remove_through_running_app(paths: list[str], home: Path | None = None) -> list[str]:
    """untrack_directory for each path via the running AI-Prowler. Returns notes."""
    home = home or Path.home()
    notes = []
    try:
        cfg = json.loads((home / ".ai-prowler" / "config.json").read_text(encoding="utf-8-sig")) or {}
        token = str(cfg.get("remote_token") or "").strip()
    except Exception:  # noqa: BLE001
        token = ""
    if not token:
        return ["could not clean up: no local connection token -- remove them "
                "with Update Index -> Remove Selected"]
    try:
        import task_queue_automation as tqa
        client = tqa._HttpMCPClient(token)
        client.initialize()
    except Exception as exc:  # noqa: BLE001
        return [f"could not clean up: AI-Prowler isn't reachable ({type(exc).__name__}) "
                "-- start it and remove them with Update Index -> Remove Selected"]
    try:
        for p in paths:
            try:
                out = client.call_tool("untrack_directory", {"directory": p}, timeout=300)
                notes.append(f"removed {p}: {str(out).strip().splitlines()[-1][:120]}")
            except Exception as exc:  # noqa: BLE001
                notes.append(f"FAILED to remove {p}: {exc}")
    finally:
        try:
            client.close()
        except Exception:  # noqa: BLE001
            pass
    return notes


def check(session) -> None:
    if os.environ.get("AIPROWLER_NO_REAL_INDEX_GUARD") == "1":
        return
    try:
        basetemp = str(session.config._tmp_path_factory.getbasetemp())
    except Exception:  # noqa: BLE001 - no tmp_path used this run
        return
    leaks = find_leaks(basetemp)
    if not (leaks["tracked"] or leaks["indexed"]):
        return
    # Tracked entries first (removes entry + its pieces), then the temp root
    # itself sweeps any piece left without an entry.
    targets = list(dict.fromkeys(leaks["tracked"] + [basetemp]))
    notes = remove_through_running_app(targets)
    lines = ["", "*** TEST DATA LEAKED INTO THE REAL AI-PROWLER INDEX ***",
             f"    This run's temp folder: {basetemp}"]
    lines += [f"    tracked: {p}" for p in leaks["tracked"]]
    lines += [f"    indexed: {p}" for p in leaks["indexed"][:20]]
    if len(leaks["indexed"]) > 20:
        lines.append(f"    ... and {len(leaks['indexed']) - 20} more indexed files")
    lines += [f"    cleanup: {n}" for n in notes]
    lines.append("    Fix the test so it never reaches the running AI-Prowler "
                 "(inject a fake executor / use isolated_env).")
    print("\n".join(lines), flush=True)
    session.exitstatus = 1
