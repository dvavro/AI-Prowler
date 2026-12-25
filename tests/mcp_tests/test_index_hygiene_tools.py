"""Index hygiene connector tools and GUI paths (2026-12-20).

  HT1  cleanup_untracked_index previews without removing; confirm=True removes
       only untracked pieces; a second preview says nothing is left
  HT2  cleanup_untracked_index is owner / "Can manage users" only on a server
  HT3  reindex_file refuses a file outside every tracked entry (Access-Only
       folders are readable but must never be indexed) and still works inside
  HT4  index_path(track=False) still tracks, and says so
  HT5  Index Docs: single file with Smart Scan off is tracked; a run stopped
       part-way still tracks what it indexed (source check -- Tk worker)
Real ChromaDB in the test's temp folder (isolated_env), never the real index.
"""
import asyncio
import re
from pathlib import Path


def _index(rag, path: Path):
    rag.index_file_list([rag.normalise_path(str(path))], label="t",
                        root_directory=str(path.parent))


def _setup(mcp_env):
    rag, tmp = mcp_env.rag, mcp_env.tmp_path
    tracked = tmp / "TrackedDocs"
    old = tmp / "OldWork"
    tracked.mkdir()
    old.mkdir()
    keep = tracked / "keep.md"
    keep.write_text("# Keep\nThe tracked document about window cleaning.\n" * 4, encoding="utf-8")
    stray = old / "COMPLETE_USER_GUIDE.md"
    stray.write_text("# Old guide\nAn old copy nobody tracks any more.\n" * 4, encoding="utf-8")
    _index(rag, keep)
    _index(rag, stray)
    rag.save_auto_update_list([rag.normalise_path(str(tracked))])
    return rag, keep, stray


def test_HT1_preview_then_confirm(mcp_env):
    rag, keep, stray = _setup(mcp_env)
    m = mcp_env.mcp
    preview = m.cleanup_untracked_index()
    assert "would be removed" in preview and "OldWork" in preview, preview
    assert rag.find_untracked_chunks()["chunks"] > 0            # nothing removed yet
    done = m.cleanup_untracked_index(confirm=True)
    assert done.startswith("✅ Removed") and "OldWork" in done, done
    left = rag.find_untracked_chunks()
    assert left["chunks"] == 0
    assert "Nothing to clean up" in m.cleanup_untracked_index()
    # the tracked file is still searchable
    out = m.search_documents("tracked document window cleaning", n_results=3)
    assert "keep.md" in out


def test_HT2_server_needs_owner_or_admin(mcp_env, monkeypatch):
    m = mcp_env.mcp
    monkeypatch.setattr(m, "_IS_SERVER_MODE", True)
    monkeypatch.setattr(m, "_current_user", lambda ctx: {"role": "staff"})
    assert m.cleanup_untracked_index().startswith("⛔")
    monkeypatch.setattr(m, "_current_user",
                        lambda ctx: {"role": "manager", "can_manage_users": True})
    assert not m.cleanup_untracked_index().startswith("⛔")


def test_HT3_reindex_file_only_tracked(mcp_env, monkeypatch):
    rag, keep, stray = _setup(mcp_env)
    m = mcp_env.mcp
    monkeypatch.setattr(m, "_resolve_allowlisted_path",
                        lambda p: (rag.normalise_path(str(Path(p).resolve())), None))
    before = rag.find_untracked_chunks()["chunks"]
    newfile = stray.parent / "work.css"
    newfile.write_text("body { color: red }\n" * 5, encoding="utf-8")
    out = asyncio.run(m.reindex_file(str(newfile)))
    assert out.startswith("ℹ️  Not re-indexed") and "Access-Only" in out, out
    assert rag.find_untracked_chunks()["chunks"] == before      # nothing added
    ok = asyncio.run(m.reindex_file(str(keep)))
    assert ok.startswith("✅ Re-indexed"), ok


def test_HT4_index_path_always_tracks(mcp_env):
    rag, m, tmp = mcp_env.rag, mcp_env.mcp, mcp_env.tmp_path
    f = tmp / "single.md"
    f.write_text("# Single\nOne file indexed with track=False.\n" * 4, encoding="utf-8")
    out = m.index_path(str(f), track=False)
    assert "track=False is no longer supported" in out, out
    assert any(rag.path_equals(d, str(f.resolve())) for d in rag.load_auto_update_list())
    assert rag.find_untracked_chunks()["chunks"] == 0


def test_HT5_index_docs_tracks_single_file_and_stopped_runs():
    src = (Path(__file__).resolve().parents[2] / "rag_gui.py").read_text(encoding="utf-8")
    i = src.index("Register for tracking — use the file itself")
    block = src[i:i + 2200]
    # Smart Scan path: registered unconditionally (no "if not stopped_mid").
    first = block.index("self._register_directory_for_tracking(directory, recursive)")
    assert "if not stopped_mid" not in block[:first]
    # Smart Scan off, single file: registered right after it is indexed.
    rest = block[first + 10:]
    single = rest.index("# Non-smart-scan: index the single file directly")
    assert re.search(r"index_file_list\([\s\S]*?\)\s*\n(\s*#.*\n)*\s*"
                     r"self\._register_directory_for_tracking\(directory, recursive\)",
                     rest[single:]), rest[single:single + 900]
