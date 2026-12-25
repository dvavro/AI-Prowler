"""Index hygiene (2026-12-20): nothing is left in the index that no list shows
and no button removes.

Found on David's PC: 162 of 490 pieces (a third of the index) belonged to files
not under any tracked entry -- an old work folder's user guide, test data, and
work-folder files -- and search still returned them. These tests use a real
ChromaDB in the test's temp folder (isolated_env), never the real index.

  H1  purge_path_chunks removes one file's pieces, any letter casing
  H2  purge_path_chunks(is_dir=True) removes everything under a folder only
  H3  find_untracked_chunks previews; remove_untracked_chunks keeps tracked
      files and removes the rest (+ forgets their tracking records)
  H4  pieces without a real file path are never removed
  H5  Remove Selected on a file stored with other casing still removes it
  H6  watcher: delete / move-away queue removal; rename indexes the new name
  H7  watcher: removal runs only if the file is really gone (save-by-replace
      re-indexes instead), folders are removed as a whole
  H8  watcher: a tracked FILE's folder neighbours are not indexed
"""
import json
from pathlib import Path
from types import SimpleNamespace

import pytest


def _index(rag, path: Path):
    rag.index_file_list([rag.normalise_path(str(path))], label="t",
                        root_directory=str(path.parent))


def _paths(rag):
    client, ef = rag.get_chroma_client()
    coll = client.get_or_create_collection(name=rag.COLLECTION_NAME, embedding_function=ef)
    got = coll.get(include=["metadatas"])
    out = {}
    for m in got["metadatas"]:
        fp = (m or {}).get("filepath", "")
        out[fp] = out.get(fp, 0) + 1
    return out


@pytest.fixture
def tree(isolated_env, tmp_path):
    rag = isolated_env.rag
    tracked = tmp_path / "Tracked"
    old = tmp_path / "OldWork" / "AI-Prowler"
    tracked.mkdir()
    old.mkdir(parents=True)
    a = tracked / "notes.md"
    a.write_text("# Notes\nPressure washing driveway pricing notes.\n" * 5, encoding="utf-8")
    b = old / "COMPLETE_USER_GUIDE.md"
    b.write_text("# Guide\nVersion 9.2.0 old copy of the user guide.\n" * 5, encoding="utf-8")
    c = old / "other.txt"
    c.write_text("Old work folder file about routes.\n" * 5, encoding="utf-8")
    for f in (a, b, c):
        _index(rag, f)
    rag.save_auto_update_list([rag.normalise_path(str(tracked))])
    return SimpleNamespace(rag=rag, tracked=tracked, old=old, a=a, b=b, c=c)


def test_H1_purge_file_any_casing(tree):
    rag = tree.rag
    before = _paths(rag)
    assert rag.normalise_path(str(tree.b)) in before
    upper = str(tree.b).upper()
    res = rag.purge_path_chunks(upper)
    after = _paths(rag)
    assert res["chunks_removed"] == before[rag.normalise_path(str(tree.b))]
    assert rag.normalise_path(str(tree.b)) not in after
    assert rag.normalise_path(str(tree.a)) in after and rag.normalise_path(str(tree.c)) in after


def test_H2_purge_folder_only_under_it(tree):
    rag = tree.rag
    res = rag.purge_path_chunks(str(tree.old), is_dir=True)
    after = _paths(rag)
    assert res["files_removed"] == 2
    assert set(after) == {rag.normalise_path(str(tree.a))}


def test_H3_find_then_remove_untracked(tree):
    rag = tree.rag
    found = rag.find_untracked_chunks()
    assert set(found["files"]) == {rag.normalise_path(str(tree.b)),
                                   rag.normalise_path(str(tree.c))}
    assert _paths(rag) and found["chunks"] > 0          # preview removed nothing
    assert len(_paths(rag)) == 3
    res = rag.remove_untracked_chunks()
    assert res["chunks_removed"] == found["chunks"] and res["files_removed"] == 2
    assert set(_paths(rag)) == {rag.normalise_path(str(tree.a))}
    db = rag.load_tracking_database()
    assert not any("oldwork" in k.lower() for k in db), list(db)
    assert not any("oldwork" in fk.lower() for v in db.values() for fk in (v or {}).get("files", {}))
    assert rag.load_auto_update_list() == [rag.normalise_path(str(tree.tracked))]
    assert rag.find_untracked_chunks()["chunks"] == 0
    assert tree.b.exists() and tree.c.exists()           # files on disk untouched


def test_H4_pieces_without_a_real_path_are_kept(tree):
    rag = tree.rag
    client, ef = rag.get_chroma_client()
    coll = client.get_or_create_collection(name=rag.COLLECTION_NAME, embedding_function=ef)
    coll.add(ids=["synthetic-1"], documents=["a note with no file"],
             metadatas=[{"filepath": "learning:42", "filename": "x"}])
    found = rag.find_untracked_chunks()
    assert "learning:42" not in found["files"] and found["kept_unknown"] == 1
    rag.remove_untracked_chunks()
    assert coll.get(ids=["synthetic-1"])["ids"] == ["synthetic-1"]


def test_H5_remove_selected_file_other_casing(tree):
    rag = tree.rag
    rag.save_auto_update_list(rag.load_auto_update_list() + [str(tree.b).upper()])
    res = rag.remove_directory_from_index(str(tree.b).upper())
    assert res["chunks_removed"] > 0
    assert rag.normalise_path(str(tree.b)) not in _paths(rag)


# ── watcher ─────────────────────────────────────────────────────────────────

@pytest.fixture
def wd_env(monkeypatch):
    import file_watchdog as wd
    pending = {}
    monkeypatch.setattr(wd, "_pending", pending)
    monkeypatch.setattr(wd, "_get_rag_sets",
                        lambda: ({".exe", ".zip"}, {".md", ".txt", ".pdf"}, {".git"}))
    monkeypatch.setattr(wd, "_tracked_paths", None)

    class Ev:
        def __init__(self, src, is_directory=False, dest=None):
            self.src_path, self.dest_path, self.is_directory = src, dest or src, is_directory
    return SimpleNamespace(wd=wd, pending=pending, handler=wd._make_handler(), Ev=Ev)


def test_H6_delete_and_move_queue_removal(wd_env):
    wd, h, p, Ev = wd_env.wd, wd_env.handler, wd_env.pending, wd_env.Ev
    wd._set_tracked([r"C:\Docs"])
    h.on_deleted(Ev(r"C:\Docs\old.pdf"))
    h.on_deleted(Ev(r"C:\Docs\Sub", is_directory=True))
    h.on_moved(Ev(r"C:\Docs\a.md", dest=r"C:\Docs\b.md"))
    assert wd._DEL_KEY + r"C:\Docs\old.pdf" in p
    assert wd._DELDIR_KEY + r"C:\Docs\Sub" in p
    assert wd._DEL_KEY + r"C:\Docs\a.md" in p and r"C:\Docs\b.md" in p
    h.on_deleted(Ev(r"C:\Docs\~$lock.docx"))              # lock files ignored
    h.on_deleted(Ev(r"C:\Elsewhere\x.pdf"))               # untracked ignored
    assert not any("~$lock" in k or "Elsewhere" in k for k in p)


def test_H7_removal_only_if_really_gone(wd_env, tmp_path, monkeypatch):
    wd = wd_env.wd
    calls = []
    rp = SimpleNamespace(
        normalise_path=lambda s: str(s).replace("/", "\\"),
        purge_path_chunks=lambda fp, is_dir=False: calls.append(("purge", fp, is_dir)) or {"chunks_removed": 2})
    monkeypatch.setattr(wd, "_rag_preprocessor", rp)
    monkeypatch.setattr(wd, "_do_reindex_file", lambda fp: calls.append(("reindex", fp)))
    gone = tmp_path / "gone.md"
    back = tmp_path / "saved.md"
    back.write_text("saved by replace", encoding="utf-8")
    folder = tmp_path / "folder_gone"
    wd._process_pending(wd._DEL_KEY + str(gone))
    wd._process_pending(wd._DEL_KEY + str(back))
    wd._process_pending(wd._DELDIR_KEY + str(folder))
    wd._process_pending(wd._DELDIR_KEY + str(tmp_path))  # folder still there: nothing
    assert calls == [("purge", str(gone), False), ("reindex", str(back)),
                     ("purge", str(folder), True)]


def test_H8_tracked_file_neighbours_not_indexed(wd_env):
    wd, h, p, Ev = wd_env.wd, wd_env.handler, wd_env.pending, wd_env.Ev
    wd._set_tracked([r"C:\Users\x\Documents\AI-Prowler\COMPLETE_USER_GUIDE.md"])
    h.on_modified(Ev(r"C:\Users\x\Documents\AI-Prowler\complete_user_guide.md"))
    h.on_created(Ev(r"C:\Users\x\Documents\AI-Prowler\notes.txt"))
    h.on_created(Ev(r"C:\Users\x\Documents\AI-Prowler\NewFolder", is_directory=True))
    assert list(p) == [r"C:\Users\x\Documents\AI-Prowler\complete_user_guide.md"]
