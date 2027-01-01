"""
index_upgrade.py - moves the search index to a newer format in the background (10.0.1).

After an update that changes how text is cut into blocks, the old index still
works but finds less. This module builds a second index beside the old one and
switches to it only when it is complete and checked. Nobody has to wait or press
a button, and search keeps using the old index the whole time.

  <folder>/rag_database            the index in use today
  <folder>/rag_database_v2         the new one while it is being built
  <folder>/rag_index.json          which folder is in use (written last, in one step)
  <folder>/rag_index_status.json   progress, for the status bar

Where the text comes from: the old index holds the complete text of every file,
so the new blocks are cut from that. No document is opened, nothing goes through
OCR again, and files on an unplugged drive are kept. Learnings and all other
records are copied as they are.

  build   (own process, low priority) scan old -> convert file by file -> repeat
          until nothing changed meanwhile -> check -> write rag_index.json ->
          keep watching the old index for late writes from programs that had it open
  finish  (at the next start) pick up any last late writes; then the program
          that started us moves the old folder away and deletes it

Interrupted at any moment, it carries on where it was. If anything fails, the
old index simply stays in use.
"""
from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path

try:
    from safe_save import atomic_write_json as _write_json, read_json_retry as _read_json
except Exception:                                    # partial update without safe_save.py
    def _write_json(path, data, **_kw):
        tmp = Path(str(path) + f".tmp-{os.getpid()}")
        tmp.write_text(json.dumps(data, indent=2), encoding="utf-8")
        os.replace(tmp, path)

    def _read_json(path, default=None, **_kw):
        try:
            return json.loads(Path(path).read_text(encoding="utf-8"))
        except Exception:
            return default

FORMAT = 2                                  # 1 = blocks of 500 words, 2 = blocks the search model reads completely
POINTER = "rag_index.json"
STATUS = "rag_index_status.json"
LOCK = "rag_index_build.lock"
PROGRESS = ".index_build.jsonl"             # inside the new folder: one line per finished file
READY = ".index_ready.json"                 # inside the new folder: complete and checked
SQLITE = "chroma.sqlite3"
MAX_FAILURES = 3                            # then leave it alone for a day
QUIET_SECONDS = 20                          # the old index must be unchanged this long before the switch
WATCH_SECONDS = 180                         # after the switch: how long to pick up late writes


# ── Which index is in use ────────────────────────────────────────────────────

def _home(default_path) -> Path:
    return Path(default_path).parent


def read_pointer(default_path) -> dict:
    d = _read_json(_home(default_path) / POINTER, {})
    return d if isinstance(d, dict) else {}


def pointer_stamp(default_path):
    try:
        s = os.stat(_home(default_path) / POINTER)
        return (s.st_mtime_ns, s.st_size)
    except OSError:
        return None


def _has_index(folder) -> bool:
    return (Path(folder) / SQLITE).is_file()


def active_path(default_path) -> str:
    """The index folder to open. A missing or damaged rag_index.json never
    leads to an empty index: a finished newer index is found by its own mark."""
    home, default = _home(default_path), Path(default_path)
    name = str(read_pointer(default_path).get("folder") or "")
    if name.startswith(default.name) and Path(name).name == name and _has_index(home / name):
        return str(home / name)
    try:
        done = [p for p in home.glob(default.name + "_v*") if (p / READY).is_file() and _has_index(p)]
    except OSError:
        done = []
    return str(max(done, key=lambda p: (p / READY).stat().st_mtime)) if done else str(default_path)


def read_status(default_path) -> dict:
    d = _read_json(_home(default_path) / STATUS, {})
    return d if isinstance(d, dict) else {}


def _set_status(default_path, **kw):
    d = read_status(default_path)
    d.update(kw, updated=time.time(), pid=os.getpid())
    try:
        _write_json(_home(default_path) / STATUS, d)
    except Exception:
        pass


# ── One builder at a time ────────────────────────────────────────────────────

class _Lock:
    """Held by the running process; Windows frees it by itself if that dies."""

    def __init__(self, default_path):
        self.path, self.fh = _home(default_path) / LOCK, None

    def take(self) -> bool:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            self.fh = open(self.path, "a+")
            self.fh.seek(0)
            if os.name == "nt":
                import msvcrt
                msvcrt.locking(self.fh.fileno(), msvcrt.LK_NBLCK, 1)
            else:
                import fcntl
                fcntl.flock(self.fh, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return True
        except OSError:
            self.release()
            return False

    def release(self):
        if self.fh is not None:
            try:
                self.fh.close()
            except OSError:
                pass
            self.fh = None


# ── Reading the old index ────────────────────────────────────────────────────

def _hash(rows) -> str:
    return hashlib.sha1(json.dumps(sorted(rows, key=lambda r: r[0]), sort_keys=True, default=str).encode("utf-8")).hexdigest()


def _is_file_block(meta) -> bool:
    return bool(meta and meta.get("filepath")) and "chunk_index" in meta


def scan(client, embed, page: int = 2000) -> dict:
    """{key: {col, ids, sig, date, old}}: one entry per file (or per e-mail in an
    archive), and one per other record such as a learning."""
    out = {}
    for c in client.list_collections():
        name = getattr(c, "name", c)
        col = client.get_collection(name=name, embedding_function=embed)
        off = 0
        while True:
            got = col.get(limit=page, offset=off, include=["metadatas"])
            ids = got.get("ids") or []
            for i, m in zip(ids, got.get("metadatas") or []):
                m = m or {}
                if _is_file_block(m):
                    key = json.dumps([name, m["filepath"], str(m.get("email_uid") or "")])
                else:
                    key = json.dumps([name, "", i])
                e = out.setdefault(key, {"col": name, "rows": [], "date": "", "old": False})
                e["rows"].append((i, m))
                e["date"] = max(e["date"], str(m.get("indexed_date") or m.get("updated_at") or ""))
                if _is_file_block(m) and not m.get("chunk_format"):
                    e["old"] = True
            if len(ids) < page:
                break
            off += len(ids)
    for e in out.values():
        e["sig"] = _hash(e["rows"])
        e["ids"] = [i for i, _m in e.pop("rows")]
    return out


def _body(doc: str, had_header: bool) -> str:
    return doc.split("\n", 1)[1] if had_header and "\n" in doc else ("" if had_header else doc)


def _overlap(a: list, b: list) -> int:
    """How many words the start of b repeats from the end of a (50 in format 1)."""
    if len(a) >= 50 and len(b) >= 50 and a[-50:] == b[:50]:
        return 50
    for n in range(min(len(a), len(b), 300), 0, -1):
        if a[-1] == b[n - 1] and a[-n:] == b[:n]:
            return n
    return 0


def rebuild_words(bodies: list) -> list:
    """The file's words again, from its blocks in order."""
    words = []
    prev = None
    for t in bodies:
        w = t.split()
        words += w if prev is None else w[_overlap(prev, w):]
        prev = w
    return words


def convert(ids: list, docs: list, metas: list, rp) -> tuple:
    """One file's old blocks -> (ids, docs, metas) in the new format. Anything
    unusual is copied unchanged, so nothing is ever dropped."""
    metas = [dict(m or {}) for m in metas]
    if not all(_is_file_block(m) for m in metas):
        return ids, docs, metas
    if all(m.get("chunk_format") for m in metas):
        return ids, docs, metas
    order = sorted(range(len(ids)), key=lambda j: metas[j]["chunk_index"])
    ids, docs, metas = [ids[j] for j in order], [docs[j] or "" for j in order], [metas[j] for j in order]
    first = metas[0]
    whole = [m["chunk_index"] for m in metas] == list(range(len(ids)))
    code = first.get("extension", "") in rp.CODE_SCAN_EXTENSIONS
    base = ids[0][:-len("__chunk_0")] if ids[0].endswith("__chunk_0") else ""
    if code or not whole or not base:
        for m in metas:
            m["chunk_format"] = FORMAT if code else 1
        return ids, docs, metas
    header = docs[0].startswith("[SOURCE: ")
    words = rebuild_words([_body(d, header) for d in docs])
    if not words:
        for m in metas:
            m["chunk_format"] = 1
        return ids, docs, metas
    text = " ".join(words)
    spans = rp.chunk_spans(words)
    if spans[0][0] != 0 or spans[-1][1] != len(words) or any(b[0] > a[1] for a, b in zip(spans, spans[1:])):
        raise RuntimeError("cutting a file left words out")
    chunks = rp.chunk_document(text)
    n, fp, fn, mod = len(chunks), first["filepath"], first.get("filename", ""), first.get("file_modified", "")
    new_docs = rp.prepend_source_headers(chunks, fp, fn, mod) if header else chunks
    new_metas = [dict(first, chunk_index=j, total_chunks=n, chunk_format=FORMAT,
                      chunk_header=rp.build_chunk_header(fp, fn, j, n, mod)) for j in range(n)]
    return [f"{base}__chunk_{j}" for j in range(n)], new_docs, new_metas


# ── Building ─────────────────────────────────────────────────────────────────

class Stop(Exception):
    """AI-Prowler was closed, or the build was asked to stop: carry on next time."""


class Builder:
    def __init__(self, default_path, rp, embed, stop=None, log=print, pace: float = 0.0):
        import chromadb
        self.chromadb, self.rp, self.embed, self.log, self.pace = chromadb, rp, embed, log, pace
        self.default = str(default_path)
        self.home = _home(default_path)
        self.stop = stop or (lambda: False)
        self.old = self.new = None
        self.old_dir = self.new_dir = None
        self.done = {}                      # key -> {sig, date, n, wrote}

    # -- opening --
    def _cols(self, client):
        return {getattr(c, "name", c) for c in client.list_collections()}

    def _new_col(self, name):
        src = self.old.get_collection(name=name, embedding_function=self.embed)
        kw = {"metadata": src.metadata} if src.metadata else {}
        return self.new.get_or_create_collection(name=name, embedding_function=self.embed, **kw)

    def _load_progress(self):
        try:
            for line in (self.new_dir / PROGRESS).read_text(encoding="utf-8").splitlines():
                try:
                    r = json.loads(line)
                except ValueError:
                    continue                # the last line of an interrupted run
                if r.get("gone"):
                    self.done.pop(r["key"], None)
                else:
                    self.done[r["key"]] = r
        except FileNotFoundError:
            pass

    def _note(self, rec):
        with open(self.new_dir / PROGRESS, "a", encoding="utf-8") as fh:
            fh.write(json.dumps(rec) + "\n")
        if rec.get("gone"):
            self.done.pop(rec["key"], None)
        else:
            self.done[rec["key"]] = rec

    # -- one file --
    def _current(self, key, col):
        """What the new index holds for this file right now: (ids, hash, date)."""
        name, fp, rest = json.loads(key)
        if not fp:
            got = col.get(ids=[rest], include=["metadatas"])
        else:
            got = col.get(where={"$and": [{"filepath": fp}, {"email_uid": rest}]} if rest else {"filepath": fp}, include=["metadatas"])
        rows = list(zip(got.get("ids") or [], [m or {} for m in got.get("metadatas") or []]))
        date = max([str(m.get("indexed_date") or m.get("updated_at") or "") for _i, m in rows] or [""])
        return [i for i, _m in rows], (_hash(rows) if rows else ""), date

    def _copy(self, key, e, live: bool):
        col = self._new_col(e["col"])
        rec = self.done.get(key)
        have, now, date = self._current(key, col)
        if live and now != (rec or {}).get("wrote", "") and not (now and e["date"] > date):
            # Changed (or removed) in the new index since the switch: that is newer.
            self._note({"key": key, "sig": e["sig"], "date": e["date"], "n": len(have), "wrote": now})
            return
        src = self.old.get_collection(name=e["col"], embedding_function=self.embed)
        ids, docs, metas = [], [], []
        for a in range(0, len(e["ids"]), 500):
            got = src.get(ids=e["ids"][a:a + 500], include=["documents", "metadatas"])
            ids += got["ids"]
            docs += got["documents"]
            metas += got["metadatas"]
        if len(ids) != len(e["ids"]):
            return                          # being rewritten this moment: the next round takes it
        ids, docs, metas = convert(ids, docs, metas, self.rp)
        for a in range(0, len(ids), 64):
            if self.stop():
                raise Stop()
            t0 = time.time()
            m = metas[a:a + 64]
            col.upsert(ids=ids[a:a + 64], documents=docs[a:a + 64], metadatas=m if all(m) else None)
            if self.pace:
                time.sleep(min(2.0, (time.time() - t0) * self.pace))
        extra = [i for i in have if i not in set(ids)]
        for a in range(0, len(extra), 500):
            col.delete(ids=extra[a:a + 500])
        self._note({"key": key, "sig": e["sig"], "date": e["date"], "n": len(ids), "wrote": _hash(list(zip(ids, metas)))})

    def _drop(self, key, live: bool):
        name = json.loads(key)[0]
        if name in self._cols(self.new):
            col = self.new.get_collection(name=name, embedding_function=self.embed)
            have, now, _date = self._current(key, col)
            if have and not (live and now != self.done[key].get("wrote", "")):
                for a in range(0, len(have), 500):
                    col.delete(ids=have[a:a + 500])
        self._note({"key": key, "gone": True})

    def catch_up(self, live: bool = False, progress=None) -> int:
        """Bring the new index level with the old one. Returns how many files changed."""
        state = scan(self.old, self.embed)
        todo = [k for k, e in state.items() if self.done.get(k, {}).get("sig") != e["sig"]]
        gone = [k for k in self.done if k not in state]
        for k in gone:
            self._drop(k, live)
        for c in self._cols(self.old):
            self._new_col(c)                # an empty collection exists in the new one too
        for n, k in enumerate(todo):
            if self.stop():
                raise Stop()
            self._copy(k, state[k], live)
            if progress and (n % 5 == 0 or n + 1 == len(todo)):
                progress(len(state) - len(todo) + n + 1, len(state))
        self.state = state
        return len(todo) + len(gone)

    # -- checking --
    def check(self) -> str:
        """'' when the new index is complete and searchable, else what is wrong."""
        if set(self.done) != set(self.state):
            return "some files are missing"
        want = {}
        for k, r in self.done.items():
            c = json.loads(k)[0]
            want[c] = want.get(c, 0) + r["n"]
        tries = []
        for c in self._cols(self.old):
            col = self.new.get_collection(name=c, embedding_function=self.embed)
            if col.count() != want.get(c, 0):
                return f"{c}: {col.count()} blocks, expected {want.get(c, 0)}"
            keys = [k for k in self.done if json.loads(k)[0] == c]
            tries += [(col, k) for k in keys[::max(1, len(keys) // 15)][:15]]
        found = 0
        for col, k in tries:
            ids = self._current(k, col)[0]
            got = col.get(ids=[ids[len(ids) // 2]], include=["documents", "metadatas"])
            text = got["documents"][0] or ""
            hit = col.query(query_texts=[text], n_results=min(10, col.count()), include=["documents"])
            found += ids[len(ids) // 2] in hit["ids"][0] or text in hit["documents"][0]
        if tries and found < 0.9 * len(tries):
            return f"only {found} of {len(tries)} test searches found their text"
        return ""

    # -- the whole job --
    def run(self, quiet=QUIET_SECONDS, watch=WATCH_SECONDS) -> str:
        cur = Path(active_path(self.default))
        ptr = read_pointer(self.default)
        if int(ptr.get("format") or 0) >= FORMAT:
            return "current"
        if not _has_index(cur):
            return "empty"
        if not self.rp.sqlite_quick_check_ok(str(cur / SQLITE)):
            raise RuntimeError("the current index is damaged")
        self.old_dir = cur
        self.old = self.chromadb.PersistentClient(path=str(cur))
        state = scan(self.old, self.embed)
        if not any(e["old"] for e in state.values()):
            left = str((_read_json(cur / READY, {}) or {}).get("from") or "")     # rag_index.json was lost
            more = {"previous": left} if left and left != cur.name and _has_index(self.home / left) else {}
            _write_json(self.home / POINTER, {"folder": cur.name, "format": FORMAT, **more})
            return "current"
        blocks = sum(len(e["ids"]) for e in state.values())
        need = 1024 ** 3 + blocks * 5 * 25_000
        if shutil.disk_usage(self.home).free < need:
            _set_status(self.default, state="waiting_space", need_gb=round(need / 1024 ** 3, 1))
            return "no_space"
        self.new_dir = self.home / f"{Path(self.default).name}_v{FORMAT}"
        if self.new_dir.exists() and not (self.new_dir / PROGRESS).exists():
            raise RuntimeError(f"{self.new_dir.name} exists and was not made by this program")
        self.new_dir.mkdir(exist_ok=True)
        (self.new_dir / PROGRESS).touch()
        self._load_progress()
        if self.done and not (_has_index(self.new_dir) and self.rp.sqlite_quick_check_ok(str(self.new_dir / SQLITE))):
            self.log("the unfinished index is damaged - starting it again")
            shutil.rmtree(self.new_dir)
            self.new_dir.mkdir()
            (self.new_dir / PROGRESS).touch()
            self.done = {}
        self.new = self.chromadb.PersistentClient(path=str(self.new_dir))

        def progress(n, total):
            _set_status(self.default, state="building", done=n, total=total)
        progress(len(self.done), len(state))
        for _round in range(200):           # until nothing changed for `quiet` seconds
            n = self.catch_up(progress=progress)
            self.log(f"round {_round + 1}: {n} file(s) brought over")
            if n == 0 and _round:
                break
            self._wait(quiet)
        else:
            raise RuntimeError("the index keeps changing")
        _set_status(self.default, state="checking")
        wrong = self.check()
        if wrong:
            raise RuntimeError("check failed: " + wrong)
        if not self.rp.sqlite_quick_check_ok(str(self.new_dir / SQLITE)):
            raise RuntimeError("check failed: the new index file is damaged")
        _write_json(self.new_dir / READY, {"format": FORMAT, "from": cur.name, "at": time.time()})
        _write_json(self.home / POINTER, {"folder": self.new_dir.name, "format": FORMAT,
                                          "previous": cur.name, "switched_at": time.time()})
        _set_status(self.default, state="switched", files=len(self.done))
        self.log(f"switched to {self.new_dir.name}: {len(self.done)} files and records")
        end = time.time() + watch           # programs that were still writing to the old one
        while time.time() < end:
            self._wait(min(quiet, max(0.0, end - time.time())))
            n = self.catch_up(live=True)
            if n:
                self.log(f"after the switch: {n} late change(s) brought over")
                end = max(end, time.time() + watch)
        return "switched"

    def finish(self) -> str:
        """Last late writes, before the old folder goes."""
        ptr = read_pointer(self.default)
        old, new = self.home / str(ptr.get("previous") or "?"), self.home / str(ptr.get("folder") or "?")
        if not ptr.get("previous") or not _has_index(old) or not _has_index(new):
            return "nothing"
        self.old_dir, self.new_dir = old, new
        self.old = self.chromadb.PersistentClient(path=str(old))
        self.new = self.chromadb.PersistentClient(path=str(new))
        self._load_progress()
        n = self.catch_up(live=True)
        _write_json(self.home / POINTER, dict(ptr, reconciled=True))
        self.log(f"finish: {n} late change(s) brought over")
        return "reconciled"

    def _wait(self, seconds):
        end = time.time() + seconds
        while time.time() < end:
            if self.stop():
                raise Stop()
            time.sleep(min(0.5, max(0.01, end - time.time())))


def remove_old(default_path) -> bool:
    """Delete the old index folder. Only after finish(), and only when no program
    has it open: Windows refuses the rename otherwise, and we try next time."""
    home, ptr = _home(default_path), read_pointer(default_path)
    name, base = str(ptr.get("previous") or ""), Path(default_path).name
    if not (ptr.get("reconciled") and name.startswith(base) and Path(name).name == name and name != ptr.get("folder")):
        return False
    new = home / str(ptr.get("folder") or "?")
    if not (_has_index(new) and (new / READY).is_file()):
        return False
    old, away = home / name, home / f"{base}_old_remove"
    try:
        if away.exists():
            shutil.rmtree(away)
        if old.exists():
            os.rename(old, away)
    except OSError:
        return False
    left = {k: v for k, v in ptr.items() if k not in ("previous", "reconciled")}
    _write_json(home / POINTER, left)
    shutil.rmtree(away, ignore_errors=True)
    _set_status(default_path, state="done")
    return True


# ── The separate, low-priority process ───────────────────────────────────────

def _alive(pid: int) -> bool:
    if not pid:
        return True
    if os.name != "nt":
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    import ctypes
    k = ctypes.windll.kernel32
    k.OpenProcess.restype = ctypes.c_void_p
    h = k.OpenProcess(0x00100000, False, int(pid))          # SYNCHRONIZE
    if not h:
        return False
    try:
        return k.WaitForSingleObject(ctypes.c_void_p(h), 0) == 0x102
    finally:
        k.CloseHandle(ctypes.c_void_p(h))


def main(argv=None) -> int:
    import argparse
    ap = argparse.ArgumentParser()
    ap.add_argument("what", choices=("build", "finish"))
    ap.add_argument("--index", required=True)
    ap.add_argument("--parent", type=int, default=0)
    ap.add_argument("--quiet", type=float, default=QUIET_SECONDS)
    ap.add_argument("--watch", type=float, default=WATCH_SECONDS)
    ap.add_argument("--pace", type=float, default=0.5)
    a = ap.parse_args(argv)
    for s in (sys.stdout, sys.stderr):
        try:
            s.reconfigure(encoding="utf-8", errors="replace")
        except Exception:
            pass

    def log(t):
        print(time.strftime("%Y-%m-%d %H:%M:%S"), t, flush=True)
    lock = _Lock(a.index)
    if not lock.take():
        log("another build is running")
        return 0
    try:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        import rag_preprocessor as rp
        try:
            import torch
            torch.set_num_threads(max(1, (os.cpu_count() or 2) // 2))
        except Exception:
            pass
        embed = rp._SentenceTransformerEmbedding(rp.EMBEDDING_MODEL, device=rp.get_best_embedding_device())
        rp.use_tokenizer_of(embed)
        b = Builder(a.index, rp, embed, stop=lambda: not _alive(a.parent), log=log, pace=a.pace)
        got = b.run(a.quiet, a.watch) if a.what == "build" else b.finish()
        log(got)
        if got in ("switched", "current", "empty"):
            _set_status(a.index, failures=0, error="", **({"state": "done"} if got != "switched" else {}))
        return 0
    except Stop:
        log("stopped - carries on next time")
        return 0
    except Exception as exc:
        import traceback
        traceback.print_exc()
        log(f"failed: {exc}")
        _set_status(a.index, state="failed", error=str(exc)[:300], failed_at=time.time(),
                    failures=int(read_status(a.index).get("failures") or 0) + 1)
        return 1
    finally:
        lock.release()


# ── Called by the AI-Prowler window ──────────────────────────────────────────

def wanted(default_path) -> str:
    """'finish', 'build' or ''."""
    ptr, st = read_pointer(default_path), read_status(default_path)
    if ptr.get("previous"):
        return "finish"
    if int(ptr.get("format") or 0) >= FORMAT or not _has_index(active_path(default_path)):
        return ""
    if int(st.get("failures") or 0) >= MAX_FAILURES and time.time() - float(st.get("failed_at") or 0) < 86400:
        return ""
    return "build"


def _spawn(what, default_path, log_file):
    flags = 0
    if os.name == "nt":
        flags = subprocess.BELOW_NORMAL_PRIORITY_CLASS | subprocess.CREATE_NO_WINDOW
    with open(log_file, "a", encoding="utf-8") as fh:
        return subprocess.Popen([sys.executable, str(Path(__file__).resolve()), what, "--index", str(default_path),
                                 "--parent", str(os.getpid())], stdout=fh, stderr=subprocess.STDOUT,
                                stdin=subprocess.DEVNULL, creationflags=flags, cwd=str(Path(__file__).resolve().parent))


def start_in_background(default_path, delay: float = 60.0, on_text=None, spawn=None):
    """Start the work in a quiet thread. on_text(text) gets a line for the status
    bar. Does nothing in the test sandbox."""
    if spawn is None:
        if os.environ.get("AIPROWLER_TEST_STATE_DIR", "").strip() or "PYTEST_CURRENT_TEST" in os.environ:
            return None
        spawn = _spawn
    log_dir = Path.home() / ".ai-prowler" / "logs"

    def work():
        try:
            time.sleep(delay)
            what = wanted(default_path)
            if not what:
                return
            log_dir.mkdir(parents=True, exist_ok=True)
            p = spawn(what, default_path, log_dir / "index_upgrade.log")
            last = ""
            while p.poll() is None:
                text = status_text(default_path)
                if on_text and text and text != last:
                    last = text
                    on_text(text)
                time.sleep(3 if delay else 0.1)
            if what == "finish":
                remove_old(default_path)
            elif on_text and last:
                on_text(status_text(default_path) or "Ready")
        except Exception as exc:
            print(f"index upgrade: {exc}")
    t = threading.Thread(target=work, name="index-upgrade", daemon=True)
    t.start()
    return t


def status_text(default_path) -> str:
    s = read_status(default_path)
    st = s.get("state")
    if st == "building":
        pct = int(100 * (s.get("done") or 0) / max(1, s.get("total") or 1))
        return f"Improving search in the background: {min(pct, 99)}% (you can keep working)"
    if st == "checking":
        return "Improving search in the background: checking the new index"
    if st in ("switched", "done"):
        return "\u2705 Search improved: the new index is in use"
    if st == "waiting_space":
        return f"Better search is waiting for disk space ({s.get('need_gb', '?')} GB needed)"
    return ""


if __name__ == "__main__":
    sys.exit(main())
