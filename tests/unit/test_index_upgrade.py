"""
tests/unit/test_index_upgrade.py  (2026-12-30)

Better search blocks, and the background move of an existing index to them
(index_upgrade.py). Everything runs on throwaway folders with made-up text.

IU-01..06  blocks: nothing lost, all of it readable by the search model, better answers
IU-10..19  build: old index untouched, learnings / scopes / code / e-mail kept, resume,
           changes meanwhile, failure keeps the old one, disk space, damaged pointer
IU-20..25  switch: running programs follow, late writes, removing the old folder
IU-30..33  the window's side: when it starts, the separate process, the status line
"""
import json
import os
import random
import shutil
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
import index_upgrade as ix  # noqa: E402

TOPICS = {
    "gate": "The gate code for the Harbor Point marina is kept in the blue binder beside the office radio.",
    "ladder": "Every extension ladder must be inspected for cracked rungs before the crew loads the truck.",
    "invoice": "Invoices for the school district are paid forty five days after the purchase order is approved.",
    "pump": "The spare pressure pump needs synthetic oil changed after each fifty hours of running.",
    "permit": "Drainage permits in the county require a stamped survey and a silt fence drawing.",
    "vacation": "Holiday requests have to reach the payroll desk two weeks before the first day off.",
}
FILL = ("general notes about the season and the weather while people talk about lunch and traffic on the road with "
        "various small remarks that carry no particular meaning for anybody reading them later").split()


def long_text(seed, facts, words=1500):
    """Filler with each fact placed deep inside, where a 500-word block hid it."""
    r = random.Random(seed)
    out = [r.choice(FILL) for _ in range(words)]
    step = words // (len(facts) + 1)
    for n, f in enumerate(facts, 1):
        out[step * n + 150:step * n + 150] = f.split()
    return " ".join(out)


def cut_500(text):
    w = text.split()
    out = []
    for i in range(0, len(w), 450):
        out.append(" ".join(w[i:i + 500]))
        if i + 500 >= len(w):
            break
    return out


def old_file(rag, col, fp, text, **more):
    """Put a file into an index exactly the way 10.0.0 did."""
    name = os.path.basename(fp)
    chunks = more.pop("chunks", None) or cut_500(text)
    uid = more.get("email_uid")
    base = f"{fp}__email_{uid}" if uid else fp
    metas = []
    for j in range(len(chunks)):
        m = rag.build_rich_metadata(fp, name, j, len(chunks), os.path.splitext(name)[1], root_directory="C:\\d",
                                    file_modified="2026-11-02T08:00:00", scope=more.get("scope", ""),
                                    extra={k: v for k, v in more.items() if k != "scope"} or None)
        del m["chunk_format"]
        metas.append(m)
    col.add(ids=[f"{base}__chunk_{j}" for j in range(len(chunks))], metadatas=metas,
            documents=rag.prepend_source_headers(chunks, fp, name, "2026-11-02T08:00:00"))


@pytest.fixture(scope="module")
def embed(rag):
    e = rag._SentenceTransformerEmbedding(rag.EMBEDDING_MODEL, device="cpu")
    rag.use_tokenizer_of(e)
    return e


@pytest.fixture
def world(tmp_path, rag, embed, monkeypatch):
    import chromadb
    monkeypatch.setattr(rag, "_CHROMA_COLD_INIT_SETTLE_SECONDS", 0)

    class W:
        default = str(tmp_path / "rag_database")
        home = tmp_path
        emb = embed

        def open(self, p=None):
            return chromadb.PersistentClient(path=str(p or self.default))

        def docs(self, client, name="documents"):
            return client.get_or_create_collection(name=name, embedding_function=embed)

        def builder(self, **kw):
            return ix.Builder(self.default, rag, embed, log=lambda t: None, **kw)

        def build(self, **kw):
            return self.builder(**kw).run(quiet=0.01, watch=0.01)

        def seed(self):
            c = self.open()
            d = self.docs(c)
            names = list(TOPICS)
            for n in range(6):
                old_file(rag, d, f"C:\\d\\Jobs\\file{n}.docx", long_text(n, [TOPICS[names[n]]]), scope="field" if n % 2 else "shared")
            old_file(rag, d, "C:\\d\\tool.py", "", chunks=["def a():\n    return 1\n" * 40])
            old_file(rag, d, "C:\\d\\mail.mbox", long_text(50, ["Ahoy from the first letter."], 700), email_uid="u1")
            old_file(rag, d, "C:\\d\\mail.mbox", "short second letter about paint", email_uid="u2")
            c.get_or_create_collection("ai_prowler_learnings", embedding_function=embed).upsert(
                ids=["L1", "L2"], documents=["[LEARNING: Rick]\nRick prefers email", "[LEARNING: Ribs]\nSmoke them slowly"],
                metadatas=[{"title": "Rick", "updated_at": "1"}, {"title": "Ribs", "updated_at": "1"}])
            return c

        def new(self):
            return self.open(ix.active_path(self.default))

        def words(self, col, fp, **where):
            w = {"$and": [{"filepath": fp}, where]} if where else {"filepath": fp}
            g = col.get(where=w, include=["documents", "metadatas"])
            rows = sorted(zip(g["metadatas"], g["documents"]), key=lambda r: r[0]["chunk_index"])
            return rows
    return W()


# ── Blocks ───────────────────────────────────────────────────────────────────

def test_IU_01_blocks_hold_every_word_in_order(rag, embed):
    text = (ROOT / "COMPLETE_USER_GUIDE.md").read_text(encoding="utf-8")[:200000]
    words = text.split()
    spans = rag.chunk_spans(words)
    assert spans[0][0] == 0 and spans[-1][1] == len(words)
    assert all(b[0] <= a[1] and b[0] > a[0] for a, b in zip(spans, spans[1:]))
    assert rag.chunk_document(text) == [" ".join(words[a:b]) for a, b in spans]
    assert rag.chunk_document("") == [] and rag.chunk_document("one") == ["one"]


@pytest.mark.parametrize("kind", ["prose", "numbers", "spanish", "links"])
def test_IU_02_the_model_reads_all_of_a_block(rag, embed, kind):
    r = random.Random(3)
    text = {"prose": long_text(1, list(TOPICS.values())),
            "numbers": " ".join(f"Column{n}: {r.random() * 99999:.4f} | ${r.randint(1, 10**7):,}.00" for n in range(700)),
            "spanish": "El código de la puerta está en la carpeta azul junto a la radio de la oficina. " * 60,
            "links": " ".join(f"https://example.com/a/b-{n}/c_d?x={n * 7919}&y=zz{n}" for n in range(300))}[kind]
    chunks = rag.chunk_document(text)
    full = rag.prepend_source_headers(chunks, "C:\\Customers\\Harbor Point\\2026 service agreement final.docx", "2026 service agreement final.docx", "2026-01-01")
    tok = embed._model.tokenizer
    sizes = [len(tok(rag.text_for_search_model(t), truncation=False)["input_ids"]) for t in full]
    assert max(sizes) <= embed._model.max_seq_length, kind


def test_IU_03_without_the_model_blocks_still_come_out_sensibly(rag, monkeypatch):
    monkeypatch.setattr(rag, "_block_tokenizer", None)
    monkeypatch.setattr(rag, "_embedding_func_cache", None)
    chunks = rag.chunk_document(long_text(1, list(TOPICS.values())))
    assert 10 < len(chunks) < 60 and all(20 < len(c.split()) <= 180 for c in chunks[:-1])


def test_IU_04_long_source_line_is_shortened_only_for_the_model(rag):
    t = rag.prepend_source_headers(["The body\nwith | chunk 1/2 in it"], "C:\\x\\Smith_Contract\\scope-of-work.pdf", "scope-of-work.pdf", "2026-01-01")[0]
    assert t.startswith("[SOURCE: Smith_Contract/scope-of-work.pdf | chunk 1/1 | modified 2026-01-01]\n")
    assert rag.text_for_search_model(t) == "Smith Contract scope of work\nThe body\nwith | chunk 1/2 in it"
    assert rag.text_for_search_model("where is the gate code?") == "where is the gate code?"


def test_IU_05_old_saved_block_size_is_not_used(rag, tmp_path, monkeypatch):
    cfg = tmp_path / "cfg.json"
    cfg.write_text(json.dumps({"chunk_size": 500, "chunk_overlap": 50}), encoding="utf-8")
    monkeypatch.setattr(rag, "CONFIG_FILE", cfg)
    before = len(rag.chunk_document(long_text(1, [])))
    rag.load_config()
    assert len(rag.chunk_document(long_text(1, []))) == before and rag.CHUNK_SIZE != 500


def test_IU_06_new_files_are_stamped_and_found(rag, isolated_env, tmp_path):
    f = tmp_path / "samples" / "notes.txt"
    f.write_text(long_text(9, list(TOPICS.values())), encoding="utf-8")
    rag.index_file_list([str(f)])
    client, emb = rag.get_chroma_client()
    col = client.get_collection("documents", embedding_function=emb)
    assert {m["chunk_format"] for m in col.get()["metadatas"]} == {rag.CHUNK_FORMAT}
    for t in TOPICS.values():
        got = col.query(query_texts=[" ".join(t.split()[:9])], n_results=3)["documents"][0]
        assert any(t in d or t.split()[-1] in d for d in got)


# ── Building ─────────────────────────────────────────────────────────────────

def test_IU_10_whole_build(world, rag):
    c = world.seed()
    before = world.docs(c).get(include=["documents", "metadatas"])
    assert world.build() == "switched"
    assert Path(ix.active_path(world.default)).name == "rag_database_v2"
    assert world.docs(c).get(include=["documents", "metadatas"]) == before      # the old one is as it was
    d = world.docs(world.new())
    for n in range(6):
        fp = f"C:\\d\\Jobs\\file{n}.docx"
        rows = world.words(d, fp)
        assert [m["chunk_index"] for m, _t in rows] == list(range(len(rows))) and {m["total_chunks"] for m, _t in rows} == {len(rows)}
        assert {m["scope"] for m, _t in rows} == {"field" if n % 2 else "shared"}            # who may see it
        assert {m["file_modified"] for m, _t in rows} == {"2026-11-02T08:00:00"} and {m["chunk_format"] for m, _t in rows} == {2}
        want = long_text(n, [TOPICS[list(TOPICS)[n]]])
        assert [t.split("\n", 1)[1] for _m, t in rows] == rag.chunk_document(want)          # the same as reading the file again
        assert rows[1][1].startswith(f"[SOURCE: Jobs/file{n}.docx | chunk 2/{len(rows)} | modified 2026-11-02]\n") and rows[1][0]["chunk_header"] in rows[1][1]
    assert [t for _m, t in world.words(d, "C:\\d\\tool.py")] == [t for m, t in zip(before["metadatas"], before["documents"]) if m["extension"] == ".py"]
    assert len(world.words(d, "C:\\d\\mail.mbox", email_uid="u1")) > 3 and len(world.words(d, "C:\\d\\mail.mbox", email_uid="u2")) == 1
    learn = world.new().get_collection("ai_prowler_learnings", embedding_function=world.emb).get(include=["documents", "metadatas"])
    assert sorted(learn["ids"]) == ["L1", "L2"] and "Rick prefers email" in " ".join(learn["documents"]) and learn["metadatas"][0]["updated_at"] == "1"


def test_IU_11_deep_facts_are_found_better(world, rag):
    """Facts at word 750: 300 words into their 500-word block, past what the model read."""
    c = world.open()
    d = world.docs(c)
    for n, t in enumerate(TOPICS.values()):
        w = long_text(n, []).split()
        w[750:750] = t.split()
        old_file(rag, d, f"C:\\d\\Jobs\\file{n}.docx", " ".join(w))

    def found(col):
        out = 0
        for t in TOPICS.values():
            q = " ".join(w for w in t.split() if len(w) > 4)
            out += any(t in x for x in col.query(query_texts=[q], n_results=3)["documents"][0])
        return out
    old = found(d)
    world.build()
    new = found(world.docs(world.new()))
    assert new >= 5 and new > old, (old, new)


def test_IU_12_interrupted_and_carried_on(world, monkeypatch):
    world.seed()
    calls = {"n": 0}

    def stop():
        calls["n"] += 1
        return calls["n"] > 9
    with pytest.raises(ix.Stop):
        world.build(stop=stop)
    assert Path(ix.active_path(world.default)).name == "rag_database"            # nothing switched
    b = world.builder()
    done_before = []
    real = ix.Builder._copy
    monkeypatch.setattr(ix.Builder, "_copy", lambda self, k, e, live: (done_before.append(k), real(self, k, e, live))[1])
    lines = len((world.home / "rag_database_v2" / ix.PROGRESS).read_text().splitlines())
    with open(world.home / "rag_database_v2" / ix.PROGRESS, "a") as fh:
        fh.write('{"key": "half a li')                                         # killed while writing
    assert lines > 0 and b.run(quiet=0.01, watch=0.01) == "switched"
    assert len(done_before) == 11 - lines                                       # 9 file entries + 2 learnings, none twice


def test_IU_13_changes_while_building(world, rag, monkeypatch):
    c = world.seed()
    d = world.docs(c)
    hit = {"n": 0}

    def busy(self, seconds):
        hit["n"] += 1
        if hit["n"] == 1:                                                        # a file edited, one added, one deleted, a learning added
            d.delete(where={"filepath": "C:\\d\\Jobs\\file0.docx"})
            old_file(rag, d, "C:\\d\\Jobs\\file0.docx", "Completely rewritten: the kayak rack moved to bay seven.")
            old_file(rag, d, "C:\\d\\Jobs\\added.docx", "A brand new file about beekeeping.")
            d.delete(where={"filepath": "C:\\d\\Jobs\\file1.docx"})
            c.get_collection("ai_prowler_learnings", embedding_function=world.emb).upsert(ids=["L3"], documents=["[LEARNING: Tea]"], metadatas=[{"title": "Tea"}])
    monkeypatch.setattr(ix.Builder, "_wait", busy)
    assert world.build() == "switched" and hit["n"] >= 2
    n = world.docs(world.new())
    assert "kayak rack" in world.words(n, "C:\\d\\Jobs\\file0.docx")[0][1] and len(world.words(n, "C:\\d\\Jobs\\file0.docx")) == 1
    assert "beekeeping" in world.words(n, "C:\\d\\Jobs\\added.docx")[0][1] and world.words(n, "C:\\d\\Jobs\\file1.docx") == []
    assert world.new().get_collection("ai_prowler_learnings", embedding_function=world.emb).count() == 3


def test_IU_14_a_failed_check_keeps_the_old_index(world, monkeypatch):
    world.seed()
    real = ix.Builder.catch_up

    def lose_one(self, **kw):
        n = real(self, **kw)
        if n == 0:
            col = self.new.get_collection("documents", embedding_function=self.embed)
            col.delete(ids=col.get(limit=1)["ids"])
        return n
    monkeypatch.setattr(ix.Builder, "catch_up", lose_one)
    with pytest.raises(RuntimeError, match="check failed"):
        world.build()
    assert Path(ix.active_path(world.default)).name == "rag_database" and ix.read_pointer(world.default) == {}


def test_IU_15_nothing_to_do(world, rag):
    assert world.build() == "empty"                                            # fresh install
    d = world.docs(world.open())
    m = rag.build_rich_metadata("C:\\d\\a.txt", "a.txt", 0, 1, ".txt")
    d.add(ids=["C:\\d\\a.txt__chunk_0"], documents=["new style"], metadatas=[m])
    assert world.build() == "current" and not (world.home / "rag_database_v2").exists()
    assert ix.wanted(world.default) == "" and world.build() == "current"


def test_IU_16_not_enough_disk_space(world, monkeypatch):
    world.seed()
    monkeypatch.setattr(ix.shutil, "disk_usage", lambda p: type("U", (), {"free": 10 ** 8})())
    assert world.build() == "no_space" and not (world.home / "rag_database_v2").exists()
    assert "waiting for disk space" in ix.status_text(world.default)


def test_IU_17_odd_files_are_copied_as_they_are(rag):
    fp = "C:\\d\\broken.docx"
    ids = [f"{fp}__chunk_{j}" for j in (0, 2)]                                # block 1 is missing
    metas = [{"filepath": fp, "filename": "broken.docx", "chunk_index": j, "total_chunks": 3, "extension": ".docx"} for j in (0, 2)]
    a, b, c = ix.convert(ids, ["one " * 500, "three " * 90], metas, rag)
    assert a == ids and b == ["one " * 500, "three " * 90] and [m["chunk_format"] for m in c] == [1, 1]
    assert "chunk_format" not in metas[0]                                      # the caller's rows are untouched


def test_IU_18_words_come_back_exactly(rag):
    r = random.Random(5)
    for n in (1, 49, 499, 500, 501, 950, 951, 3333):
        w = [r.choice(["a", "the", "pump", "x9", "$4.00"]) for _ in range(n)]
        assert ix.rebuild_words(cut_500(" ".join(w))) == w, n
    row = "Total: 0 | " * 900                                                 # the same words over and over
    assert ix.rebuild_words(cut_500(row)) == row.split()


def test_IU_19_a_lost_or_damaged_pointer_never_gives_an_empty_index(world):
    world.seed()
    world.build()
    p = world.home / ix.POINTER
    for bad in ("", "{not json", '{"folder": "../elsewhere"}', '{"folder": "rag_database_gone"}', "[]"):
        p.write_text(bad, encoding="utf-8")
        assert Path(ix.active_path(world.default)).name == "rag_database_v2", bad
    p.unlink()
    assert Path(ix.active_path(world.default)).name == "rag_database_v2"
    assert world.build() == "current" and ix.read_pointer(world.default)["previous"] == "rag_database"   # the old one still gets cleaned up


# ── Switching ────────────────────────────────────────────────────────────────

@pytest.fixture
def program(world, rag, monkeypatch):
    """rag_preprocessor as a running program that has the index open."""
    rag.invalidate_chroma_cache()
    for k, v in {"DEFAULT_CHROMA_DB_PATH": world.default, "CHROMA_DB_PATH": world.default, "_followed_db_path": world.default,
                 "_index_pointer_seen": None, "_retired_chroma_clients": [], "_chroma_integrity_check_done": True,
                 "_embedding_func_cache": world.emb, "_chroma_client_cache": world.open()}.items():
        monkeypatch.setattr(rag, k, v)
    return rag


def test_IU_20_a_running_program_follows_the_switch(world, program):
    world.seed()
    client, _e = program.get_chroma_client()
    old_n = world.docs(client).count()
    running = world.docs(client)
    world.build()
    c2, e2 = program.get_chroma_client()
    assert c2 is not client and e2 is world.emb                                # new index, model not loaded again
    assert program.CHROMA_DB_PATH.endswith("rag_database_v2") and world.docs(c2).count() > old_n
    assert running.count() == old_n                                            # a search in progress is not cut off
    assert program.get_chroma_client()[0] is c2


def test_IU_21_a_folder_chosen_by_hand_is_left_alone(world, program, monkeypatch, tmp_path):
    world.seed()
    world.build()
    monkeypatch.setattr(program, "CHROMA_DB_PATH", str(tmp_path / "mine"))
    first = program.get_chroma_client()[0]
    assert program.CHROMA_DB_PATH == str(tmp_path / "mine") and program.get_chroma_client()[0] is first


def test_IU_22_late_writes_reach_the_new_index_and_newer_ones_win(world, rag):
    c = world.seed()
    world.build()
    new = world.docs(world.new())
    d = world.docs(c)
    old_file(rag, d, "C:\\d\\Jobs\\late.docx", "Written by a job that still had the old index open: ostrich feathers.")
    fp3, fp4 = "C:\\d\\Jobs\\file3.docx", "C:\\d\\Jobs\\file4.docx"
    d.delete(where={"filepath": fp3})                                          # removed through the old index
    new.delete(where={"filepath": fp4})                                        # and in the new one: saved again there afterwards
    m = rag.build_rich_metadata(fp4, "file4.docx", 0, 1, ".docx")
    new.add(ids=[fp4 + "__chunk_0"], documents=["the newest text"], metadatas=[m])
    assert world.builder().finish() == "reconciled"
    assert "ostrich" in world.words(new, "C:\\d\\Jobs\\late.docx")[0][1] and world.words(new, fp3) == []
    assert [t for _m, t in world.words(new, fp4)] == ["the newest text"]


def test_IU_23_deleted_in_the_new_index_stays_deleted(world, rag):
    c = world.seed()
    world.build()
    fp = "C:\\d\\Jobs\\file5.docx"
    world.docs(world.new()).delete(where={"filepath": fp})
    assert world.builder().finish() == "reconciled" and world.words(world.docs(world.new()), fp) == []
    assert world.words(world.docs(c), fp)                                      # still in the old one, not brought back


def test_IU_24_old_folder_goes_only_when_it_is_safe(world, monkeypatch):
    world.seed()
    assert not ix.remove_old(world.default)                                    # nothing switched yet
    world.build()
    assert not ix.remove_old(world.default) and (world.home / "rag_database").exists()   # last changes not picked up yet
    world.builder().finish()
    ready = world.home / "rag_database_v2" / ix.READY
    keep = ready.read_text()
    ready.unlink()
    assert not ix.remove_old(world.default)                                    # the new one is not known to be complete
    ready.write_text(keep)

    def in_use(a, b):
        raise PermissionError("in use")
    with monkeypatch.context() as mp:
        mp.setattr(ix.os, "rename", in_use)
        assert not ix.remove_old(world.default)                                # another program has it open: next time
    assert (world.home / "rag_database" / ix.SQLITE).exists() and ix.wanted(world.default) == "finish"


# ── The separate process and the window ──────────────────────────────────────

def _run(world, what, **env):
    e = dict(os.environ, HF_HUB_OFFLINE="1", TRANSFORMERS_OFFLINE="1", AIPROWLER_TEST_STATE_DIR=str(world.home / "state"), **env)
    return subprocess.run([sys.executable, str(ROOT / "index_upgrade.py"), what, "--index", world.default, "--parent", str(os.getpid()),
                           "--quiet", "0.2", "--watch", "0.2", "--pace", "0"], env=e, capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=240)


def test_IU_30_real_process_from_start_to_removed(world, rag, embed, tmp_path):
    """The whole life of an update, with the old index written by another process so nothing here holds it open."""
    code = ("import sys, chromadb; sys.path[:0] = [%r, %r]\n"
            "import rag_preprocessor as rag, test_index_upgrade as t\n"
            "e = rag._SentenceTransformerEmbedding(rag.EMBEDDING_MODEL, device='cpu')\n"
            "d = chromadb.PersistentClient(path=%r).get_or_create_collection('documents', embedding_function=e)\n"
            "[t.old_file(rag, d, 'C:/d/Jobs/file%%d.docx' %% n, t.long_text(n, [f])) for n, f in enumerate(t.TOPICS.values())]\n"
            % (str(ROOT), str(ROOT / "tests" / "unit"), world.default))
    r = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=240,
                       env=dict(os.environ, HF_HUB_OFFLINE="1", AIPROWLER_TEST_STATE_DIR=str(tmp_path / "state"), PYTHONIOENCODING="utf-8"))
    assert r.returncode == 0, r.stderr[-1500:]
    assert ix.wanted(world.default) == "build"
    r = _run(world, "build")
    assert "switched to rag_database_v2" in r.stdout, r.stdout[-1500:] + r.stderr[-1500:]
    assert ix.wanted(world.default) == "finish"
    r = _run(world, "finish")
    assert "reconciled" in r.stdout, r.stdout[-1500:] + r.stderr[-1500:]
    assert ix.remove_old(world.default) and not (world.home / "rag_database").exists() and not (world.home / "rag_database_old_remove").exists()
    assert ix.wanted(world.default) == "" and ix.read_pointer(world.default) == {"folder": "rag_database_v2", "format": 2, "switched_at": ix.read_pointer(world.default)["switched_at"]}
    d = world.docs(world.new())
    q = d.query(query_texts=["where is the marina gate code kept"], n_results=1)
    assert q["metadatas"][0][0]["filename"] == "file0.docx" and "blue binder" in q["documents"][0][0]


def test_IU_31_one_builder_at_a_time(world):
    a, b = ix._Lock(world.default), ix._Lock(world.default)
    assert a.take() and not b.take()
    a.release()
    assert b.take()
    b.release()


def test_IU_32_failures_do_not_repeat_all_day(world):
    world.seed()
    ix._set_status(world.default, failures=3, failed_at=time.time())
    assert ix.wanted(world.default) == ""
    ix._set_status(world.default, failures=3, failed_at=time.time() - 90000)
    assert ix.wanted(world.default) == "build"


def test_IU_33_the_window_starts_it_quietly(world, monkeypatch, tmp_path):
    world.seed()
    monkeypatch.setenv("AIPROWLER_TEST_STATE_DIR", "x")
    assert ix.start_in_background(world.default) is None                       # never by itself in a test run
    monkeypatch.setattr(ix.Path, "home", classmethod(lambda cls: tmp_path))
    seen, started = [], []

    class P:
        n = 0

        def poll(self):
            P.n += 1
            ix._set_status(world.default, state="building", done=P.n, total=4)
            return 0 if P.n > 3 else None

    def spawn(what, path, log):
        started.append((what, path))
        return P()
    ix.start_in_background(world.default, delay=0, on_text=seen.append, spawn=spawn).join(20)
    assert started == [("build", world.default)] and "Improving search in the background: 25% (you can keep working)" in seen


def test_IU_34_it_ships_and_the_window_calls_it():
    for f in ("update_install.bat", "update_install_server.bat", "AI-Prowler-Setup.iss", "scripts/release.py"):
        assert "index_upgrade.py" in (ROOT / f).read_text(encoding="utf-8", errors="replace"), f
    assert "_ixu.start_in_background(" in (ROOT / "rag_gui.py").read_text(encoding="utf-8")
