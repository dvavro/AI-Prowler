"""2026-12-20: a chunk removed by another process (the desktop GUI's Remove
Selected) can still come back from the server's in-memory vector index with
metadata/document None. search_documents crashed on it ("'NoneType' object
has no attribute 'get'") and Lexi said she couldn't search the knowledge
base. Such hits are now skipped."""
import ai_prowler_mcp as m


def _res(metas, docs):
    return {"ids": [[f"id{i}" for i in range(len(docs))]],
            "documents": [docs], "metadatas": [metas],
            "distances": [[0.1] * len(docs)]}


def test_removed_chunk_hits_are_skipped():
    res = _res([{"filename": "a.md"}, None, {"filename": "c.md"}],
               ["text a", None, "text c"])
    assert [m._ghost_hit(res, i) for i in range(3)] == [False, True, False]


def test_document_none_or_metadata_none_each_counts():
    res = _res([None, {"filename": "b.md"}], ["text a", None])
    assert m._ghost_hit(res, 0) and m._ghost_hit(res, 1)


def test_out_of_range_is_a_ghost_not_a_crash():
    assert m._ghost_hit(_res([], []), 0) is True
