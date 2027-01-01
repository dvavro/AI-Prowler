"""
tests/mcp_tests/test_search_block_sizes.py  (2026-12-30)

Blocks are shorter now, so a file has more of them. The search tools send more
blocks per answer, and "read more of this file" finds a file wherever it sits in
the index (it used to look at the first 5,000 blocks only).
"""
import inspect

import pytest


@pytest.fixture
def col(mcp_env):
    client, emb = mcp_env.rag.get_chroma_client()
    return client.get_or_create_collection(mcp_env.rag.COLLECTION_NAME, embedding_function=emb)


def _add(rag, col, fp, texts, scope=""):
    name = fp.rsplit("\\", 1)[-1]
    col.add(ids=[f"{fp}__chunk_{j}" for j in range(len(texts))], documents=texts, embeddings=[[0.01 * (j + 1)] * 384 for j in range(len(texts))],
            metadatas=[rag.build_rich_metadata(fp, name, j, len(texts), ".txt", scope=scope) for j in range(len(texts))])


def test_defaults_match_the_shorter_blocks(mcp_env):
    d = lambda f, p: inspect.signature(getattr(mcp_env.mcp, f)).parameters[p].default
    assert d("search_documents", "n_results") == d("search_within_directory", "n_results") == 16
    assert d("multi_query_search", "n_results_each") == 10 and d("expand_search_result", "window") == 4 and d("read_document", "max_chunks") == 40


def test_a_file_past_the_first_5000_blocks_is_found(mcp_env, col):
    rag, m = mcp_env.rag, mcp_env.mcp
    _add(rag, col, "C:\\d\\huge.txt", [f"filler {n}" for n in range(5200)])
    _add(rag, col, "C:\\d\\Smith report.txt", [f"part {n} of the report" for n in range(12)])
    out = m.expand_search_result("Smith report.txt", 6, window=1)
    assert "part 5 of the report" in out and "part 7 of the report" in out and "part 8 of" not in out
    assert "part 0 of the report" in m.expand_search_result("smith", 0)          # part of the name, any case
    out = m.read_document("Smith report.txt")
    assert "part 0 of" in out and "part 11 of" in out and "continues" not in out
    assert "No document matching" in m.read_document("nothing like this")
    assert "Smith report.txt" in m.list_indexed_documents()


def test_an_exact_name_does_not_mix_in_similar_files(mcp_env, col):
    _add(mcp_env.rag, col, "C:\\d\\a.txt", ["only this one"])
    _add(mcp_env.rag, col, "C:\\d\\data.txt", ["not this one"])
    out = mcp_env.mcp.read_document("a.txt")
    assert "only this one" in out and "not this one" not in out


def test_reading_more_respects_who_may_see_it(mcp_env, col):
    rag, m = mcp_env.rag, mcp_env.mcp
    _add(rag, col, "C:\\d\\prices.txt", ["sales secret"], scope="sales")
    _add(rag, col, "C:\\d\\gate.txt", ["field note"], scope="field")
    only = {"scope": {"$in": ["field", "shared"]}}
    assert m._chunks_by_name(col, "prices.txt", only) == [] and m._chunks_by_name(col, "pric", only) == []
    assert [t for t, _m in m._chunks_by_name(col, "gat", only)] == ["field note"]
