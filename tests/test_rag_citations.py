"""Milestone 2 tests for Markdown runbook chunking, ChromaDB RAG, and citations."""

from __future__ import annotations

import json
from pathlib import Path
import re

import pytest

from mcp_server import db, runbooks_index, server

CITATION_RE = re.compile(r"^RB-\d{3} §\d+$")


@pytest.fixture()
def isolated_rag(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    chroma_dir = tmp_path / "chroma"
    db_file = tmp_path / "opspilot.db"
    monkeypatch.setenv("CHROMA_PERSIST_DIR", str(chroma_dir))
    monkeypatch.setenv("OPSPILOT_DB_PATH", str(db_file))
    monkeypatch.setenv("EMBEDDING_PROVIDER", "hash")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    db.init_db(db_path=db_file, seed_if_empty=True)
    return chroma_dir


def test_parse_all_six_runbooks_produces_valid_citations() -> None:
    chunks = runbooks_index.load_runbook_chunks()
    runbook_ids = {c["runbook_id"] for c in chunks}
    assert runbook_ids == {"RB-001", "RB-002", "RB-003", "RB-004", "RB-005", "RB-006"}
    assert len(chunks) == 24

    for chunk in chunks:
        assert CITATION_RE.fullmatch(chunk["citation_id"]), chunk["citation_id"]
        assert chunk["service"]
        assert chunk["source_file"].endswith(".md")
        assert len(chunk["text"]) > 40


def test_hash_embed_is_deterministic_and_normalized() -> None:
    v1 = runbooks_index.hash_embed("PostgreSQL PgBouncer PoolTimeout orders-service")
    v2 = runbooks_index.hash_embed("PostgreSQL PgBouncer PoolTimeout orders-service")
    assert v1 == v2
    assert len(v1) == runbooks_index.HASH_EMBED_DIM
    norm_sq = sum(x * x for x in v1)
    assert abs(norm_sq - 1.0) < 1e-6


def test_ensure_index_is_idempotent_and_detects_content_changes(
    isolated_rag: Path, tmp_path: Path
) -> None:
    first = runbooks_index.ensure_index(persist_dir=isolated_rag)
    assert first["reindexed"] is True
    assert first["provider"] == "hash"
    assert first["chunk_count"] == 24

    second = runbooks_index.ensure_index(persist_dir=isolated_rag)
    assert second["reindexed"] is False
    assert second["collection"] == first["collection"]

    # Copy one runbook into a temp folder, modify it, and confirm fingerprint triggers reindex
    custom_dir = tmp_path / "custom_runbooks"
    custom_dir.mkdir()
    rb_file = custom_dir / "RB-099-sample.md"
    rb_file.write_text(
        "# RB-099: Sample Runbook\nService: demo\nKeywords: alpha\n\n## §1 Check\nInitial text.\n",
        encoding="utf-8",
    )
    custom_chroma = tmp_path / "custom_chroma"
    idx1 = runbooks_index.ensure_index(runbooks_dir=custom_dir, persist_dir=custom_chroma)
    assert idx1["reindexed"] is True

    rb_file.write_text(
        "# RB-099: Sample Runbook\nService: demo\nKeywords: alpha\n\n## §1 Check\nUpdated text.\n",
        encoding="utf-8",
    )
    idx2 = runbooks_index.ensure_index(runbooks_dir=custom_dir, persist_dir=custom_chroma)
    assert idx2["reindexed"] is True


@pytest.mark.parametrize(
    ("incident_id", "expected_rb"),
    [
        ("INC-1001", "RB-001"),
        ("INC-1002", "RB-002"),
        ("INC-1003", "RB-003"),
        ("INC-1004", "RB-004"),
        ("INC-1005", "RB-005"),
        ("INC-1006", "RB-006"),
    ],
)
def test_seeded_incidents_retrieve_matching_runbook_top1(
    isolated_rag: Path, incident_id: str, expected_rb: str
) -> None:
    inc = db.get_incident(incident_id)
    assert inc is not None
    query = f"{inc['title']} {inc['service']} {inc['logs']}"
    res = runbooks_index.search_runbooks(query=query, k=3, persist_dir=isolated_rag)

    assert res["status"] == "ok"
    assert res["count"] == 3
    top = res["results"][0]
    assert top["runbook_id"] == expected_rb, (
        f"{incident_id} retrieved {top['citation_id']} instead of {expected_rb}"
    )
    assert CITATION_RE.fullmatch(top["citation_id"])
    assert 0.0 <= top["score"] <= 1.0


def test_mcp_search_runbooks_validates_and_clamps_k(isolated_rag: Path) -> None:
    empty = json.loads(server.search_runbooks("   "))
    assert empty["status"] == "error"

    overlong = json.loads(server.search_runbooks("x" * (runbooks_index.MAX_QUERY_LENGTH + 5)))
    assert overlong["status"] == "error"

    clamped = json.loads(server.search_runbooks("cert-manager dns01 route53", k=50))
    assert clamped["status"] == "ok"
    assert clamped["count"] == 10
    assert clamped["results"][0]["runbook_id"] == "RB-004"


def test_auto_provider_falls_back_to_hash_when_gemini_errors(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("EMBEDDING_PROVIDER", "auto")
    monkeypatch.setenv("GEMINI_API_KEY", "fake-key-for-test")

    def _boom(*args, **kwargs):
        raise RuntimeError("simulated network/quota error")

    monkeypatch.setattr(runbooks_index, "_gemini_embed", _boom)
    vectors, actual_provider, suffix = runbooks_index.embed_texts(["checkout 502 error"])
    assert actual_provider == "hash"
    assert suffix.startswith("hash_v1_")
    assert len(vectors) == 1
    assert len(vectors[0]) == runbooks_index.HASH_EMBED_DIM


def test_gemini_provider_requires_key_when_explicit(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("EMBEDDING_PROVIDER", "gemini")
    monkeypatch.delenv("GEMINI_API_KEY", raising=False)
    with pytest.raises(RuntimeError, match="GEMINI_API_KEY"):
        runbooks_index.resolve_embedder()
