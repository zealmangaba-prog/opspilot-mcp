"""Low-RAM ChromaDB runbook index with inline section citations ([RB-XXX §N])."""

from __future__ import annotations

import hashlib
import logging
import math
import os
from pathlib import Path
import re
from typing import Any

import chromadb
from chromadb.config import Settings

logger = logging.getLogger(__name__)

PROJECT_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_RUNBOOKS_DIR = PROJECT_ROOT / "data" / "runbooks"
DEFAULT_CHROMA_DIR = PROJECT_ROOT / "data" / "chroma"

HASH_EMBED_DIM = 384
MAX_QUERY_LENGTH = 2_000

_STOPWORDS = frozenset(
    {
        "a", "an", "and", "are", "as", "at", "be", "before", "after", "but",
        "by", "can", "for", "from", "has", "have", "in", "into", "is", "it",
        "not", "of", "on", "or", "over", "that", "the", "this", "to", "under",
        "was", "were", "when", "with", "you", "your",
    }
)
_HEADER_RE = re.compile(r"^#\s+(RB-\d+)\s*:\s*(.+)$", re.MULTILINE)
_SECTION_RE = re.compile(r"^##\s+(§\d+)\s+(.+)$", re.MULTILINE)
_TOKEN_RE = re.compile(r"[a-z0-9_]+")
_NON_ALNUM_RE = re.compile(r"[^a-z0-9]+")


def get_runbooks_dir(runbooks_dir: str | Path | None = None) -> Path:
    if runbooks_dir is not None:
        return Path(runbooks_dir)
    return Path(os.getenv("OPSPILOT_RUNBOOKS_DIR", str(DEFAULT_RUNBOOKS_DIR)))


def get_chroma_dir(persist_dir: str | Path | None = None) -> Path:
    if persist_dir is not None:
        return Path(persist_dir)
    return Path(os.getenv("CHROMA_PERSIST_DIR", str(DEFAULT_CHROMA_DIR)))


def _light_stem(token: str) -> str:
    if len(token) > 5 and token.endswith("ies"):
        return token[:-3] + "y"
    if len(token) > 5 and token.endswith("ing"):
        return token[:-3]
    if len(token) > 4 and token.endswith("ed"):
        return token[:-2]
    if len(token) > 4 and token.endswith("es"):
        return token[:-2]
    if len(token) > 4 and token.endswith("s"):
        return token[:-1]
    return token


def hash_embed(text: str, dim: int = HASH_EMBED_DIM) -> list[float]:
    """Deterministic, zero-ML signed feature-hashing embedding (L2-normalized)."""
    vec = [0.0] * dim
    raw_tokens = _TOKEN_RE.findall((text or "").lower())
    filtered = [t for t in raw_tokens if t not in _STOPWORDS and len(t) > 1]
    if not filtered:
        return vec

    def _add(feature: str, weight: float) -> None:
        digest = hashlib.blake2b(feature.encode("utf-8"), digest_size=8).digest()
        h = int.from_bytes(digest, byteorder="big", signed=False)
        idx = h % dim
        sign = 1.0 if ((h >> 63) & 1) == 0 else -1.0
        vec[idx] += sign * weight

    for tok in filtered:
        _add(f"u:{tok}", 1.0)
        stem = _light_stem(tok)
        if stem != tok:
            _add(f"s:{stem}", 0.7)

    for i in range(len(filtered) - 1):
        _add(f"b:{filtered[i]}_{filtered[i + 1]}", 0.5)

    norm = math.sqrt(sum(v * v for v in vec))
    if norm > 0.0:
        vec = [v / norm for v in vec]
    return vec


def _gemini_embed(texts: list[str], model: str, api_key: str) -> list[list[float]]:
    from google import genai

    client = genai.Client(api_key=api_key)
    response = client.models.embed_content(model=model, contents=texts)
    embeddings = getattr(response, "embeddings", None) or []
    vectors = [list(item.values) for item in embeddings]
    if len(vectors) != len(texts):
        raise RuntimeError(
            f"Expected {len(texts)} Gemini embeddings from {model!r}, got {len(vectors)}."
        )
    return vectors


def resolve_embedder(provider_override: str | None = None) -> tuple[str, str]:
    """Return (provider_name, collection_suffix) based on env configuration."""
    requested = (provider_override or os.getenv("EMBEDDING_PROVIDER", "auto")).strip().lower()
    api_key = os.getenv("GEMINI_API_KEY", "").strip()
    embed_model = os.getenv("GEMINI_EMBED_MODEL", "text-embedding-004").strip()

    if requested in {"hash", "local", "fallback"}:
        return "hash", f"hash_v1_{HASH_EMBED_DIM}"

    if requested == "gemini":
        if not api_key:
            raise RuntimeError("EMBEDDING_PROVIDER=gemini requires GEMINI_API_KEY to be set.")
        slug = _NON_ALNUM_RE.sub("_", embed_model.lower()).strip("_") or "gemini"
        return "gemini", f"gemini_{slug}"

    if requested == "auto":
        if api_key:
            slug = _NON_ALNUM_RE.sub("_", embed_model.lower()).strip("_") or "gemini"
            return "gemini", f"gemini_{slug}"
        return "hash", f"hash_v1_{HASH_EMBED_DIM}"

    raise ValueError(
        f"Unsupported EMBEDDING_PROVIDER {requested!r}. Use 'auto', 'gemini', or 'hash'."
    )


def embed_texts(
    texts: list[str],
    provider_override: str | None = None,
) -> tuple[list[list[float]], str, str]:
    """Embed texts using Gemini or deterministic hash fallback.

    Returns (vectors, actual_provider, collection_suffix).
    """
    requested = (provider_override or os.getenv("EMBEDDING_PROVIDER", "auto")).strip().lower()
    provider, suffix = resolve_embedder(provider_override=provider_override)
    if provider == "gemini":
        api_key = os.getenv("GEMINI_API_KEY", "").strip()
        embed_model = os.getenv("GEMINI_EMBED_MODEL", "text-embedding-004").strip()
        try:
            vectors = _gemini_embed(texts, model=embed_model, api_key=api_key)
            return vectors, "gemini", suffix
        except Exception as exc:
            if requested == "gemini":
                raise
            logger.warning(
                "Gemini embeddings failed (%s); falling back to local hash embedder.",
                exc,
            )
            return [hash_embed(t) for t in texts], "hash", f"hash_v1_{HASH_EMBED_DIM}"

    return [hash_embed(t) for t in texts], "hash", suffix


def parse_runbook_markdown(path: Path) -> list[dict[str, str]]:
    """Split a Markdown runbook into section-level chunks with [RB-XXX §N] citation IDs."""
    raw = path.read_text(encoding="utf-8")
    header_match = _HEADER_RE.search(raw)
    if header_match is None:
        raise ValueError(f"Runbook {path.name} is missing '# RB-XXX: Title' header.")

    runbook_id = header_match.group(1).strip()
    title = header_match.group(2).strip()

    first_section = _SECTION_RE.search(raw)
    preamble = raw[header_match.end(): first_section.start() if first_section else len(raw)]
    service = ""
    keywords = ""
    for line in preamble.splitlines():
        stripped = line.strip()
        if stripped.lower().startswith("service:"):
            service = stripped.split(":", 1)[1].strip().lower()
        elif stripped.lower().startswith("keywords:"):
            keywords = stripped.split(":", 1)[1].strip()

    matches = list(_SECTION_RE.finditer(raw))
    if not matches:
        raise ValueError(f"Runbook {path.name} must contain at least one '## §N Heading' section.")

    chunks: list[dict[str, str]] = []
    for idx, match in enumerate(matches):
        section = match.group(1).strip()
        section_title = match.group(2).strip()
        body_start = match.end()
        body_end = matches[idx + 1].start() if idx + 1 < len(matches) else len(raw)
        body = raw[body_start:body_end].strip()
        if not body:
            continue

        citation_id = f"{runbook_id} {section}"
        sec_num = section.lstrip("§")
        embed_text = (
            f"{runbook_id} {title}\n"
            f"Service: {service}\n"
            f"Keywords: {keywords}\n"
            f"Section {section} {section_title}\n"
            f"{body}"
        )
        chunks.append(
            {
                "id": f"{runbook_id}::s{sec_num}",
                "citation_id": citation_id,
                "runbook_id": runbook_id,
                "section": section,
                "title": title,
                "section_title": section_title,
                "service": service,
                "keywords": keywords,
                "source_file": path.name,
                "text": body,
                "embed_text": embed_text,
            }
        )
    return chunks


def load_runbook_chunks(runbooks_dir: str | Path | None = None) -> list[dict[str, str]]:
    folder = get_runbooks_dir(runbooks_dir)
    if not folder.exists():
        raise FileNotFoundError(f"Runbooks directory not found: {folder}")
    chunks: list[dict[str, str]] = []
    for md_path in sorted(folder.glob("*.md")):
        chunks.extend(parse_runbook_markdown(md_path))
    if not chunks:
        raise ValueError(f"No Markdown runbook sections found in {folder}")
    return chunks


def _chunks_fingerprint(chunks: list[dict[str, str]]) -> str:
    h = hashlib.sha256()
    for c in chunks:
        h.update(c["id"].encode("utf-8"))
        h.update(b"\x00")
        h.update(c["embed_text"].encode("utf-8"))
        h.update(b"\x01")
    return h.hexdigest()


def _get_client(persist_dir: Path) -> chromadb.ClientAPI:
    persist_dir.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(
        path=str(persist_dir),
        settings=Settings(anonymized_telemetry=False),
    )


def ensure_index(
    runbooks_dir: str | Path | None = None,
    persist_dir: str | Path | None = None,
    provider_override: str | None = None,
    force_reindex: bool = False,
) -> dict[str, Any]:
    """Ensure the ChromaDB collection is populated and matches current runbook files."""
    chunks = load_runbook_chunks(runbooks_dir=runbooks_dir)
    fingerprint = _chunks_fingerprint(chunks)
    chroma_path = get_chroma_dir(persist_dir)
    client = _get_client(chroma_path)

    preferred_provider, preferred_suffix = resolve_embedder(provider_override=provider_override)
    preferred_name = f"opspilot_runbooks_{preferred_suffix}"

    if not force_reindex:
        try:
            existing = client.get_collection(name=preferred_name)
            meta = existing.metadata or {}
            if meta.get("fingerprint") == fingerprint and existing.count() == len(chunks):
                return {
                    "collection": preferred_name,
                    "provider": preferred_provider,
                    "chunk_count": len(chunks),
                    "reindexed": False,
                    "persist_dir": str(chroma_path),
                }
        except Exception:
            pass

    vectors, actual_provider, actual_suffix = embed_texts(
        [c["embed_text"] for c in chunks],
        provider_override=provider_override,
    )
    collection_name = f"opspilot_runbooks_{actual_suffix}"

    try:
        client.delete_collection(name=collection_name)
    except Exception:
        pass

    collection = client.create_collection(
        name=collection_name,
        metadata={
            "hnsw:space": "cosine",
            "fingerprint": fingerprint,
            "provider": actual_provider,
        },
    )
    collection.upsert(
        ids=[c["id"] for c in chunks],
        documents=[c["text"] for c in chunks],
        metadatas=[
            {
                "citation_id": c["citation_id"],
                "runbook_id": c["runbook_id"],
                "section": c["section"],
                "title": c["title"],
                "section_title": c["section_title"],
                "service": c["service"],
                "source_file": c["source_file"],
            }
            for c in chunks
        ],
        embeddings=vectors,
    )
    return {
        "collection": collection_name,
        "provider": actual_provider,
        "chunk_count": len(chunks),
        "reindexed": True,
        "persist_dir": str(chroma_path),
    }


def search_runbooks(
    query: str,
    k: int = 3,
    runbooks_dir: str | Path | None = None,
    persist_dir: str | Path | None = None,
    provider_override: str | None = None,
) -> dict[str, Any]:
    """Query indexed ops runbooks and return ranked snippets with citation IDs."""
    clean_query = (query or "").strip()
    if not clean_query:
        raise ValueError("query must not be empty.")
    if len(clean_query) > MAX_QUERY_LENGTH:
        raise ValueError(f"query must be at most {MAX_QUERY_LENGTH} characters.")
    safe_k = max(1, min(int(k), 10))

    info = ensure_index(
        runbooks_dir=runbooks_dir,
        persist_dir=persist_dir,
        provider_override=provider_override,
    )
    # Match query embedding provider to the collection that was actually indexed
    q_vectors, _, _ = embed_texts([clean_query], provider_override=info["provider"])

    client = _get_client(Path(info["persist_dir"]))
    collection = client.get_collection(name=info["collection"])
    n_results = min(safe_k, max(1, collection.count()))

    res = collection.query(
        query_embeddings=q_vectors,
        n_results=n_results,
        include=["documents", "metadatas", "distances"],
    )

    docs = (res.get("documents") or [[]])[0]
    metas = (res.get("metadatas") or [[]])[0]
    dists = (res.get("distances") or [[]])[0]

    results: list[dict[str, Any]] = []
    for doc, meta, dist in zip(docs, metas, dists):
        similarity = round(max(0.0, 1.0 - float(dist)), 4)
        results.append(
            {
                "citation_id": meta["citation_id"],
                "runbook_id": meta["runbook_id"],
                "section": meta["section"],
                "title": meta["title"],
                "section_title": meta["section_title"],
                "service": meta["service"],
                "source_file": meta["source_file"],
                "score": similarity,
                "snippet": doc,
            }
        )

    return {
        "status": "ok",
        "query": clean_query,
        "k": safe_k,
        "provider": info["provider"],
        "count": len(results),
        "results": results,
    }


def format_citation_tag(citation_id: str) -> str:
    return f"[{citation_id}]"
