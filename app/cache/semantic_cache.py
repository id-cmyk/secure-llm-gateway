"""Semantic cache: reuse an answer when a very similar question was already answered
for someone with EXACTLY the same permissions.

Safety rules (each one is tested):
  * The cache key includes the permission set (which folders, whether private values may
    be shown), the models, the prompt and the search settings. A different key = no sharing.
  * Only requests with NO private data anywhere are cached (so no <EMAIL_1>-style
    placeholders, which only make sense inside one request).
  * Suspicious requests, blocked or quarantined content, warnings and "not found"
    answers are never stored.
  * Entries expire (TTL) and are wiped whenever the documents are re-ingested.
  * Distance alone is not trusted: opposite questions ("open" / "close", "travelling" /
    "not travelling", different numbers) can sit very close together, so a second check
    compares what the questions say (see contrast.py).
  * If the cache itself fails, the request carries on without it.
"""
import hashlib
import json
import time
import uuid
from dataclasses import dataclass, field

import chromadb

from app import config
from app.cache.contrast import questions_conflict

COLLECTION = "semantic_cache"


def _collection(client=None):
    client = client or chromadb.PersistentClient(path=config.CHROMA_PATH)
    return client.get_or_create_collection(
        COLLECTION, embedding_function=None, metadata={"hnsw:space": "cosine"}
    )


def scope_key(levels: list[str], see_source_pii: bool, route: str = "ask") -> str:
    """Two requests share cached answers only if this value is identical."""
    from app.llm.client import RAG_SYSTEM_PROMPT
    parts = {
        "route": route,
        "levels": sorted(levels),
        "see_source_pii": bool(see_source_pii),
        "embed_model": config.EMBED_MODEL,
        "models": {t: [m["base_url"], m["model"]] for t, m in config.MODELS.items()},
        "prompt": hashlib.sha1(RAG_SYSTEM_PROMPT.encode()).hexdigest(),
        "search": [config.CHUNK_SIZE, config.TOP_K, config.MAX_DISTANCE],
    }
    return hashlib.sha256(json.dumps(parts, sort_keys=True).encode()).hexdigest()[:32]


@dataclass
class Hit:
    payload: dict
    distance: float
    question: str = ""


@dataclass
class Lookup:
    hit: Hit | None
    nearest: float | None                      # distance to the closest stored question (for tuning)
    rejected: list[str] = field(default_factory=list)   # why close neighbours were refused


def lookup(vector: list[float], scope: str, question: str | None = None) -> Lookup:
    """Find a reusable answer. If `question` is given, a close neighbour is refused when the
    two questions disagree about numbers, negation, opposite words or audience."""
    col = _collection()
    count = col.count()
    if count == 0:
        return Lookup(None, None)
    res = col.query(query_embeddings=[vector], n_results=min(3, count), where={"scope": scope})
    nearest, rejected = None, []
    for entry_id, dist, meta, doc in zip(res["ids"][0], res["distances"][0],
                                         res["metadatas"][0], res["documents"][0]):
        if nearest is None:
            nearest = round(dist, 4)
        if dist > config.CACHE_MAX_DISTANCE:
            break                              # results are sorted: everything after is farther
        if meta["expires_at"] < time.time():
            col.delete(ids=[entry_id])
            continue
        stored_question = meta.get("question", "")
        if question is not None:
            why = questions_conflict(question, stored_question)
            if why:
                rejected.append(why)
                continue
        return Lookup(Hit(json.loads(doc), round(dist, 4), stored_question), nearest, rejected)
    return Lookup(None, nearest, rejected)


def store(vector: list[float], scope: str, question: str, payload: dict) -> None:
    _collection().add(
        ids=[uuid.uuid4().hex],
        embeddings=[vector],
        documents=[json.dumps(payload)],
        metadatas=[{"scope": scope, "question": question[:1000],
                    "expires_at": time.time() + config.CACHE_TTL_SECONDS}],
    )


def clear(client=None) -> None:
    """Forget everything (used after documents change)."""
    client = client or chromadb.PersistentClient(path=config.CHROMA_PATH)
    try:
        client.delete_collection(COLLECTION)
    except Exception:
        pass