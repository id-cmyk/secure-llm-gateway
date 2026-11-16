"""Finds the document pieces that best match a question."""
import chromadb

from app import config
from app.rag import embeddings


class IndexNotReady(Exception):
    """The search database has not been built yet."""


def retrieve(
    question: str,
    allowed_levels: list[str] | None = None,
    top_k: int | None = None,
    query_vector: list[float] | None = None,
) -> list[dict]:
    """Return the best pieces for a question.

    allowed_levels: only search these folders. This filter runs INSIDE the database,
    so forbidden pieces are never returned at all. (Phase 3 will fill it in from the
    logged-in user's role. None means 'search everything'.)
    """
    if allowed_levels is not None and len(allowed_levels) == 0:
        return []

    client = chromadb.PersistentClient(path=config.CHROMA_PATH)
    try:
        collection = client.get_collection(
            config.COLLECTION_NAME, embedding_function=None
        )
    except Exception as exc:
        raise IndexNotReady("Run:  python -m app.rag.ingest") from exc

    if query_vector is None:
        query_vector = embeddings.embed([question], kind="query")[0]
    kwargs = {}
    if allowed_levels is not None:
        kwargs["where"] = {"access_level": {"$in": list(allowed_levels)}}

    result = collection.query(
        query_embeddings=[query_vector],
        n_results=top_k or config.TOP_K,
        **kwargs,
    )

    pieces = []
    for pid, text, meta, dist in zip(
        result["ids"][0],
        result["documents"][0],
        result["metadatas"][0],
        result["distances"][0],
    ):
        if dist > config.MAX_DISTANCE:
            continue
        pieces.append(
            {
                "id": pid,
                "text": text,
                "source": meta["source"],
                "access_level": meta["access_level"],
                "distance": round(dist, 3),
            }
        )
    return pieces