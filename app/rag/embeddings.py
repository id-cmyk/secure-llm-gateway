"""Turns text into searchable numbers using nomic-embed-text model via Ollama"""
from openai import OpenAI

from app import config

_client = OpenAI(
    base_url=config.EMBED_BASE_URL,
    api_key=config.EMBED_API_KEY,
    timeout=config.LLM_TIMEOUT,
)

BATCH_SIZE = 16

def _prefix(kind: str) -> str:
    # nomic-embed-text works best when told whether text is a document or a question.
    if "nomic" in config.EMBED_MODEL.lower():
        return "search_document: " if kind == "document" else "search_query: "
    return ""

def embed(texts: list[str], kind: str = "document") -> list[list[float]]:
    """kind is 'document' (text to store) or 'query' (the user's question)."""
    prefix = _prefix(kind)
    vectors: list[list[float]] = []
    for i in range(0, len(texts), BATCH_SIZE):
        batch = [prefix + t for t in texts[i : i + BATCH_SIZE]]
        response = _client.embeddings.create(model=config.EMBED_MODEL, input=batch)
        ordered = sorted(response.data, key=lambda d: d.index)
        vectors.extend(d.embedding for d in ordered)
    return vectors