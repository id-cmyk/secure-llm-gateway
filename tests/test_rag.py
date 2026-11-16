"""Document search tests (no Ollama needed).   pytest -q"""
from app.rag import ingest, retriever

def test_chunks_respect_size():
    text = "\n\n".join(["word " * 60] * 10)
    chunks = ingest.chunk_text(text, size=400, overlap=50)
    assert len(chunks) > 1
    assert all(len(c) <= 400 for c in chunks)

def test_finds_leave_policy():
    pieces = retriever.retrieve("how many days of annual leave", top_k=3)
    assert "internal/hr_leave_policy.md" in [p["source"] for p in pieces]

def test_access_filter_hides_admin_files():
    pieces = retriever.retrieve(
        "salary range level 3", allowed_levels=["public", "internal"], top_k=10
    )
    assert pieces
    assert all(p["access_level"] != "admin_only" for p in pieces)

def test_no_levels_returns_nothing():
    assert retriever.retrieve("anything", allowed_levels=[]) == []