"""
Reads .txt, .md and .pdf files from data/, splits them into pieces, and stores them
Run this whenever documents change:   python -m app.rag.ingest
"""
import re
from pathlib import Path

import chromadb
from pypdf import PdfReader

from app import config
from app.cache import semantic_cache
from app.rag import embeddings

SUPPORTED = {".txt", ".md", ".pdf"}

def read_file(path: Path) -> str:
    if path.suffix.lower() == ".pdf":
        reader = PdfReader(str(path))
        return "\n\n".join((page.extract_text() or "") for page in reader.pages)
    return path.read_text(encoding="utf-8", errors="replace")

def chunk_text(text: str, size: int, overlap: int) -> list[str]:
    """Cut text into pieces of about `size` characters, keeping paragraphs together."""
    paragraphs = [p.strip() for p in re.split(r"\n\s*\n", text) if p.strip()]
    chunks: list[str] = []
    current = ""
    for para in paragraphs:
        if len(para) > size:  # one huge paragraph: cut it with overlap
            if current:
                chunks.append(current)
                current = ""
            start = 0
            while start < len(para):
                chunks.append(para[start : start + size])
                start += max(size - overlap, 1)
            continue
        if current and len(current) + len(para) + 2 > size:
            chunks.append(current)
            current = para
        else:
            current = f"{current}\n\n{para}" if current else para
    if current:
        chunks.append(current)
    return chunks

def ingest() -> int:
    # Database Setup and Reset
    client = chromadb.PersistentClient(path=config.CHROMA_PATH)
    semantic_cache.clear(client)   # cached answers may be about documents that just changed
    try:
        client.delete_collection(config.COLLECTION_NAME)  # start fresh each time
    except Exception:
        pass
    collection = client.create_collection(
        config.COLLECTION_NAME,
        embedding_function=None,  # embeddings are manually created
        metadata={"hnsw:space": "cosine"},
    )
    
    # Scanning folders and chunking 
    total = 0
    for level in config.ACCESS_LEVELS:
        folder = config.DATA_DIR / level
        if not folder.exists():
            continue
        for path in sorted(folder.rglob("*")):
            if not path.is_file() or path.suffix.lower() not in SUPPORTED:
                continue
            text = read_file(path)
            chunks = chunk_text(text, config.CHUNK_SIZE, config.CHUNK_OVERLAP)
            if not chunks:
                print(f"  skipped (no text found): {path.name}")
                continue

            # Embedding and Storing in ChromaDB
            source = f"{level}/{path.relative_to(folder).as_posix()}"
            # Put the file name in front, so the search knows what each piece is about.
            to_embed = [f"{path.stem.replace('_', ' ')}\n{chunk}" for chunk in chunks]
            vectors = embeddings.embed(to_embed, kind="document")

            collection.add(
                ids=[f"{source}#{i}" for i in range(len(chunks))],
                documents=chunks,
                embeddings=vectors,
                metadatas=[
                    {"source": source, "access_level": level, "chunk_index": i}
                    for i in range(len(chunks))
                ],
            )
            total += len(chunks)
            print(f"  {source}: {len(chunks)} pieces")
    print(f"Done. {total} pieces stored in {config.CHROMA_PATH}")
    return total

if __name__ == "__main__":
    ingest()