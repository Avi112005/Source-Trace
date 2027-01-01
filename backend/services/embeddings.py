"""Vector index (ChromaDB) for the user's document passages.

Passage text is encrypted at rest with the same Fernet key as the files (audit M5):
Chroma holds only ciphertext plus the embedding vector and minimal metadata. Text is
decrypted in memory when a passage is retrieved for its owner.

Every read is filtered by the verified user id inside Chroma (`where=`), so one
user's passages are never returned to another.
"""

import logging
import os
from datetime import datetime, timezone

import chromadb

from embedding_model import load_embedder
from guardrails.detect import screen
from guardrails.normalize import normalize_text
from services.encryption import DecryptionError, decrypt_data, encrypt_data

log = logging.getLogger("source_trace.embeddings")

DATA_DIR = os.environ.get("DATA_DIR", ".")
CHROMA_DIR = os.path.join(DATA_DIR, "chroma_db")
os.makedirs(CHROMA_DIR, exist_ok=True)
chroma_client = chromadb.PersistentClient(path=CHROMA_DIR)
collection = chroma_client.get_or_create_collection(name="documents")

# Keep the ONNX model on the persistent disk (prefetched at build time, see prefetch_model.py).
os.environ["HF_HOME"] = os.path.join(DATA_DIR, "huggingface")
os.makedirs(os.environ["HF_HOME"], exist_ok=True)

try:
    model = load_embedder()
except Exception:
    log.exception("Could not load the ONNX embedding function")
    model = None

CHUNK_CHARS = 500
NEIGHBOUR_CONTEXT = 120  # screen each chunk with this much of its neighbours (split injections, audit L5)
_ENC_PREFIX = "enc:v1:"


def encrypt_chunk(text: str) -> str:
    return _ENC_PREFIX + encrypt_data(text.encode("utf-8")).decode("ascii")


def decrypt_chunk(stored) -> str | None:
    """Plaintext of a stored passage, or None if it can't be decrypted (never a raw fallback)."""
    if not isinstance(stored, str) or not stored.startswith(_ENC_PREFIX):
        return None
    try:
        return decrypt_data(stored[len(_ENC_PREFIX):].encode("ascii")).decode("utf-8")
    except (DecryptionError, UnicodeDecodeError, ValueError):
        return None


def _chunks(text: str) -> list[str]:
    return [text[i : i + CHUNK_CHARS] for i in range(0, len(text), CHUNK_CHARS)]


def store_document_embeddings(file_id: str, filename: str, pages_data: list, user_id: str):
    if not model:
        return {"status": "error", "message": "Embedding model not loaded"}

    total_chunks = 0
    flagged_chunks = 0
    ingested_at = datetime.now(timezone.utc).isoformat(timespec="seconds")
    try:
        for page in pages_data:
            # Sanitise before anything is written: normalised, printable text only.
            text = normalize_text(page.get("text", ""))
            if not text:
                continue
            chunks = _chunks(text)
            for i, chunk in enumerate(chunks):
                chunk_id = f"{file_id}_p{page['page_number']}_c{i}"
                # Documents are stored as quoted records, never as instructions. Chunks that
                # look like injection attempts (also across a chunk boundary) are kept - they
                # are the user's own content - but flagged, so retrieval fences them with a warning.
                start = i * CHUNK_CHARS
                window = text[max(0, start - NEIGHBOUR_CONTEXT) : start + CHUNK_CHARS + NEIGHBOUR_CONTEXT]
                flagged = screen(chunk).suspicious or screen(window).suspicious
                flagged_chunks += int(flagged)
                embedding = model([chunk])[0]
                # upsert: re-processing the same file replaces its chunks instead of failing on duplicate ids
                collection.upsert(
                    ids=[chunk_id],
                    embeddings=[embedding],
                    documents=[encrypt_chunk(chunk)],
                    metadatas=[{
                        "file_id": file_id, "filename": filename, "page": page.get("page_number", 1),
                        "user_id": user_id, "image_url": page.get("image_url", ""),
                        # provenance
                        "source": "user_upload", "ingested_at": ingested_at, "flagged": flagged,
                    }],
                )
                total_chunks += 1

        if flagged_chunks:
            log.warning("%d chunk(s) of %s flagged as instruction-like", flagged_chunks, file_id)
        return {"status": "success", "message": f"Stored {total_chunks} embeddings in ChromaDB"}
    except Exception:
        log.exception("Embedding failed for %s", file_id)
        return {"status": "error", "message": "embedding failed"}


def query_user_chunks(question: str, user_id: str, n_results: int = 4) -> dict:
    """Nearest passages for this user only. Documents come back encrypted."""
    if not model:
        return {}
    embedding = model([question])[0]
    return collection.query(query_embeddings=[embedding], n_results=n_results, where={"user_id": user_id})


def list_user_documents(user_id: str) -> list[dict]:
    """One entry per file this user has indexed (metadata only, no passage text)."""
    results = collection.get(where={"user_id": user_id}, include=["metadatas"])
    docs: dict[str, dict] = {}
    for meta in results.get("metadatas") or []:
        fid = meta.get("file_id")
        if not fid:
            continue
        entry = docs.setdefault(fid, {"file_id": fid, "filename": meta.get("filename"), "pages": set(), "ingested_at": meta.get("ingested_at")})
        entry["pages"].add(int(meta.get("page", 1)))
    ordered = sorted(docs.values(), key=lambda d: d.get("ingested_at") or "", reverse=True)
    return [{"file_id": d["file_id"], "filename": d["filename"], "pages": len(d["pages"])} for d in ordered]


def migrate_plaintext_chunks() -> dict:
    """Encrypt any passage stored before encryption-at-rest, and add missing provenance.
    Safe to run repeatedly. On its own this leaves old plaintext in Chroma's log and
    files: index_maintenance.py runs it in a child process and then rebuilds."""
    results = collection.get(include=["documents", "metadatas", "embeddings"])
    fixed = encrypted = 0
    vectors = results.get("embeddings")
    if vectors is None:
        vectors = []
    for cid, doc, meta, vec in zip(results.get("ids") or [], results.get("documents") or [], results.get("metadatas") or [], vectors):
        needs_enc = isinstance(doc, str) and not doc.startswith(_ENC_PREFIX)
        needs_meta = "source" not in (meta or {}) or "flagged" not in (meta or {})
        if not (needs_enc or needs_meta):
            continue
        meta = dict(meta or {})
        plain = doc if needs_enc else decrypt_chunk(doc)
        meta.setdefault("source", "user_upload")
        meta.setdefault("ingested_at", "legacy")
        if "flagged" not in meta:
            meta["flagged"] = bool(plain) and screen(plain).suspicious
        # Pass the stored vector back: without it Chroma would re-embed the ciphertext.
        collection.update(ids=[cid], embeddings=[list(vec)], documents=[encrypt_chunk(plain) if needs_enc else doc], metadatas=[meta])
        fixed += 1
        encrypted += int(needs_enc)
    return {"updated": fixed, "total": len(results.get("ids") or [])}
