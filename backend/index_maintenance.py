"""One-time maintenance of the vector index, run in child processes before the server
opens it (re-audit M5).

Passages indexed before encryption-at-rest are stored in plaintext. Updating them in
place is not enough: Chroma keeps the old text in its write-ahead log and free pages,
never deletes old segment folders, and its HNSW files can persist process memory. So:

  encrypt   (child 1) encrypt legacy rows and add missing provenance;
  rebuild   (child 2) copy the already-encrypted rows and vectors into a fresh
            collection, purge the log, VACUUM, delete orphaned segment folders.
            This process never holds plaintext, so none can reach its files.

    python index_maintenance.py encrypt|rebuild
"""

import os
import shutil
import sqlite3
import subprocess
import sys

BACKEND = os.path.dirname(os.path.abspath(__file__))
MARKER = ".compacted-v1"


def _chroma_dir() -> str:
    return os.path.join(os.environ.get("DATA_DIR", "."), "chroma_db")


def needs_maintenance() -> bool:
    """Cheap check without opening Chroma: any plaintext passage, or never compacted."""
    d = _chroma_dir()
    db = os.path.join(d, "chroma.sqlite3")
    if not os.path.exists(db):
        return False
    if not os.path.exists(os.path.join(d, MARKER)):
        return True
    con = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
    try:
        n = con.execute(
            "SELECT count(*) FROM embedding_metadata WHERE key = 'chroma:document' AND string_value NOT LIKE 'enc:v1:%'"
        ).fetchone()[0]
    except sqlite3.Error:
        return False
    finally:
        con.close()
    return n > 0


def run_if_needed(log=None) -> None:
    """Run both phases in child processes. Call before the index is opened."""
    if not needs_maintenance():
        return
    for phase in ("encrypt", "rebuild"):
        r = subprocess.run([sys.executable, os.path.abspath(__file__), phase], cwd=BACKEND, capture_output=True, text=True, timeout=600)
        if r.returncode != 0:
            if log:
                log.error("Index maintenance (%s) failed: %s", phase, (r.stderr or "").strip().splitlines()[-1:] or "")
            return
        if log and r.stdout.strip():
            log.info("Index maintenance (%s): %s", phase, r.stdout.strip().splitlines()[-1])


def _encrypt() -> None:
    from services.embeddings import migrate_plaintext_chunks

    print(migrate_plaintext_chunks())


def _rebuild() -> None:
    import chromadb

    d = _chroma_dir()
    client = chromadb.PersistentClient(path=d)
    old = client.get_or_create_collection(name="documents")
    rows = old.get(include=["documents", "metadatas", "embeddings"])
    ids = rows.get("ids") or []
    docs = rows.get("documents") or []
    if any(isinstance(x, str) and not x.startswith("enc:v1:") for x in docs):
        raise SystemExit("refusing to rebuild: plaintext passages remain")
    vectors = rows.get("embeddings")
    vectors = [] if vectors is None else [list(v) for v in vectors]
    client.delete_collection("documents")
    new = client.get_or_create_collection(name="documents")
    for start in range(0, len(ids), 500):
        end = start + 500
        new.add(ids=ids[start:end], embeddings=vectors[start:end], documents=docs[start:end], metadatas=rows["metadatas"][start:end])

    db = os.path.join(d, "chroma.sqlite3")
    con = sqlite3.connect(db)
    try:
        con.execute("DELETE FROM embeddings_queue WHERE topic NOT LIKE ?", (f"%/{new.id}",))
        con.commit()
        con.execute("VACUUM")
        live = {row[0] for row in con.execute("SELECT id FROM segments")}
    finally:
        con.close()
    removed = 0
    for name in os.listdir(d):
        path = os.path.join(d, name)
        if os.path.isdir(path) and name not in live:
            shutil.rmtree(path, ignore_errors=True)
            removed += 1
    with open(os.path.join(d, MARKER), "w", encoding="ascii") as fh:
        fh.write("passages encrypted; log purged; orphaned segments removed\n")
    print({"rows": len(ids), "orphaned_segments_removed": removed})


if __name__ == "__main__":
    sys.path.insert(0, BACKEND)
    from dotenv import load_dotenv

    load_dotenv(os.path.join(BACKEND, ".env"))
    {"encrypt": _encrypt, "rebuild": _rebuild}[sys.argv[1]]()
