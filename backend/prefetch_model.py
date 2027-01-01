"""Build step: download and verify the embedding model so the service starts offline.

    python prefetch_model.py
"""

from embedding_model import MODEL_DIR, load_embedder

if __name__ == "__main__":
    vectors = load_embedder()(["warm-up"])
    print(f"Embedding model ready in {MODEL_DIR} (dimension {len(vectors[0])}).")
