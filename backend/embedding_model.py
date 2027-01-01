"""Where the ONNX embedding model lives, and how it is loaded.

The model is stored inside the app folder (backend/models/, git-ignored) rather than
~/.cache, so a build step can download it once and the running service finds it
without a network fetch on every cold start.
"""

import os
from pathlib import Path

from chromadb.utils.embedding_functions.onnx_mini_lm_l6_v2 import ONNXMiniLM_L6_V2

MODEL_DIR = Path(os.environ.get("MODEL_DIR", Path(__file__).resolve().parent / "models"))
ONNXMiniLM_L6_V2.DOWNLOAD_PATH = MODEL_DIR / ONNXMiniLM_L6_V2.MODEL_NAME


def load_embedder() -> ONNXMiniLM_L6_V2:
    return ONNXMiniLM_L6_V2()
