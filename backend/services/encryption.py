"""Encryption at rest for uploads and page images (Fernet: AES-128-CBC + HMAC-SHA256).

Fails closed: the server refuses to start without a valid key, and data that
does not decrypt is treated as an error rather than returned as-is.
"""

import os

from cryptography.fernet import Fernet, InvalidToken
from dotenv import load_dotenv

load_dotenv()

_key = os.environ.get("ENCRYPTION_KEY", "").strip()
if not _key:
    raise RuntimeError(
        "ENCRYPTION_KEY is not set. Generate one with:\n"
        '  python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"\n'
        "and put it in backend/.env (local) or the host's environment settings (production)."
    )
try:
    _fernet = Fernet(_key.encode())
except (ValueError, TypeError) as exc:
    raise RuntimeError("ENCRYPTION_KEY is not a valid Fernet key (32 url-safe base64 bytes).") from exc


class DecryptionError(Exception):
    """Stored data failed its integrity check or was encrypted with another key."""


def encrypt_data(data: bytes) -> bytes:
    return _fernet.encrypt(data)


def decrypt_data(data: bytes) -> bytes:
    try:
        return _fernet.decrypt(data)
    except InvalidToken as exc:
        # Never fall back to returning the raw bytes: combined with any path bug
        # that would serve arbitrary files from disk.
        raise DecryptionError from exc
