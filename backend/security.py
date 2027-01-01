"""Shared request validation and hardening helpers.

Everything that comes from the client (headers, path parameters, file names)
is validated here against strict allow-lists before it reaches the file
system, the vector store, the database or an AI model.
"""

import hashlib
import hmac
import logging
import ipaddress
import os
import re
import unicodedata

from fastapi import HTTPException, Request

log = logging.getLogger("source_trace.security")

# ── Identifiers ────────────────────────────────────────────────────────────
# File ids are server-generated v4 UUIDs.
_UUID4 = r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}"
FILE_ID_RE = re.compile(rf"^{_UUID4}$")
IMAGE_ID_RE = re.compile(rf"^({_UUID4})_page_([1-9][0-9]{{0,3}})\.png$")


def require_file_id(file_id: str) -> str:
    # Exact canonical form only (lower-case, no whitespace). Normalising variants
    # would let one file be reached through many URL spellings (audit H3).
    if not isinstance(file_id, str) or not FILE_ID_RE.fullmatch(file_id):
        raise HTTPException(status_code=404, detail="File not found.")
    return file_id


def require_image_id(image_id: str) -> str:
    if not isinstance(image_id, str) or not IMAGE_ID_RE.fullmatch(image_id):
        raise HTTPException(status_code=404, detail="Image not found.")
    return image_id


# ── File system ────────────────────────────────────────────────────────────
def resolve_inside(base_dir: str, name: str) -> str:
    """Join `name` onto `base_dir` and refuse anything that escapes the folder."""
    base = os.path.realpath(base_dir)
    try:
        target = os.path.realpath(os.path.join(base, name))
        inside = os.path.commonpath([base, target]) == base
    except (ValueError, OSError):  # other drive, UNC, "::$DATA" and similar on Windows
        inside = False
    if not inside:
        log.warning("Blocked path escape attempt: %r", name)
        raise HTTPException(status_code=404, detail="Not found.")
    return target


def write_new_private_file(path: str, data: bytes) -> None:
    """Create a new file readable only by this process. Never overwrites (O_EXCL)."""
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0)
    fd = os.open(path, flags, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(data)


_SAFE_NAME_CHARS = re.compile(r"[^\w .()\-]+", re.UNICODE)


def safe_filename(name: str | None, fallback: str) -> str:
    """A display-only file name: no path parts, no control characters, bounded length.

    The original name is never used to build a path on disk (files are stored
    under a server-generated UUID); this only cleans what is shown back.
    """
    if not name:
        return fallback
    name = unicodedata.normalize("NFKC", name)
    name = name.replace("\\", "/").rsplit("/", 1)[-1]
    name = "".join(ch for ch in name if unicodedata.category(ch)[0] != "C")
    name = _SAFE_NAME_CHARS.sub("_", name).strip(" .")
    return name[:120] or fallback


# ── Ownership ──────────────────────────────────────────────────────────────
def owner_tag(user_id: str) -> str:
    """Keyed hash of the verified user id, stored next to each upload to prove
    ownership without writing the raw id to disk."""
    key = os.environ["ENCRYPTION_KEY"].encode()
    return hmac.new(key, user_id.encode(), hashlib.sha256).hexdigest()


def owns(tag_path: str, user_id: str) -> bool:
    try:
        with open(tag_path, "r", encoding="ascii") as fh:
            stored = fh.read().strip()
    except OSError:
        return False
    return hmac.compare_digest(stored, owner_tag(user_id))


# ── Client IP for rate limiting ────────────────────────────────────────────
def _ip_bucket(value: str) -> str | None:
    """A valid IP as a rate-limit key. IPv6 is grouped by /64, the block one household
    or server usually gets, so rotating addresses inside it doesn't buy fresh buckets."""
    try:
        ip = ipaddress.ip_address(value.strip())
    except ValueError:
        return None
    if ip.version == 6:
        if ip.ipv4_mapped:
            return str(ip.ipv4_mapped)
        return str(ipaddress.ip_network(f"{ip}/64", strict=False))
    return str(ip)


def client_ip(request: Request) -> str:
    """The caller's IP address, for rate limiting.

    Behind a platform proxy the socket address is the proxy, so every visitor would
    share one bucket. Two trusted sources, in order:

    1. CLIENT_IP_HEADER: a header your edge sets and a client cannot supply. On Render
       (measured live) Cloudflare sets CF-Connecting-IP to the visitor's address and
       rejects any request that already carries one (403, error 1000).
    2. TRUST_PROXY=1 with TRUSTED_PROXY_HOPS=n: the n-th X-Forwarded-For entry from the
       right, the one the outermost trusted proxy appended. A client cannot forge it:
       anything it sends sits further left. Render's layout (measured): "client,
       Cloudflare edge, Render internal", so n=3 there.
    """
    header = os.environ.get("CLIENT_IP_HEADER", "").strip().lower()
    if header and header not in ("off", "none"):
        values = request.headers.getlist(header)
        # Exactly one, well-formed value; anything else is ignored rather than trusted.
        if len(values) == 1 and "," not in values[0]:
            bucket = _ip_bucket(values[0])
            if bucket:
                return bucket
    if os.environ.get("TRUST_PROXY") == "1":
        # Join EVERY X-Forwarded-For header line: reading only the first line would let a
        # client choose its own IP by sending an extra header (audit M6).
        xff = ",".join(request.headers.getlist("x-forwarded-for"))
        hops = [h.strip() for h in xff.split(",") if h.strip()]
        # Number of trusted proxies that append to the header (Railway: 1, Render: 3).
        trusted = max(1, int(os.environ.get("TRUSTED_PROXY_HOPS", "1")))
        if len(hops) >= trusted:
            return _ip_bucket(hops[-trusted]) or hops[-trusted]
    return request.client.host if request.client else "unknown"


def strip_control_chars(text: str) -> str:
    """Remove control characters (keeping newlines and tabs) from free text."""
    return "".join(ch for ch in text if ch in "\n\t" or unicodedata.category(ch)[0] != "C")
