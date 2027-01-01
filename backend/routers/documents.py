import io
import logging
import os
import threading
import uuid

import pymupdf as fitz  # used here only to validate structure before anything is stored
from fastapi import APIRouter, File, HTTPException, Request, Response, UploadFile
from PIL import Image
from starlette.concurrency import run_in_threadpool

from auth import authenticate
from database import get_db_connection
from limiter import IMAGE_LIMIT, LIST_LIMIT, PROCESS_LIMIT, UPLOAD_LIMIT, limiter, spend_ai_call
from security import (
    IMAGE_ID_RE,
    owner_tag,
    owns,
    require_file_id,
    require_image_id,
    resolve_inside,
    safe_filename,
    write_new_private_file,
)
from services.classification import classify_document
from services.embeddings import list_user_documents, store_document_embeddings
from services.encryption import DecryptionError, decrypt_data, encrypt_data
from services.ocr import extract_text_from_pdf

log = logging.getLogger("source_trace.documents")
router = APIRouter(prefix="/api/v1/documents", tags=["documents"])

DATA_DIR = os.environ.get("DATA_DIR", ".")
UPLOAD_DIR = os.path.join(DATA_DIR, "uploads")
IMAGES_DIR = os.path.join(UPLOAD_DIR, "page_images")
# Storage is outside anything served statically, files get no execute bit (0600)
# and directories are private to the server process (0700). (On Windows these modes
# are not enforced by the OS; deploy on Linux.)
os.makedirs(IMAGES_DIR, mode=0o700, exist_ok=True)

MAX_UPLOAD_BYTES = 10 * 1024 * 1024
# Storage quotas (re-audit L8): per person and for the whole server.
MAX_FILES_PER_USER = int(os.environ.get("MAX_FILES_PER_USER", "30"))
MAX_BYTES_PER_USER = int(os.environ.get("MAX_MB_PER_USER", "100")) * 1024 * 1024
MAX_STORAGE_BYTES = int(os.environ.get("MAX_STORAGE_MB", "2048")) * 1024 * 1024
MAX_PAGE_CONTENT_BYTES = 1_500_000  # decompressed drawing instructions per page (content-stream bombs)
MAX_DOC_CONTENT_BYTES = 12_000_000

# Reading a document is heavy: one at a time per person, a few at a time overall.
MAX_CONCURRENT_EXTRACTIONS = int(os.environ.get("MAX_CONCURRENT_EXTRACTIONS", "2"))
_extraction_slots = threading.BoundedSemaphore(MAX_CONCURRENT_EXTRACTIONS)
_active_users: set[str] = set()
_active_lock = threading.Lock()
MAX_PDF_PAGES = 50
MAX_PAGE_SIDE_PT = 5000  # ~176 cm; A0 is 2384 x 3370 pt
MAX_PAGE_AREA_PT2 = 14_400_000  # ~ 4 x A0
MAX_IMAGE_PIXELS = 40_000_000  # real pixels, read from the image header
MAX_IMAGE_SIDE_PX = 12_000

# Extension, declared MIME types and magic bytes must all agree.
_KINDS = {
    "pdf": {"exts": (".pdf",), "mimes": {"application/pdf"}, "magic": (b"%PDF-",)},
    "png": {"exts": (".png",), "mimes": {"image/png"}, "magic": (b"\x89PNG\r\n\x1a\n",)},
    "jpg": {"exts": (".jpg", ".jpeg"), "mimes": {"image/jpeg", "image/jpg", "image/pjpeg"}, "magic": (b"\xff\xd8\xff",)},
}
_STORED_EXT = {"pdf": ".pdf", "png": ".png", "jpg": ".jpg"}
# Some browsers send no specific type for known files; extension + magic bytes +
# a real parser are the authoritative checks, the declared type is only a cross-check.
_GENERIC_MIMES = {"application/octet-stream", ""}


def _detect_kind(head: bytes) -> str | None:
    for kind, spec in _KINDS.items():
        if any(head.startswith(m) for m in spec["magic"]):
            return kind
    return None


async def _read_capped(file: UploadFile, limit: int) -> bytes:
    """Read the upload in chunks and stop as soon as it passes the limit. (The request body
    itself is also capped while streaming, before parsing, by UploadGuardMiddleware.)"""
    buf = bytearray()
    while chunk := await file.read(256 * 1024):
        buf.extend(chunk)
        if len(buf) > limit:
            raise HTTPException(status_code=413, detail="File too large (max 10 MB).")
    return bytes(buf)


def _validate_structure(kind: str, data: bytes) -> None:
    """Parse the file for real: rejects corrupt files, PDF bombs and oversized images.
    Blocking (run in a worker thread)."""
    try:
        if kind == "pdf":
            with fitz.open(stream=data, filetype="pdf") as doc:
                if doc.is_encrypted:
                    raise HTTPException(status_code=400, detail="Password-protected PDFs aren't supported.")
                if doc.page_count == 0 or doc.page_count > MAX_PDF_PAGES:
                    raise HTTPException(status_code=400, detail=f"PDFs must have between 1 and {MAX_PDF_PAGES} pages.")
                total = 0
                for page in doc:
                    r = page.rect
                    # Page-size bombs: a huge page renders to a huge pixmap (audit H5).
                    if r.width > MAX_PAGE_SIDE_PT or r.height > MAX_PAGE_SIDE_PT or r.width * r.height > MAX_PAGE_AREA_PT2:
                        raise HTTPException(status_code=400, detail="A page in this PDF is too large.")
                    # Content-stream bombs: a few KB that expand into millions of drawing steps
                    # (re-audit H1). Extraction also runs in a killable worker with a timeout.
                    size = len(page.read_contents())
                    total += size
                    if size > MAX_PAGE_CONTENT_BYTES or total > MAX_DOC_CONTENT_BYTES:
                        raise HTTPException(status_code=400, detail="This PDF is too complex to read.")
        else:
            # Real pixel dimensions from the header, not the DPI-dependent page size (audit M7).
            try:
                with Image.open(io.BytesIO(data)) as img:
                    w, h = img.size
            except Image.DecompressionBombError:
                raise HTTPException(status_code=400, detail="Image is too large (max about 40 megapixels).")
            if w <= 0 or h <= 0 or w > MAX_IMAGE_SIDE_PX or h > MAX_IMAGE_SIDE_PX or w * h > MAX_IMAGE_PIXELS:
                raise HTTPException(status_code=400, detail="Image is too large (max about 40 megapixels).")
            with fitz.open(stream=data, filetype=kind) as doc:  # must also open cleanly
                if doc.page_count != 1:
                    raise HTTPException(status_code=400, detail="This image couldn't be read.")
    except HTTPException:
        raise
    except Exception:
        raise HTTPException(status_code=400, detail="This file couldn't be read. It may be damaged.")


_quota_lock = threading.Lock()


def _check_quota(user_id: str, incoming: int) -> None:
    """Refuse the upload if it would take this person or the server over its storage cap."""
    tag = owner_tag(user_id).encode("ascii")
    total = user_bytes = user_files = 0
    with os.scandir(UPLOAD_DIR) as entries:
        files = {e.name: e for e in entries if e.is_file()}
    for name, entry in files.items():
        size = entry.stat().st_size
        total += size
        if name.endswith(".owner"):
            try:
                with open(entry.path, "rb") as fh:
                    mine = fh.read(128) == tag
            except OSError:
                mine = False
            if mine:
                user_files += 1
                stem = name[: -len(".owner")]
                user_bytes += sum(files[f"{stem}{ext}"].stat().st_size for ext in (".pdf", ".png", ".jpg") if f"{stem}{ext}" in files)
    if user_files >= MAX_FILES_PER_USER or user_bytes + incoming > MAX_BYTES_PER_USER:
        raise HTTPException(status_code=413, detail=f"This session has reached its upload limit ({MAX_FILES_PER_USER} files or {MAX_BYTES_PER_USER // (1024 * 1024)} MB).")
    if total + incoming > MAX_STORAGE_BYTES:
        raise HTTPException(status_code=507, detail="The demo's storage is full right now. Please try again later.")


def _store_upload(user_id: str, kind: str, data: bytes, display_name: str) -> str:
    """Encrypt and write the upload plus its owner tag. Blocking (worker thread)."""
    with _quota_lock:  # check and write together, so parallel uploads can't overshoot
        _check_quota(user_id, len(data))
        return _write_upload(user_id, kind, data, display_name)


def _write_upload(user_id: str, kind: str, data: bytes, display_name: str) -> str:
    file_id = str(uuid.uuid4())
    file_path = resolve_inside(UPLOAD_DIR, f"{file_id}{_STORED_EXT[kind]}")
    write_new_private_file(file_path, encrypt_data(data))
    write_new_private_file(resolve_inside(UPLOAD_DIR, f"{file_id}.owner"), owner_tag(user_id).encode("ascii"))
    conn = get_db_connection()
    if conn:
        try:
            with conn, conn.cursor() as cur:
                cur.execute(
                    "INSERT INTO documents (user_id, filename, file_path, status) VALUES (%s, %s, %s, %s)",
                    (user_id, display_name, file_path, "pending"),
                )
        except Exception:
            log.warning("Could not record the upload in the database.")
        finally:
            conn.close()
    return file_id


@router.post("/upload")
@limiter.limit(UPLOAD_LIMIT)
async def upload_document(request: Request, file: UploadFile = File(...)):
    user_id = await authenticate(request)

    original = file.filename or ""
    ext = os.path.splitext(original)[1].lower()
    declared_mime = (file.content_type or "").split(";")[0].strip().lower()

    data = await _read_capped(file, MAX_UPLOAD_BYTES)
    kind = _detect_kind(data[:8])
    if kind is None:
        raise HTTPException(status_code=415, detail="Only real PDF, PNG and JPEG files are allowed.")
    spec = _KINDS[kind]
    if ext not in spec["exts"]:
        raise HTTPException(status_code=415, detail="The file extension doesn't match the file's contents.")
    if declared_mime not in spec["mimes"] and declared_mime not in _GENERIC_MIMES:
        raise HTTPException(status_code=415, detail="The file type doesn't match the file's contents.")
    await run_in_threadpool(_validate_structure, kind, data)

    # The stored name is a fresh server-generated UUID; the client's name never touches the path.
    display_name = safe_filename(original, "Document")
    file_id = await run_in_threadpool(_store_upload, user_id, kind, data, display_name)
    return {"message": "File uploaded", "file_id": file_id, "filename": display_name}


@router.get("/")
@limiter.limit(LIST_LIMIT)
async def list_documents(request: Request):
    """List the documents this user has indexed, one entry per file."""
    user_id = await authenticate(request)
    try:
        return {"documents": await run_in_threadpool(list_user_documents, user_id)}
    except Exception:
        log.exception("Index read failed")
        raise HTTPException(status_code=500, detail="Couldn't read your documents right now.")


def _process(user_id: str, file_id: str, file_path: str, filename: str | None) -> dict:
    """Extract, classify and index one owned file. Blocking (worker thread)."""
    ocr_result = extract_text_from_pdf(file_path, file_id)
    if ocr_result["status"] == "error":
        raise HTTPException(status_code=422, detail="The text couldn't be read from this file.")
    pages_data = ocr_result.get("pages", [])
    full_text = " ".join(p["text"] for p in pages_data if p["text"])
    class_result = classify_document(full_text)

    display_name = safe_filename(filename, f"Document_{file_id[:8]}")
    conn = get_db_connection()
    if conn:
        try:
            with conn, conn.cursor() as cur:
                # Exact match on both columns, parameterised.
                cur.execute("SELECT filename FROM documents WHERE file_path = %s AND user_id = %s", (file_path, user_id))
                row = cur.fetchone()
                if row and row["filename"]:
                    display_name = safe_filename(row["filename"], display_name)
        except Exception:
            log.warning("Could not read the file name from the database.")
        finally:
            conn.close()

    embed_result = store_document_embeddings(file_id, display_name, pages_data, user_id=user_id)
    return {
        "file_id": file_id,
        "extracted_pages": len(pages_data),
        "classification": class_result.get("classification"),
        "embeddings_status": embed_result.get("status"),
    }


@router.post("/{file_id}/process")
@limiter.limit(PROCESS_LIMIT)
async def process_document(request: Request, file_id: str, filename: str | None = None):
    user_id = await authenticate(request)
    file_id = require_file_id(file_id)

    # Only the owner may process a file.
    if not owns(resolve_inside(UPLOAD_DIR, f"{file_id}.owner"), user_id):
        raise HTTPException(status_code=404, detail="File not found.")
    file_path = next(
        (p for p in (resolve_inside(UPLOAD_DIR, f"{file_id}{e}") for e in (".pdf", ".png", ".jpg")) if os.path.exists(p)),
        None,
    )
    if not file_path:
        raise HTTPException(status_code=404, detail="File not found.")

    with _active_lock:
        if user_id in _active_users:
            raise HTTPException(status_code=409, detail="Another of your documents is still being read. Wait for it to finish.")
        _active_users.add(user_id)
    try:
        if not _extraction_slots.acquire(blocking=False):
            raise HTTPException(status_code=503, detail="The server is busy reading documents. Try again in a minute.", headers={"Retry-After": "30"})
        try:
            # Each model call spends per-user and global budget: images use two
            # (vision transcription + classification), PDFs one (re-audit L6).
            spend_ai_call(user_id, cost=2 if file_path.endswith((".png", ".jpg")) else 1)
            return await run_in_threadpool(_process, user_id, file_id, file_path, filename)
        finally:
            _extraction_slots.release()
    finally:
        with _active_lock:
            _active_users.discard(user_id)


def _read_image(image_path: str) -> bytes | None:
    if not os.path.isfile(image_path):
        return None
    with open(image_path, "rb") as fh:
        encrypted = fh.read()
    try:
        return decrypt_data(encrypted)
    except DecryptionError:
        return None


@router.get("/image/{image_id}")
@limiter.limit(IMAGE_LIMIT)
async def get_image(request: Request, image_id: str):
    # The frontend fetches page images with the bearer token (then shows them as blob: URLs),
    # so images are protected by sign-in and ownership, not by an unguessable link.
    user_id = await authenticate(request)
    # Strict allow-list: "<uuid>_page_<n>.png" in canonical form only.
    image_id = require_image_id(image_id)
    file_id = IMAGE_ID_RE.fullmatch(image_id).group(1)
    if not owns(resolve_inside(UPLOAD_DIR, f"{file_id}.owner"), user_id):
        raise HTTPException(status_code=404, detail="Image not found.")
    data = await run_in_threadpool(_read_image, resolve_inside(IMAGES_DIR, image_id))
    if data is None:
        raise HTTPException(status_code=404, detail="Image not found.")
    media = "image/jpeg" if data.startswith(b"\xff\xd8\xff") else "image/png"
    return Response(
        content=data,
        media_type=media,
        headers={"Cache-Control": "private, max-age=3600", "X-Content-Type-Options": "nosniff"},
    )
