"""ASGI middleware: request-size and early-auth guard, security headers, error shield.

Order (outermost first), set up in main.py:
    SecurityHeaders -> CORS -> RequestGuard -> ErrorShield -> app
so every response, including guard rejections and 500s, carries security and
CORS headers (audit L6), and oversized or unauthenticated uploads are rejected
before a single body byte is read or spooled to disk (audit M1).
"""

import json
import logging

from starlette.concurrency import run_in_threadpool
from starlette.requests import Request

log = logging.getLogger("source_trace.middleware")

_SECURITY_HEADERS = [
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
    (b"referrer-policy", b"no-referrer"),
    (b"cross-origin-resource-policy", b"cross-origin"),  # page images are shown by the frontend origin
    (b"content-security-policy", b"default-src 'none'; frame-ancestors 'none'"),  # API serves JSON/images only
    (b"cache-control", b"no-store"),
]

# Body caps per route (bytes). Uploads: 10 MB file + multipart overhead.
UPLOAD_PATH = "/api/v1/documents/upload"
TRANSCRIBE_PATH = "/api/v1/chat/transcribe"
_LIMITS = {UPLOAD_PATH: 10 * 1024 * 1024 + 64 * 1024, TRANSCRIBE_PATH: 5 * 1024 * 1024 + 64 * 1024}
DEFAULT_BODY_LIMIT = 256 * 1024  # chat JSON etc.
_AUTH_FIRST = {UPLOAD_PATH, TRANSCRIBE_PATH}


async def _send_json(send, status: int, detail: str, extra_headers: list | None = None) -> None:
    body = json.dumps({"detail": detail}).encode()
    headers = [(b"content-type", b"application/json"), (b"content-length", str(len(body)).encode())] + (extra_headers or [])
    await send({"type": "http.response.start", "status": status, "headers": headers})
    await send({"type": "http.response.body", "body": body})


class SecurityHeadersMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)

        https = scope.get("scheme") == "https" or any(k == b"x-forwarded-proto" and v == b"https" for k, v in scope["headers"])

        async def send_with_headers(message):
            if message["type"] == "http.response.start":
                headers = list(message.get("headers", []))
                present = {k.lower() for k, _ in headers}
                for k, v in _SECURITY_HEADERS:
                    if k not in present:
                        headers.append((k, v))
                if https and b"strict-transport-security" not in present:
                    headers.append((b"strict-transport-security", b"max-age=31536000; includeSubDomains"))
                message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, send_with_headers)


class RequestGuardMiddleware:
    """Caps request bodies while streaming and, for uploads/audio, verifies the caller
    before accepting any of the body."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http" or scope["method"] in ("GET", "HEAD", "OPTIONS"):
            return await self.app(scope, receive, send)

        path = scope["path"]
        limit = _LIMITS.get(path, DEFAULT_BODY_LIMIT)
        headers = {k.lower(): v for k, v in scope["headers"]}
        declared = headers.get(b"content-length")

        if path in _LIMITS:
            # Uploads must declare their size so they can be refused before reading.
            if declared is None or not declared.isdigit():
                return await _send_json(send, 411, "Uploads must include a Content-Length header.")
            if int(declared) > limit:
                return await _send_json(send, 413, "File too large.")
        elif declared is not None and declared.isdigit() and int(declared) > limit:
            return await _send_json(send, 413, "Request too large.")

        if path in _AUTH_FIRST:
            from auth import get_user_id  # imported lazily: auth reads env at import

            request = Request(scope)
            try:
                # Verified once here; the route reuses request.state.user_id.
                await run_in_threadpool(get_user_id, request)
            except Exception:
                return await _send_json(send, 401, "Sign-in required. Reload the page to start a new session.", [(b"www-authenticate", b"Bearer")])

        received = 0
        exceeded = False
        response_started = False

        async def capped_receive():
            nonlocal received, exceeded
            message = await receive()
            if message["type"] == "http.request":
                received += len(message.get("body", b""))
                if received > limit:
                    exceeded = True
                    return {"type": "http.disconnect"}
            return message

        async def tracking_send(message):
            nonlocal response_started
            if exceeded:
                # The body was cut off at the cap: whatever the app says (usually a parse
                # error), the client gets a clear 413 instead (re-audit L9).
                if message["type"] == "http.response.start" and not response_started:
                    response_started = True
                    await _send_json(send, 413, "Request too large.")
                return
            if message["type"] == "http.response.start":
                response_started = True
            await send(message)

        try:
            await self.app(scope, capped_receive, tracking_send)
        except Exception:
            if exceeded and not response_started:
                return await _send_json(send, 413, "Request too large.")
            raise
        if exceeded and not response_started:
            await _send_json(send, 413, "Request too large.")


class ErrorShieldMiddleware:
    """Turns any unhandled error into a generic 500, inside CORS and security headers."""

    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            return await self.app(scope, receive, send)
        started = False

        async def tracking_send(message):
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
            await send(message)

        try:
            await self.app(scope, receive, tracking_send)
        except Exception:
            log.exception("Unhandled error on %s %s", scope.get("method"), scope.get("path"))
            if not started:
                await _send_json(send, 500, "Something went wrong on the server.")
