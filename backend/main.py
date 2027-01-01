import html
import logging
import os

from dotenv import load_dotenv

load_dotenv()

from fastapi import FastAPI, Request  # noqa: E402
from fastapi.exceptions import RequestValidationError  # noqa: E402
from fastapi.middleware.cors import CORSMiddleware  # noqa: E402
from fastapi.responses import HTMLResponse, JSONResponse  # noqa: E402
from slowapi import _rate_limit_exceeded_handler  # noqa: E402
from slowapi.errors import RateLimitExceeded  # noqa: E402
from starlette.formparsers import MultiPartParser  # noqa: E402

import index_maintenance  # noqa: E402

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
# Before anything opens the vector index: encrypt legacy passages and purge old plaintext
# from the index files, in child processes (see index_maintenance.py).
index_maintenance.run_if_needed(logging.getLogger("source_trace"))

from limiter import ROOT_LIMIT, limiter  # noqa: E402
from middleware import ErrorShieldMiddleware, RequestGuardMiddleware, SecurityHeadersMiddleware  # noqa: E402
from routers import chat, documents  # noqa: E402

log = logging.getLogger("source_trace")

for required in ("GROQ_API_KEY", "ENCRYPTION_KEY", "SUPABASE_URL"):
    if not os.environ.get(required):
        raise RuntimeError(f"{required} is not set. Add it to backend/.env or the host's environment settings.")

# Keep uploaded file parts in memory up to the upload cap: by default Starlette spools
# anything over 1 MB to a plaintext temp file on disk (audit M1). The RequestGuard caps
# bodies at ~10 MB before parsing, so memory use per request is bounded.
MultiPartParser.spool_max_size = 11 * 1024 * 1024

# Interactive API docs are off unless explicitly enabled (e.g. locally): they map the attack surface.
_docs = os.environ.get("ENABLE_DOCS") == "1"
app = FastAPI(
    title="Source Trace API",
    version="1.2.0",
    docs_url="/docs" if _docs else None,
    redoc_url=None,
    openapi_url="/openapi.json" if _docs else None,
)

app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)


@app.exception_handler(RequestValidationError)
async def validation_error(request: Request, exc: RequestValidationError):
    # Say what was wrong, never echo the submitted input back (audit L8).
    problems = [{"field": ".".join(str(p) for p in e.get("loc", ())[1:]) or "body", "problem": e.get("msg", "invalid")} for e in exc.errors()][:10]
    return JSONResponse(status_code=422, content={"detail": "Invalid request.", "problems": problems})


frontend_url = os.environ.get("FRONTEND_URL", "http://localhost:3000").rstrip("/")

# Middleware: the LAST added is the OUTERMOST. Resulting order, outermost first:
#   SecurityHeaders -> CORS -> RequestGuard -> ErrorShield -> routes
app.add_middleware(ErrorShieldMiddleware)
app.add_middleware(RequestGuardMiddleware)
app.add_middleware(
    CORSMiddleware,
    allow_origins=[frontend_url],
    allow_credentials=False,  # no cookies are used, so never send credentials cross-origin
    allow_methods=["GET", "POST"],
    allow_headers=["Content-Type", "Authorization"],
    max_age=600,
)
app.add_middleware(SecurityHeadersMiddleware)

app.include_router(documents.router)
app.include_router(chat.router)



@app.api_route("/", methods=["GET", "HEAD"])
@limiter.limit(ROOT_LIMIT)
async def root(request: Request):
    target = html.escape(frontend_url, quote=True)
    page = f"""<!DOCTYPE html>
<html><head><title>Source Trace API</title><meta http-equiv="refresh" content="0; url={target}"></head>
<body><p>The Source Trace API is running. <a href="{target}">Open the app</a>.</p></body></html>"""
    return HTMLResponse(content=page)


# TEMPORARY (remove after use): shows which client-IP headers Render passes through, so the
# rate limiter can be pointed at the right one. Answers only to a secret token whose SHA-256
# is below; the token itself is not in the repository.
_IPDEBUG_SHA256 = "6805daa44a901990c82de8de4a08485ca12e4c5914d2a803c3e1fbd24823a94b"


@app.get("/api/v1/_ipdebug", include_in_schema=False)
async def _ipdebug(request: Request, k: str = ""):
    import hashlib
    import hmac as _hmac

    from security import client_ip

    if not k or not _hmac.compare_digest(hashlib.sha256(k.encode()).hexdigest(), _IPDEBUG_SHA256):
        return JSONResponse(status_code=404, content={"detail": "Not Found"})
    names = ("x-forwarded-for", "cf-connecting-ip", "true-client-ip", "x-real-ip", "x-envoy-external-address",
             "forwarded", "cf-ray", "cf-ipcountry", "x-forwarded-proto", "rndr-id")
    return {
        "headers": {n: request.headers.getlist(n) for n in names if request.headers.getlist(n)},
        "socket_peer": request.client.host if request.client else None,
        "rate_limit_key": client_ip(request),
    }


@app.api_route("/health", methods=["GET", "HEAD"])
@limiter.exempt
async def health_check():
    return {"status": "ok"}
