"""Shared test environment: throwaway data folder, a real local JWKS endpoint serving a
test signing key (verified by the real PyJWKClient, not a stub), token factory and an
API client. Imported by every test module so they share one app."""

import json
import os
import sys
import tempfile
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import ec
from jwt.algorithms import ECAlgorithm

_DATA = tempfile.mkdtemp(prefix="st-test-")

# ── A stand-in for Supabase's JWKS endpoint, over real HTTP ────────────────
_SIGNING_KEY = ec.generate_private_key(ec.SECP256R1())
_ATTACKER_KEY = ec.generate_private_key(ec.SECP256R1())
JWKS_STATE = {"keys": {"test": _SIGNING_KEY}, "up": True, "hits": 0}


def _jwk(kid, key):
    d = ECAlgorithm.to_jwk(key.public_key(), as_dict=True)
    return {**d, "kid": kid, "alg": "ES256", "use": "sig"}


class _JWKSHandler(BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802
        JWKS_STATE["hits"] += 1
        if not JWKS_STATE["up"] or not self.path.endswith("/auth/v1/.well-known/jwks.json"):
            self.send_response(503)
            self.end_headers()
            return
        body = json.dumps({"keys": [_jwk(k, v) for k, v in JWKS_STATE["keys"].items()]}).encode()
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


_jwks_server = ThreadingHTTPServer(("127.0.0.1", 0), _JWKSHandler)
threading.Thread(target=_jwks_server.serve_forever, daemon=True).start()
SUPA = f"http://127.0.0.1:{_jwks_server.server_address[1]}"
os.environ.update(
    {
        "DATA_DIR": _DATA,
        "ENCRYPTION_KEY": Fernet.generate_key().decode(),
        "GROQ_API_KEY": "test-key-not-real",
        "SUPABASE_URL": SUPA,
        "FRONTEND_URL": "http://localhost:3000",
        "TRUST_PROXY": "1",
        "DATABASE_URL": "",
        "AI_DAILY_BUDGET": "100000",
    }
)
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import jwt  # noqa: E402
import pymupdf as fitz  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402

import auth as auth_module  # noqa: E402
import main  # noqa: E402
from routers import chat as chat_router  # noqa: E402, F401


def make_token(sub=None, *, key=_SIGNING_KEY, alg="ES256", exp_in=3600, aud="authenticated", iss=f"{SUPA}/auth/v1", role="authenticated", drop=(), kid="test", iat_offset=0):
    now = int(time.time())
    claims = {"sub": sub or str(uuid.uuid4()), "aud": aud, "iss": iss, "role": role, "iat": now + iat_offset, "exp": now + exp_in, "is_anonymous": True}
    for k in drop:
        claims.pop(k, None)
    return jwt.encode(claims, key, algorithm=alg, headers={"kid": kid})


def expire_jwks_cache():
    """Simulate the 10-minute key-set cache expiring (and clear any outage cooldown)."""
    auth_module._jwks.jwk_set_cache.put(None)
    auth_module._jwks_down_until = 0.0
    auth_module._last_refresh = 0.0
    auth_module._last_failure = -1e9


client = TestClient(main.app)
client.__enter__()  # run the app's lifespan (index migration) once for the whole session
A = str(uuid.uuid4())
B = str(uuid.uuid4())
TOKENS = {A: make_token(A), B: make_token(B)}


def hdr(user=A, ip="203.0.113.10"):
    return {"Authorization": f"Bearer {TOKENS[user]}", "X-Forwarded-For": ip}


def tiny_pdf() -> bytes:
    doc = fitz.open()
    doc.new_page().insert_text((72, 72), "Quarterly revenue was 42.")
    data = doc.tobytes()
    doc.close()
    return data


_ip_counter = [0]


def fresh_ip() -> str:
    """A unique client IP per request, so per-IP limits never interfere between tests."""
    _ip_counter[0] += 1
    n = _ip_counter[0]
    return f"198.18.{n // 250}.{n % 250 + 1}"


def auth(user: str | None = None, ip: str | None = None) -> dict:
    """Headers for a (by default brand-new) verified user from a fresh IP."""
    return {"Authorization": f"Bearer {make_token(user or str(uuid.uuid4()))}", "X-Forwarded-For": ip or fresh_ip()}
