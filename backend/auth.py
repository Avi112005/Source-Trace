"""Authentication: verify Supabase access tokens (JWTs) on every request.

The frontend signs visitors in anonymously with Supabase Auth and sends the
access token as `Authorization: Bearer <token>`. The server trusts only what it
can verify cryptographically:

- signature, checked against the project's public signing keys (JWKS), so the
  backend holds no Supabase secret at all (legacy HS256 projects can set
  SUPABASE_JWT_SECRET instead);
- algorithm pinned to an allow-list (never "none", never chosen by the token);
- expiry, audience ("authenticated") and issuer (this project) all required;
- role must be "authenticated", which rejects the public anon key itself;
- `sub` (the user id) must be a UUID; it becomes the owner of every document.
"""

import logging
import os
import re
import threading
import time

import jwt
from fastapi import HTTPException, Request
from jwt import PyJWKClient
from starlette.concurrency import run_in_threadpool

log = logging.getLogger("source_trace.auth")

SUPABASE_URL = os.environ.get("SUPABASE_URL", "").strip().rstrip("/")
ISSUER = f"{SUPABASE_URL}/auth/v1"
AUDIENCE = "authenticated"
_ASYMMETRIC_ALGS = ("ES256", "RS256")
_LEGACY_SECRET = os.environ.get("SUPABASE_JWT_SECRET", "").strip() or None
_UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
# Supabase access tokens live 1 hour by default (configurable up to 1 week).
MAX_TOKEN_LIFETIME_S = int(os.environ.get("MAX_TOKEN_LIFETIME_S", str(7 * 24 * 3600)))
JWKS_FAILURE_COOLDOWN_S = 30  # after the endpoint failed: serve last good keys, don't retry
# PyJWKClient refreshes for an unknown key id at most this often (its own cooldown),
# so made-up kids can't hammer the endpoint, while a rotated key is picked up quickly.
UNKNOWN_KID_REFRESH_S = 5

# The key SET is cached for 10 minutes and refetched after that, or at most once
# per cooldown when an unknown key id appears (key rotation). Per-key caching is
# OFF: PyJWT's per-key cache never expires, so a key revoked in Supabase would be
# trusted until restart (audit M2).
_jwks = (
    PyJWKClient(
        f"{ISSUER}/.well-known/jwks.json", cache_keys=False, cache_jwk_set=True, lifespan=600, timeout=5, cooldown_duration=UNKNOWN_KID_REFRESH_S
    )
    if SUPABASE_URL
    else None
)
_last_good: dict = {}  # kid -> key, from the last successful fetch (outage fallback)
_last_refresh = 0.0
_last_failure = -1e9
_refresh_lock = threading.Lock()
# Kept for tests/tools that reset state; no longer used to lock everyone out.
_jwks_down_until = 0.0

_UNAUTHORIZED = HTTPException(
    status_code=401,
    detail="Sign-in required. Reload the page to start a new session.",
    headers={"WWW-Authenticate": "Bearer"},
)


def _remember(jwk_set) -> None:
    for k in getattr(jwk_set, "keys", []) or []:
        if getattr(k, "key_id", None):
            _last_good[k.key_id] = k.key


def _signing_key(token: str):
    """Resolve the public key for a token.

    Known key ids are answered from the cached key set without any network call, so a
    slow or failing refresh (which an attacker can trigger with a made-up kid) never
    delays or locks out valid users (re-audit L7). Unknown kids cause at most one
    refresh per cooldown. If the JWKS endpoint is down, the last good key set is used.
    """
    global _last_refresh
    kid = jwt.get_unverified_header(token).get("kid")
    cached = _jwks.jwk_set_cache.get() if _jwks.jwk_set_cache else None
    if cached is not None:
        _remember(cached)
        for k in cached.keys:
            if k.key_id == kid:
                return k.key
    global _last_failure
    with _refresh_lock:
        now = time.monotonic()
        if now - _last_failure < JWKS_FAILURE_COOLDOWN_S:
            # The endpoint failed moments ago: don't wait on it for known keys, and retry it
            # for unknown ones at most every few seconds (PyJWKClient's own cooldown only
            # starts after a successful fetch).
            if kid in _last_good:
                return _last_good[kid]
            if now - _last_refresh < UNKNOWN_KID_REFRESH_S:
                raise jwt.PyJWKClientConnectionError("JWKS recently unreachable; failing fast")
        _last_refresh = now
    try:
        key = _jwks.get_signing_key_from_jwt(token).key
        refreshed = _jwks.jwk_set_cache.get() if _jwks.jwk_set_cache else None
        if refreshed is not None:
            _last_good.clear()
            _remember(refreshed)
        return key
    except jwt.PyJWKClientConnectionError:
        with _refresh_lock:
            _last_failure = time.monotonic()
        if kid in _last_good:
            log.warning("JWKS endpoint unreachable; using the last good key set")
            return _last_good[kid]
        log.error("JWKS endpoint unreachable and key %s is unknown", str(kid)[:16])
        raise
    except jwt.PyJWKClientError:
        # The endpoint answered and this key is not in it (e.g. revoked): forget it,
        # so it isn't accepted later as a "last good" key during an outage.
        refreshed = _jwks.jwk_set_cache.get() if _jwks.jwk_set_cache else None
        if refreshed is not None:
            _last_good.clear()
            _remember(refreshed)
        else:
            _last_good.pop(kid, None)
        raise


def verify_token(token: str) -> dict:
    """Return the verified claims of a Supabase access token, or raise 401. Blocking: may fetch keys."""
    try:
        alg = jwt.get_unverified_header(token).get("alg")
        if alg in _ASYMMETRIC_ALGS and _jwks is not None:
            key = _signing_key(token)
        elif alg == "HS256" and _LEGACY_SECRET:
            key = _LEGACY_SECRET
        else:
            raise jwt.InvalidAlgorithmError(f"algorithm {alg!r} not allowed")
        claims = jwt.decode(
            token,
            key,
            algorithms=[alg],  # exactly the one algorithm we resolved a key for
            audience=AUDIENCE,
            issuer=ISSUER,
            leeway=30,
            options={"require": ["exp", "iat", "sub", "aud", "iss"]},
        )
    except jwt.PyJWTError as exc:
        log.info("Rejected token: %s", type(exc).__name__)
        raise _UNAUTHORIZED
    except Exception as exc:
        # Malformed keys or input: fail closed, without a noisy traceback per attempt.
        log.warning("Token verification error: %s", type(exc).__name__)
        raise _UNAUTHORIZED

    if claims.get("role") != "authenticated" or not _UUID.fullmatch(str(claims.get("sub", ""))):
        raise _UNAUTHORIZED
    # Defence in depth: refuse implausibly long-lived tokens even if correctly signed.
    try:
        if float(claims["exp"]) - float(claims["iat"]) > MAX_TOKEN_LIFETIME_S:
            raise _UNAUTHORIZED
    except (TypeError, ValueError):
        raise _UNAUTHORIZED
    return claims


def _bearer_token(request: Request) -> str:
    values = request.headers.getlist("authorization")
    if len(values) != 1:  # none, or ambiguous duplicates
        raise _UNAUTHORIZED
    scheme, _, token = values[0].partition(" ")
    token = token.strip()
    if scheme.lower() != "bearer" or not token or len(token) > 8192 or " " in token:
        raise _UNAUTHORIZED
    return token


def get_user_id(request: Request) -> str:
    """The verified Supabase user id (blocking; prefer `await authenticate(request)` in async code).
    The result is cached on the request, so a token is verified at most once per request."""
    cached = getattr(request.state, "user_id", None)
    if cached:
        return cached
    user_id = verify_token(_bearer_token(request))["sub"]
    request.state.user_id = user_id
    return user_id


async def authenticate(request: Request) -> str:
    """Verify the caller off the event loop, so a slow key fetch can't freeze the server (audit H4)."""
    cached = getattr(request.state, "user_id", None)
    if cached:
        return cached
    return await run_in_threadpool(get_user_id, request)
