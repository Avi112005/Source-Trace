"""Rate limiting.

Layers protecting the endpoints that call paid AI models (Groq):
  1. per-IP (slowapi decorators)  - bursts and scraping, evaluated before anything else
  2. per verified user            - caps one account, checked AFTER sign-in
  3. global daily AI budget       - a hard ceiling on total model calls

Layers 2 and 3 are enforced by `spend_ai_call(user_id)`, called by the handlers
only after the token is verified, all per-IP limits have passed, and the request
is about to reach a model. They are tested first and consumed only if every
layer allows the call, so unauthenticated, rejected, rate-limited or screened
requests can never use up anyone's budget (audit finding H2).

Per-IP buckets are keyed by ENDPOINT, not raw URL, so spelling the same path
differently (case, whitespace, encodings) cannot buy a fresh bucket (H3).

Limits are in memory (one instance). With several instances, set
RATE_LIMIT_STORAGE to Redis (e.g. redis://host:6379) so all share one count.
"""

import os
import threading

from fastapi import HTTPException
from limits import parse, parse_many
from limits.storage import storage_from_string
from limits.strategies import MovingWindowRateLimiter
from slowapi import Limiter

from security import client_ip

_STORAGE_URI = os.environ.get("RATE_LIMIT_STORAGE", "memory://")

limiter = Limiter(
    key_func=client_ip,
    key_style="endpoint",  # one bucket per route, whatever the URL spelling
    storage_uri=_STORAGE_URI,
    strategy="moving-window",  # no burst at the window edge, unlike fixed windows
)

# Per-endpoint limits (per IP). Tuned for a demo: generous for a real visitor,
# useless for a script.
CHAT_LIMIT = "6/minute;60/day"
PROCESS_LIMIT = "5/minute;30/day"
TRANSCRIBE_LIMIT = "10/minute;80/day"
UPLOAD_LIMIT = "10/minute;40/day"
LIST_LIMIT = "30/minute"
IMAGE_LIMIT = "60/minute"
ROOT_LIMIT = "60/minute"

# Per verified user (after sign-in) and global, for calls that reach a model.
USER_AI_LIMIT = "20/minute;150/day"
_USER_LIMITS = parse_many(USER_AI_LIMIT)
_BUDGET = parse(f"{int(os.environ.get('AI_DAILY_BUDGET', '400'))}/day")

_window = MovingWindowRateLimiter(storage_from_string(_STORAGE_URI))
_lock = threading.Lock()  # test-then-hit must be atomic within this process


def spend_ai_call(user_id: str, cost: int = 1) -> None:
    """Allow `cost` model calls for this verified user, or raise 429.

    Nothing is consumed unless every limit allows the whole cost.
    """
    with _lock:
        if not all(_window.test(lim, "ai-user", user_id, cost=cost) for lim in _USER_LIMITS):
            raise HTTPException(status_code=429, detail="You've asked a lot in a short time. Wait a minute, then try again.")
        if not _window.test(_BUDGET, "ai-budget", cost=cost):
            raise HTTPException(status_code=429, detail="The demo has reached today's question limit. Please try again tomorrow.")
        for lim in _USER_LIMITS:
            _window.hit(lim, "ai-user", user_id, cost=cost)
        _window.hit(_BUDGET, "ai-budget", cost=cost)


def reset_ai_limits() -> None:
    """Test helper: clear the per-user and budget counters."""
    _window.storage.reset()
