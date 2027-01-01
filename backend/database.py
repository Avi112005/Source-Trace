"""Optional PostgreSQL (e.g. Supabase) connection.

All queries elsewhere use parameterised statements (%s placeholders); never
build SQL with f-strings or string concatenation.

There is no fallback database or default credentials: if DATABASE_URL is not
set, the app runs without a database.
"""

import logging
import os

import psycopg2
from dotenv import load_dotenv
from psycopg2.extras import RealDictCursor

load_dotenv()
log = logging.getLogger("source_trace.db")

DATABASE_URL = os.getenv("DATABASE_URL", "").strip() or None


def get_db_connection():
    """Return a connection whose queries yield dicts, or None if no database is configured."""
    if not DATABASE_URL:
        return None
    try:
        return psycopg2.connect(DATABASE_URL, cursor_factory=RealDictCursor, connect_timeout=5)
    except psycopg2.Error:
        # Log without the URL: it contains the password.
        log.warning("Database connection failed; continuing without it.")
        return None
