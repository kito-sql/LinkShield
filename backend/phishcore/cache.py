"""
Owner: Student B (Backend & Core)

What this file does:
    Provides a 24-hour local SQLite database cache for slow external lookups
    (domain age from RDAP/WHOIS and HTTPS certificate details from TLS). Saving
    results by `registered_domain` keeps live browsing fast and avoids hitting
    rate limits.

Inputs / Outputs:
    - Inputs: A `registered_domain` string (e.g., `"example.co.uk"`) and
      lookup result dictionaries to read or store with a timestamp.
    - Outputs: Cached domain/TLS facts if found and younger than 24 hours, or
      `None` when a fresh lookup is needed.

Important beginner rule / pitfall:
    Key the cache by `registered_domain` (from `url.py`, NOT the full URL path),
    keep the `.sqlite` database file out of Git (it is already in `.gitignore`),
    and never cache temporary network errors as "valid/safe" for 24 hours.
"""


import json
import sqlite3
import time
from contextlib import closing
from pathlib import Path


CACHE_TTL_SECONDS = 24 * 60 * 60
DEFAULT_DB_PATH = Path(__file__).resolve().parent / "cache.sqlite"


def _connect(db_path):
    """Open the database and make sure the table exists."""

    conn = sqlite3.connect(str(db_path or DEFAULT_DB_PATH), timeout=5)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS lookup_cache (
            domain    TEXT NOT NULL,
            kind      TEXT NOT NULL,
            value     TEXT NOT NULL,
            stored_at REAL NOT NULL,
            PRIMARY KEY (domain, kind)
        )
        """
    )
    return conn


def is_cacheable(value):
    """False for results that mean 'we could not find out'."""

    if not isinstance(value, dict):
        return False
    if value.get("unknown"):
        return False
    if value.get("status") == "unknown":
        return False
    if value.get("age_category") == "unknown":
        return False
    return True


def get_cached(domain, kind, db_path=None, ttl=CACHE_TTL_SECONDS, now=None):
    """Return the cached dict, or None if missing, expired or unreadable."""

    if not domain:
        return None

    now = time.time() if now is None else now

    try:
        with closing(_connect(db_path)) as conn:
            row = conn.execute(
                "SELECT value, stored_at FROM lookup_cache "
                "WHERE domain = ? AND kind = ?",
                (domain.lower(), kind),
            ).fetchone()
    except sqlite3.Error:
        return None

    if row is None:
        return None

    value_text, stored_at = row

    if now - stored_at >= ttl:
        return None

    try:
        return json.loads(value_text)
    except ValueError:
        return None


def set_cached(domain, kind, value, db_path=None, now=None):
    """Store a result. Returns True if stored, False if refused or failed."""

    if not domain or not is_cacheable(value):
        return False

    now = time.time() if now is None else now

    try:
        with closing(_connect(db_path)) as conn:
            with conn:  # commits on success
                conn.execute(
                    "INSERT OR REPLACE INTO lookup_cache "
                    "(domain, kind, value, stored_at) VALUES (?, ?, ?, ?)",
                    (domain.lower(), kind, json.dumps(value), now),
                )
    except (sqlite3.Error, TypeError, ValueError):
        return False

    return True