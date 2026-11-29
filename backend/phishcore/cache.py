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

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

DEFAULT_TTL_SECONDS = 24 * 60 * 60
CACHE_TTL_SECONDS = DEFAULT_TTL_SECONDS
DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "linkshield_cache.sqlite"


def is_cacheable(value: Any) -> bool:
    """Return False for lookup results that represent unknown/redacted failures."""
    if not isinstance(value, dict):
        return False
    if value.get("unknown"):
        return False
    if str(value.get("whois_status", "")).lower() in ("unknown", "redacted"):
        return False
    if str(value.get("tls_status", "")).lower() == "unknown":
        return False
    if str(value.get("status", "")).lower() == "unknown":
        return False
    if str(value.get("age_category", "")).lower() == "unknown":
        return False
    return True


class DomainCache:
    """Thread-safe SQLite TTL cache keyed by (namespace, registered_domain)."""

    def __init__(
        self,
        db_path: str | Path | None = None,
        ttl_seconds: int = DEFAULT_TTL_SECONDS,
    ) -> None:
        self.db_path = Path(db_path) if db_path is not None else DEFAULT_DB_PATH
        self.ttl_seconds = max(0, int(ttl_seconds))
        self._lock = threading.RLock()
        self._hits = 0
        self._misses = 0
        self._conn: sqlite3.Connection | None = None
        try:
            self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
            self._init_schema()
        except sqlite3.Error:
            self._conn = None

    def _init_schema(self) -> None:
        if self._conn is None:
            return
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS lookup_cache (
                    namespace TEXT NOT NULL,
                    cache_key TEXT NOT NULL,
                    payload_json TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (namespace, cache_key)
                )
                """
            )
            self._conn.commit()

    def get(
        self,
        namespace: str,
        key: str,
        *,
        now: float | None = None,
    ) -> dict[str, Any] | None:
        """Return cached dictionary if present and younger than ttl_seconds."""
        clean_key = (key or "").strip().lower()
        if not clean_key:
            return None

        current_now = time.time() if now is None else float(now)
        with self._lock:
            if self._conn is None:
                self._misses += 1
                return None
            try:
                row = self._conn.execute(
                    "SELECT payload_json, updated_at FROM lookup_cache WHERE namespace = ? AND cache_key = ?",
                    (namespace, clean_key),
                ).fetchone()
            except sqlite3.Error:
                self._misses += 1
                return None

            if row is None:
                self._misses += 1
                return None

            payload_json, updated_at = row
            if self.ttl_seconds == 0 or (current_now - float(updated_at)) >= self.ttl_seconds:
                try:
                    self._conn.execute(
                        "DELETE FROM lookup_cache WHERE namespace = ? AND cache_key = ?",
                        (namespace, clean_key),
                    )
                    self._conn.commit()
                except sqlite3.Error:
                    pass
                self._misses += 1
                return None

            try:
                data = json.loads(payload_json)
            except (json.JSONDecodeError, TypeError):
                self._misses += 1
                return None

            if not isinstance(data, dict):
                self._misses += 1
                return None

            self._hits += 1
            return data

    def set(
        self,
        namespace: str,
        key: str,
        value: dict[str, Any],
        *,
        now: float | None = None,
    ) -> bool:
        """Persist a cacheable lookup dictionary in SQLite; returns True if stored."""
        clean_key = (key or "").strip().lower()
        if not clean_key or not is_cacheable(value):
            return False
        try:
            payload = json.dumps(value)
        except (TypeError, ValueError):
            return False

        current_now = time.time() if now is None else float(now)
        with self._lock:
            if self._conn is None:
                return False
            try:
                self._conn.execute(
                    """
                    INSERT INTO lookup_cache (namespace, cache_key, payload_json, updated_at)
                    VALUES (?, ?, ?, ?)
                    ON CONFLICT(namespace, cache_key) DO UPDATE SET
                        payload_json = excluded.payload_json,
                        updated_at = excluded.updated_at
                    """,
                    (namespace, clean_key, payload, current_now),
                )
                self._conn.commit()
                return True
            except sqlite3.Error:
                return False

    def delete(self, namespace: str, key: str) -> None:
        """Remove a specific entry from the cache."""
        clean_key = (key or "").strip().lower()
        if not clean_key:
            return
        with self._lock:
            if self._conn is None:
                return
            try:
                self._conn.execute(
                    "DELETE FROM lookup_cache WHERE namespace = ? AND cache_key = ?",
                    (namespace, clean_key),
                )
                self._conn.commit()
            except sqlite3.Error:
                pass

    def clear(self) -> None:
        """Remove all entries and reset hit/miss counters."""
        with self._lock:
            self._hits = 0
            self._misses = 0
            if self._conn is None:
                return
            try:
                self._conn.execute("DELETE FROM lookup_cache")
                self._conn.commit()
            except sqlite3.Error:
                pass

    def stats(self) -> dict[str, Any]:
        """Return cache hit/miss counts, hit rate, and current entry count."""
        with self._lock:
            entries = 0
            if self._conn is not None:
                try:
                    row = self._conn.execute("SELECT COUNT(*) FROM lookup_cache").fetchone()
                    entries = int(row[0]) if row else 0
                except sqlite3.Error:
                    entries = 0
            total = self._hits + self._misses
            hit_rate = round(self._hits / total, 4) if total > 0 else 0.0
            return {
                "hits": self._hits,
                "misses": self._misses,
                "total_lookups": total,
                "hit_rate": hit_rate,
                "entries": entries,
                "ttl_seconds": self.ttl_seconds,
            }

    def close(self) -> None:
        """Close the underlying SQLite connection."""
        with self._lock:
            if self._conn is not None:
                try:
                    self._conn.close()
                except sqlite3.Error:
                    pass
                self._conn = None


_DEFAULT_CACHE_LOCK = threading.Lock()
_DEFAULT_CACHE: DomainCache | None = None


def get_default_cache() -> DomainCache:
    """Return the shared process-wide DomainCache instance."""
    global _DEFAULT_CACHE
    with _DEFAULT_CACHE_LOCK:
        if _DEFAULT_CACHE is None:
            _DEFAULT_CACHE = DomainCache()
        return _DEFAULT_CACHE
