"""
Owner: Student B (Backend & Core)

What this file does:
    Checks how many days ago a domain name was first registered, because brand-new
    domains (< 30 days old) are heavily used in phishing attacks. It tries RDAP
    first (a modern JSON registration lookup over HTTPS) and falls back to
    classic WHOIS (`python-whois`), with a short 3-second timeout.

Inputs / Outputs:
    - Inputs: A public `registered_domain` string (e.g., `"example.com"`), or
      saved `offline_facts` when `options["offline"]` is `True` (Contract I4).
    - Outputs: Domain age in days and triggered Contract I3 indicators
      (`domain_age_lt_30d`, `domain_age_30_180d`, or
      `whois_unavailable_or_redacted` plus `"whois"` in `unknown[]`).

Important beginner rule / pitfall:
    NEVER treat a failed, timed-out, or privacy-redacted lookup as "safe" or old!
    If you cannot read the creation date, return `"whois"` in `unknown[]` and
    trigger `whois_unavailable_or_redacted`. Always enforce the ~3s timeout, run
    in parallel with `tls_check.py`, and skip all network calls in `offline=True`.
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, TimeoutError as FuturesTimeoutError
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urljoin

import httpx
import whois

from backend.phishcore.cache import DomainCache, get_default_cache
from backend.phishcore.features.url import (
    UnsafeURLError,
    _is_ip_literal,
    validate_public_host,
    validate_public_url,
)

RDAP_BASE_URL = "https://rdap.org/domain/"
DEFAULT_TIMEOUT_SECONDS = 3.0


def _parse_datetime(value: Any) -> datetime | None:
    """Normalize RDAP/WHOIS creation date values into a UTC-aware datetime."""
    if value is None:
        return None
    if isinstance(value, (list, tuple)):
        parsed_dates = [d for item in value if (d := _parse_datetime(item)) is not None]
        return min(parsed_dates) if parsed_dates else None
    if isinstance(value, datetime):
        return value.replace(tzinfo=timezone.utc) if value.tzinfo is None else value.astimezone(timezone.utc)
    if isinstance(value, str):
        text = value.strip()
        if not text:
            return None
        if text.endswith("Z"):
            text = text[:-1] + "+00:00"
        try:
            dt = datetime.fromisoformat(text)
            return dt.replace(tzinfo=timezone.utc) if dt.tzinfo is None else dt.astimezone(timezone.utc)
        except ValueError:
            pass
        for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d", "%d-%b-%Y", "%Y.%m.%d"):
            try:
                return datetime.strptime(text[:20].strip(), fmt).replace(tzinfo=timezone.utc)
            except ValueError:
                continue
    return None


def _age_days_from_dt(created_dt: datetime, *, now: datetime | None = None) -> int | None:
    """Return non-negative age in days, or None when creation date is in the future."""
    ref_now = datetime.now(timezone.utc) if now is None else now
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    delta = ref_now - created_dt
    if delta.days < 0:
        return None
    return delta.days


def _indicators_for_age(
    domain_age_days: int | None,
    whois_status: str,
) -> tuple[list[str], bool]:
    """Map (domain_age_days, whois_status) to (indicators, unknown_flag)."""
    if whois_status in ("unknown", "redacted") or domain_age_days is None or domain_age_days < 0:
        return ["whois_unavailable_or_redacted"], True
    if domain_age_days < 30:
        return ["domain_age_lt_30d"], False
    if domain_age_days <= 180:
        return ["domain_age_30_180d"], False
    return [], False


def _query_rdap(registered_domain: str, timeout: float) -> tuple[int | None, str]:
    """Query RDAP with safe redirect validation; returns (age_days, status)."""
    target_url = f"{RDAP_BASE_URL}{registered_domain}"
    try:
        with httpx.Client(timeout=timeout, follow_redirects=False) as client:
            current_url = target_url
            response: httpx.Response | None = None
            for _ in range(4):
                validate_public_url(current_url, resolve_dns=True)
                response = client.get(
                    current_url,
                    headers={"Accept": "application/rdap+json, application/json"},
                )
                if response.is_redirect and "location" in response.headers:
                    next_url = urljoin(current_url, response.headers["location"])
                    validate_public_url(next_url, resolve_dns=True)
                    current_url = next_url
                    continue
                break

            if response is None or response.status_code != 200:
                return None, "unknown"

            payload = response.json()
    except (UnsafeURLError, httpx.HTTPError, ValueError):
        return None, "unknown"

    events = payload.get("events") if isinstance(payload, dict) else None
    if isinstance(events, list):
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).lower()
            if action in ("registration", "creation", "registered"):
                dt = _parse_datetime(event.get("eventDate"))
                if dt is not None:
                    age = _age_days_from_dt(dt)
                    if age is not None:
                        return age, "ok"

    remarks = str(payload.get("remarks", "")).lower() if isinstance(payload, dict) else ""
    if "redact" in remarks or "privacy" in remarks:
        return None, "redacted"
    return None, "unknown"


def _query_whois(registered_domain: str, timeout: float) -> tuple[int | None, str]:
    """Fallback WHOIS lookup wrapped with a hard timeout."""
    def _do_lookup() -> Any:
        return whois.whois(registered_domain)

    executor = ThreadPoolExecutor(max_workers=1)
    future = executor.submit(_do_lookup)
    try:
        record = future.result(timeout=timeout)
    except (FuturesTimeoutError, Exception):
        return None, "unknown"
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    creation_date = None
    if isinstance(record, dict):
        creation_date = record.get("creation_date")
    else:
        creation_date = getattr(record, "creation_date", None)

    dt = _parse_datetime(creation_date)
    if dt is not None:
        age = _age_days_from_dt(dt)
        if age is not None:
            return age, "ok"

    raw_text = str(getattr(record, "text", "") or "").lower()
    if "redact" in raw_text or "privacy" in raw_text:
        return None, "redacted"
    return None, "unknown"


def check_domain_age(
    registered_domain: str,
    *,
    offline: bool = False,
    offline_facts: dict[str, Any] | None = None,
    cache: DomainCache | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Check domain age in days using offline_facts, SQLite cache, or RDAP->WHOIS."""
    domain = (registered_domain or "").strip().lower().rstrip(".")

    if offline:
        facts = offline_facts or {}
        raw_age = facts.get("domain_age_days")
        age_days = int(raw_age) if isinstance(raw_age, (int, float)) and not isinstance(raw_age, bool) else None
        if age_days is not None and age_days < 0:
            age_days = None
        status = str(facts.get("whois_status") or ("ok" if age_days is not None else "unknown")).lower()
        if age_days is None and status == "ok":
            status = "unknown"
        indicators, is_unknown = _indicators_for_age(age_days, status)
        return {
            "registered_domain": domain,
            "domain_age_days": age_days,
            "whois_status": status,
            "indicators": indicators,
            "unknown": is_unknown,
            "cache_hit": False,
            "source": "offline",
        }

    if not domain or _is_ip_literal(domain):
        return {
            "registered_domain": domain,
            "domain_age_days": None,
            "whois_status": "unknown",
            "indicators": ["whois_unavailable_or_redacted"],
            "unknown": True,
            "cache_hit": False,
            "source": "none",
        }

    active_cache = cache if cache is not None else get_default_cache()
    cached = active_cache.get("whois", domain)
    if cached is not None:
        age_days = cached.get("domain_age_days")
        status = str(cached.get("whois_status", "ok"))
        indicators, is_unknown = _indicators_for_age(age_days, status)
        return {
            "registered_domain": domain,
            "domain_age_days": age_days,
            "whois_status": status,
            "indicators": indicators,
            "unknown": is_unknown,
            "cache_hit": True,
            "source": "cache",
        }

    # SSRF protection before any outbound RDAP/WHOIS network call.
    validate_public_host(domain, resolve_dns=True)

    rdap_timeout = max(0.5, float(timeout) * 0.6)
    whois_timeout = max(0.5, float(timeout) * 0.4)

    age_days, status = _query_rdap(domain, timeout=rdap_timeout)
    source = "rdap"
    if status != "ok":
        w_age, w_status = _query_whois(domain, timeout=whois_timeout)
        if w_status == "ok":
            age_days, status = w_age, w_status
            source = "whois"
        elif w_status == "redacted" or status == "redacted":
            age_days, status = None, "redacted"
            source = "whois"
        else:
            age_days, status = None, "unknown"
            source = "none"

    indicators, is_unknown = _indicators_for_age(age_days, status)

    # Never cache failed/unknown/redacted lookups as valid for 24h.
    if status == "ok" and age_days is not None:
        active_cache.set(
            "whois",
            domain,
            {"domain_age_days": age_days, "whois_status": "ok"},
        )

    return {
        "registered_domain": domain,
        "domain_age_days": age_days,
        "whois_status": status,
        "indicators": indicators,
        "unknown": is_unknown,
        "cache_hit": False,
        "source": source,
    }
