"""
Owner: Student B (Backend & Core)

What this file does:
    Inspects the HTTPS security certificate on port 443 of a public website to
    check whether the certificate is valid, matches the visited hostname, or
    was issued very recently (< 14 days ago). It runs in parallel with
    `whois_age.py` with a short ~3-second timeout.

Inputs / Outputs:
    - Inputs: A public `host` (already cleared by the SSRF private-IP guard)
      and scheme, or saved `offline_facts` when `options["offline"]` is `True`
      (Contract I4).
    - Outputs: Certificate status/age and triggered Contract I3 indicators
      (`tls_invalid_or_mismatch`, `tls_cert_lt_14d`), or `"tls"` added to
      `unknown[]` if the check times out or cannot connect.

Important beginner rule / pitfall:
    A valid HTTPS padlock does NOT mean a site is safe! Phishing sites easily
    get free HTTPS certificates (for example from Let's Encrypt), so a valid
    certificate gives 0 bonus/minus points—only broken/mismatched or brand-new
    (< 14d) certificates add points. Never treat a timed-out TLS check as safe
    (`unknown`), and never open a socket to a private or loopback IP (SSRF).
"""

from __future__ import annotations

import socket
import ssl
from datetime import datetime, timezone
from typing import Any

from backend.phishcore.cache import DomainCache, get_default_cache
from backend.phishcore.features.url import _is_ip_literal, validate_public_host

DEFAULT_TIMEOUT_SECONDS = 3.0


def _parse_cert_not_before(
    cert: dict[str, Any] | None,
    *,
    now: datetime | None = None,
) -> int | None:
    """Extract certificate age in days from `notBefore` string, or None if invalid/future."""
    if not isinstance(cert, dict):
        return None
    not_before = cert.get("notBefore")
    if not isinstance(not_before, str) or not not_before.strip():
        return None
    try:
        issued = ssl.cert_time_to_seconds(not_before.strip())
    except (ValueError, TypeError):
        return None

    ref_now = datetime.now(timezone.utc) if now is None else now
    if ref_now.tzinfo is None:
        ref_now = ref_now.replace(tzinfo=timezone.utc)
    age_seconds = ref_now.timestamp() - issued
    if age_seconds < 0:
        return None
    return int(age_seconds // 86400)


def _indicators_for_tls(
    scheme: str,
    tls_valid: bool | None,
    tls_age_days: int | None,
    tls_status: str,
) -> tuple[list[str], bool]:
    """Map TLS fields to (indicators, unknown_flag)."""
    status = (tls_status or "unknown").lower()
    if status == "unknown":
        return [], True

    if scheme == "http" and status == "missing":
        # Plain HTTP is already scored by `http_no_https`; do not mark TLS unknown.
        return [], False

    if status in ("invalid", "missing") or tls_valid is False:
        return ["tls_invalid_or_mismatch"], False

    if status == "ok" and tls_valid is True:
        if tls_age_days is not None and 0 <= tls_age_days < 14:
            return ["tls_cert_lt_14d"], False
        return [], False

    return [], True


def _fetch_live_tls(
    host: str,
    resolved_ips: list[str],
    timeout: float,
) -> tuple[bool | None, int | None, str]:
    """Connect to port 443 and inspect the peer TLS certificate."""
    context = ssl.create_default_context()
    context.check_hostname = True
    context.verify_mode = ssl.CERT_REQUIRED

    connect_target = resolved_ips[0] if resolved_ips else host
    try:
        with socket.create_connection((connect_target, 443), timeout=timeout) as raw_sock:
            raw_sock.settimeout(timeout)
            with context.wrap_socket(raw_sock, server_hostname=host) as tls_sock:
                cert = tls_sock.getpeercert()
                age_days = _parse_cert_not_before(cert)
                return True, age_days, "ok"
    except (ssl.SSLCertVerificationError, ssl.SSLError):
        return False, None, "invalid"
    except (TimeoutError, socket.timeout, OSError):
        return None, None, "unknown"


def check_tls(
    host: str,
    scheme: str = "https",
    *,
    registered_domain: str = "",
    offline: bool = False,
    offline_facts: dict[str, Any] | None = None,
    cache: DomainCache | None = None,
    timeout: float = DEFAULT_TIMEOUT_SECONDS,
) -> dict[str, Any]:
    """Check HTTPS TLS certificate validity and age using offline_facts, cache, or port 443."""
    clean_host = (host or "").strip().lower().rstrip(".")
    clean_scheme = (scheme or "https").strip().lower()
    cache_key = (registered_domain or clean_host).strip().lower().rstrip(".")

    if offline:
        facts = offline_facts or {}
        raw_valid = facts.get("tls_valid")
        tls_valid = raw_valid if isinstance(raw_valid, bool) else None
        raw_age = facts.get("tls_age_days")
        tls_age_days = (
            int(raw_age)
            if isinstance(raw_age, (int, float)) and not isinstance(raw_age, bool)
            else None
        )
        default_status = (
            "missing"
            if clean_scheme == "http" and tls_valid is None
            else ("ok" if tls_valid is True else ("invalid" if tls_valid is False else "unknown"))
        )
        status = str(facts.get("tls_status") or default_status).lower()
        indicators, is_unknown = _indicators_for_tls(
            clean_scheme, tls_valid, tls_age_days, status
        )
        return {
            "host": clean_host,
            "tls_valid": tls_valid,
            "tls_age_days": tls_age_days,
            "tls_status": status,
            "indicators": indicators,
            "unknown": is_unknown,
            "cache_hit": False,
            "source": "offline",
        }

    if clean_scheme != "https":
        return {
            "host": clean_host,
            "tls_valid": False,
            "tls_age_days": None,
            "tls_status": "missing",
            "indicators": [],
            "unknown": False,
            "cache_hit": False,
            "source": "none",
        }

    if not clean_host:
        return {
            "host": clean_host,
            "tls_valid": None,
            "tls_age_days": None,
            "tls_status": "unknown",
            "indicators": [],
            "unknown": True,
            "cache_hit": False,
            "source": "none",
        }

    active_cache = cache if cache is not None else get_default_cache()
    cached = active_cache.get("tls", cache_key)
    if cached is not None:
        tls_valid = cached.get("tls_valid")
        tls_age_days = cached.get("tls_age_days")
        status = str(cached.get("tls_status", "unknown"))
        indicators, is_unknown = _indicators_for_tls(
            clean_scheme, tls_valid, tls_age_days, status
        )
        return {
            "host": clean_host,
            "tls_valid": tls_valid,
            "tls_age_days": tls_age_days,
            "tls_status": status,
            "indicators": indicators,
            "unknown": is_unknown,
            "cache_hit": True,
            "source": "cache",
        }

    # SSRF protection before any outbound TCP/TLS socket connection.
    resolved_ips = validate_public_host(clean_host, resolve_dns=True)
    if not resolved_ips and not _is_ip_literal(clean_host):
        # Hostname did not resolve in DNS -> treat TLS check honestly as unknown.
        return {
            "host": clean_host,
            "tls_valid": None,
            "tls_age_days": None,
            "tls_status": "unknown",
            "indicators": [],
            "unknown": True,
            "cache_hit": False,
            "source": "none",
        }

    tls_valid, tls_age_days, status = _fetch_live_tls(
        clean_host, resolved_ips, timeout=float(timeout)
    )
    indicators, is_unknown = _indicators_for_tls(
        clean_scheme, tls_valid, tls_age_days, status
    )

    if status in ("ok", "invalid"):
        active_cache.set(
            "tls",
            cache_key,
            {
                "tls_valid": tls_valid,
                "tls_age_days": tls_age_days,
                "tls_status": status,
            },
        )

    return {
        "host": clean_host,
        "tls_valid": tls_valid,
        "tls_age_days": tls_age_days,
        "tls_status": status,
        "indicators": indicators,
        "unknown": is_unknown,
        "cache_hit": False,
        "source": "live" if status != "unknown" else "none",
    }
