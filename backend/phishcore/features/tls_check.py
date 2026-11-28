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


import ipaddress
import socket
import ssl
from datetime import datetime, timezone


TLS_TIMEOUT = 3
NEW_CERT_DAYS = 14


def _is_blocked_ip_literal(host):
    """True if host is an IP address that must never be contacted."""

    try:
        ip = ipaddress.ip_address(host)
    except ValueError:
        return False  # not an IP literal (a normal hostname)

    return (
        ip.is_private or ip.is_loopback or ip.is_link_local
        or ip.is_reserved or ip.is_unspecified or ip.is_multicast
    )


def get_cert_age_days(cert, now=None):
    """Days since the certificate became valid, or None if unreadable."""

    try:
        issued = ssl.cert_time_to_seconds(cert["notBefore"])
    except (KeyError, ValueError, TypeError):
        return None

    if now is None:
        now = datetime.now(timezone.utc)

    age_seconds = now.timestamp() - issued

    if age_seconds < 0:
        return None

    return int(age_seconds // 86400)


def _fetch_certificate(host, port=443, timeout=TLS_TIMEOUT):
    """Open a verified TLS connection and return the peer certificate."""

    context = ssl.create_default_context()

    with socket.create_connection((host, port), timeout=timeout) as sock:
        with context.wrap_socket(sock, server_hostname=host) as tls_sock:
            return tls_sock.getpeercert()


def check_tls(host, scheme="https", port=443, timeout=TLS_TIMEOUT):
    """Check a host's TLS certificate. Never raises; failures become unknown."""

    result = {
        "host": host,
        "status": "unknown",   # valid | invalid_or_mismatch | not_applicable | unknown
        "cert_age_days": None,
        "indicators": [],
        "unknown": [],
    }

    if scheme != "https":
        result["status"] = "not_applicable"
        return result

    if not host or _is_blocked_ip_literal(host):
        result["unknown"].append("tls")
        return result

    try:
        cert = _fetch_certificate(host, port, timeout)

    except ssl.SSLCertVerificationError:
        # Must come before OSError: it is a subclass of it.
        result["status"] = "invalid_or_mismatch"
        result["indicators"].append("tls_invalid_or_mismatch")
        return result

    except (OSError, ssl.SSLError):
        # Timeouts, refused connections, DNS failures, handshake errors.
        result["unknown"].append("tls")
        return result

    if not cert:
        result["unknown"].append("tls")
        return result

    result["status"] = "valid"
    age = get_cert_age_days(cert)
    result["cert_age_days"] = age

    if age is not None and age < NEW_CERT_DAYS:
        result["indicators"].append("tls_cert_lt_14d")

    return result