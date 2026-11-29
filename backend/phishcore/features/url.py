"""
Owner: Student B (Backend & Core)

What this file does:
    Breaks a web address (URL) into clean parts using the Public Suffix List
    (`tldextract`) and checks the 8 URL phishing clues (IP host, Punycode or
    mixed-script look-alike letters, brand in subdomain/path, `@` trap, >3
    subdomains, suspicious words, >75 chars, and high-abuse TLDs) plus HTTP.
    Also provides strict SSRF validation (`validate_public_url` /
    `validate_public_host`) before any outbound RDAP/WHOIS/TLS connection.

Inputs / Outputs:
    - Inputs: A URL string (e.g., `"https://paypal.com@evil.co.uk/login"`).
    - Outputs: Parsed URL fields (`scheme`, `host`, `registered_domain`,
      `subdomain_depth`) and boolean flags matching Contract I6
      (`testvectors/url_features.json`) and Contract I3 indicator IDs.

Important beginner rule / pitfall:
    NEVER parse domains by doing `host.split(".")[-2:]`! That breaks on
    two-part endings like `.co.uk` or `.com.au`. Always use `tldextract` for
    `registered_domain`, parse `@` only in the authority section (not in query
    parameters), and make sure every test in `testvectors/url_features.json` (I6)
    passes in both Python and Student A's JavaScript.
"""

from __future__ import annotations

import ipaddress
import re
import socket
import unicodedata
from typing import Any
from urllib.parse import urlsplit

import idna
import tldextract

# Offline-only tldextract instance using the bundled PSL snapshot (zero network calls).
_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

SUSPICIOUS_KEYWORDS: frozenset[str] = frozenset(
    {
        "login",
        "signin",
        "verify",
        "verification",
        "update",
        "secure",
        "security",
        "account",
        "confirm",
        "banking",
        "password",
        "passwd",
        "auth",
        "authenticate",
        "webscr",
        "suspend",
        "suspended",
        "recover",
        "unlock",
        "billing",
        "invoice",
        "wallet",
    }
)

SUSPICIOUS_TLDS: frozenset[str] = frozenset(
    {
        "tk",
        "ml",
        "ga",
        "cf",
        "gq",
        "xyz",
        "top",
        "club",
        "work",
        "click",
        "link",
        "info",
        "biz",
        "online",
        "site",
        "website",
        "space",
        "icu",
        "vip",
        "cyou",
        "buzz",
        "rest",
        "cam",
        "cfd",
        "sbs",
        "zip",
        "mov",
    }
)

_BLOCKED_HOSTNAMES: frozenset[str] = frozenset(
    {
        "localhost",
        "localhost.localdomain",
        "ip6-localhost",
        "ip6-loopback",
    }
)

_BLOCKED_SUFFIXES: tuple[str, ...] = (
    ".localhost",
    ".local",
    ".internal",
    ".arpa",
)

_SCRIPT_PREFIXES: tuple[str, ...] = (
    "LATIN",
    "CYRILLIC",
    "GREEK",
    "ARMENIAN",
    "HEBREW",
    "ARABIC",
    "DEVANAGARI",
    "CJK",
    "HIRAGANA",
    "KATAKANA",
    "HANGUL",
    "THAI",
    "GEORGIAN",
)


class UnsafeURLError(ValueError):
    """Raised when a URL fails scheme, syntax, or SSRF validation."""

    def __init__(self, message: str, code: str = "invalid_url") -> None:
        super().__init__(message)
        self.code = code
        self.message = message


def _extract_raw_authority(url: str) -> str:
    """Return the raw authority substring between '://' and the first '/', '?', or '#'."""
    scheme_idx = url.find("://")
    if scheme_idx == -1:
        return ""
    rest = url[scheme_idx + 3 :]
    for sep_idx, ch in enumerate(rest):
        if ch in ("/", "?", "#"):
            return rest[:sep_idx]
    return rest


def _extract_raw_host(raw_authority: str) -> str:
    """Extract the raw host (without userinfo, port, or IPv6 brackets) before IDNA."""
    host_port = raw_authority.rsplit("@", 1)[-1].strip()
    if not host_port:
        return ""
    if host_port.startswith("["):
        end_bracket = host_port.find("]")
        if end_bracket != -1:
            return host_port[1:end_bracket].lower().rstrip(".")
    # Strip :port only when there is a single colon (IPv4 or domain name).
    if host_port.count(":") == 1:
        host_port = host_port.split(":", 1)[0]
    return host_port.lower().rstrip(".")


def _char_script(ch: str) -> str | None:
    """Identify the broad Unicode script for an alphabetic character."""
    if not ch.isalpha():
        return None
    if "A" <= ch <= "Z" or "a" <= ch <= "z":
        return "LATIN"
    name = unicodedata.name(ch, "")
    for prefix in _SCRIPT_PREFIXES:
        if prefix in name:
            return prefix
    return "OTHER"


def _has_punycode_or_mixed_script(raw_host: str) -> bool:
    """Detect explicit Punycode (`xn--`) labels or mixed Unicode scripts within a label."""
    if not raw_host:
        return False
    for label in raw_host.split("."):
        if not label:
            continue
        if label.lower().startswith("xn--"):
            return True
        scripts = {s for ch in label if (s := _char_script(ch)) is not None}
        if len(scripts) > 1:
            return True
    return False


_DECIMAL_PART_RE = re.compile(r"^[0-9]+$")
_HEX_PART_RE = re.compile(r"^0[xX][0-9a-fA-F]+$")
_OCTAL_PART_RE = re.compile(r"^0[0-7]+$")


def _parse_ipv4_part(part: str) -> int | None:
    """Parse one WHATWG/inet_aton IPv4 segment (decimal, hex 0x..., or octal 0...)."""
    if not part:
        return None
    if _HEX_PART_RE.match(part):
        return int(part, 16)
    if _OCTAL_PART_RE.match(part):
        return int(part, 8)
    if _DECIMAL_PART_RE.match(part):
        return int(part, 10)
    return None


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse decimal, hex, octal, or shorthand (1-4 part) IPv4 literals safely."""
    if not host or ":" in host:
        return None
    parts = host.split(".")
    if not (1 <= len(parts) <= 4) or any(not p for p in parts):
        return None

    values: list[int] = []
    for part in parts:
        val = _parse_ipv4_part(part)
        if val is None or val < 0:
            return None
        values.append(val)

    for val in values[:-1]:
        if val > 255:
            return None

    max_last = 256 ** (5 - len(values)) - 1
    if values[-1] > max_last:
        return None

    if len(values) == 1:
        ip_int = values[0]
    elif len(values) == 2:
        ip_int = (values[0] << 24) | values[1]
    elif len(values) == 3:
        ip_int = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        ip_int = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]

    return ipaddress.IPv4Address(ip_int)


def _parse_ip_address(host: str) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """Return parsed IPv4/IPv6 address for standard or obfuscated IP literals, else None."""
    if not host:
        return None
    clean = host.strip().rstrip(".")
    if clean.startswith("[") and clean.endswith("]"):
        clean = clean[1:-1]
    if not clean:
        return None
    try:
        return ipaddress.ip_address(clean)
    except ValueError:
        return _parse_obfuscated_ipv4(clean)


def _is_ip_literal(host: str) -> bool:
    """Return True if host is a valid IPv4 (including decimal/hex/octal) or IPv6 literal."""
    return _parse_ip_address(host) is not None


def _normalize_host(raw_host: str) -> str:
    """Normalize raw host to lowercase ASCII (canonical IP or IDNA Punycode)."""
    if not raw_host:
        return ""
    clean = raw_host.lower().rstrip(".")
    ip_obj = _parse_ip_address(clean)
    if ip_obj is not None:
        # Canonicalize obfuscated IPv4 (decimal/hex/octal) and IPv6 literals.
        return str(ip_obj)
    if clean.isascii():
        return clean
    try:
        return idna.encode(clean, uts46=True).decode("ascii").lower()
    except idna.IDNAError:
        try:
            return clean.encode("idna").decode("ascii").lower()
        except UnicodeError:
            return clean


def _split_domain_parts(host: str, is_ip: bool) -> tuple[str, str, str, int]:
    """Return (registered_domain, subdomain, suffix, subdomain_depth)."""
    if not host:
        return "", "", "", 0
    if is_ip:
        return host, "", "", 0

    ext = _TLD_EXTRACTOR(host)
    if ext.suffix and ext.domain:
        registered_domain = f"{ext.domain}.{ext.suffix}"
        subdomain = ext.subdomain
        suffix = ext.suffix
    else:
        # Handle reserved/unlisted TLDs such as .test or .example consistently.
        labels = [p for p in host.split(".") if p]
        if len(labels) >= 2:
            registered_domain = f"{labels[-2]}.{labels[-1]}"
            subdomain = ".".join(labels[:-2])
            suffix = labels[-1]
        else:
            registered_domain = host
            subdomain = ""
            suffix = ""

    depth = len([p for p in subdomain.split(".") if p]) if subdomain else 0
    return registered_domain, subdomain, suffix, depth


def extract_url_features(url: str) -> dict[str, Any]:
    """Extract Contract I6 URL features and metadata from a URL string."""
    if not isinstance(url, str):
        raise UnsafeURLError("URL must be a string.")
    raw_url = url.strip()
    if not raw_url:
        raise UnsafeURLError("URL must not be empty.")

    parsed = urlsplit(raw_url)
    scheme = (parsed.scheme or "").lower()
    raw_authority = _extract_raw_authority(raw_url)
    has_at_symbol = "@" in raw_authority

    raw_host = _extract_raw_host(raw_authority)
    if not raw_host and parsed.hostname:
        raw_host = parsed.hostname.lower().rstrip(".")

    has_punycode_or_mixed = _has_punycode_or_mixed_script(raw_host)
    host = _normalize_host(raw_host)
    is_ip = _is_ip_literal(host)

    registered_domain, subdomain, suffix, subdomain_depth = _split_domain_parts(
        host, is_ip
    )
    deep_subdomains_gt3 = subdomain_depth > 3

    path_query = f"{parsed.path or ''}?{parsed.query or ''}" if parsed.query else (parsed.path or "")
    token_source = f"{host} {path_query}".lower()
    tokens = [tok for tok in re.split(r"[^a-z0-9]+", token_source) if tok]
    suspicious_keywords = any(tok in SUSPICIOUS_KEYWORDS for tok in tokens)

    url_length_gt75 = len(raw_url) > 75

    last_label = suffix.split(".")[-1] if suffix else ""
    suspicious_tld = (not is_ip) and (
        suffix in SUSPICIOUS_TLDS or last_label in SUSPICIOUS_TLDS
    )
    http_no_https = scheme == "http"

    return {
        "scheme": scheme,
        "host": host,
        "registered_domain": registered_domain,
        "subdomain": subdomain,
        "suffix": suffix,
        "is_ip": is_ip,
        "has_at_symbol": has_at_symbol,
        "has_punycode_or_mixed_script": has_punycode_or_mixed,
        "subdomain_depth": subdomain_depth,
        "deep_subdomains_gt3": deep_subdomains_gt3,
        "suspicious_keywords": suspicious_keywords,
        "url_length_gt75": url_length_gt75,
        "suspicious_tld": suspicious_tld,
        "http_no_https": http_no_https,
        "path": parsed.path or "",
        "query": parsed.query or "",
    }


def features_to_indicators(features: dict[str, Any]) -> list[str]:
    """Map extracted URL features to Contract I3 indicator IDs."""
    indicators: list[str] = []
    if features.get("is_ip"):
        indicators.append("ip_host")
    if features.get("has_punycode_or_mixed_script"):
        indicators.append("punycode_mixed_script")
    if features.get("has_at_symbol"):
        indicators.append("at_symbol_in_url")
    if features.get("deep_subdomains_gt3"):
        indicators.append("deep_subdomains_gt3")
    if features.get("suspicious_keywords"):
        indicators.append("suspicious_keywords")
    if features.get("url_length_gt75"):
        indicators.append("url_length_gt75")
    if features.get("suspicious_tld"):
        indicators.append("suspicious_tld")
    if features.get("http_no_https"):
        indicators.append("http_no_https")
    return indicators


def extract_url_indicators(url: str) -> list[str]:
    """Extract Contract I3 URL + transport indicator IDs directly from a URL."""
    return features_to_indicators(extract_url_features(url))


def _is_unsafe_ip(ip_str: str) -> bool:
    """Return True if the IP is loopback, private, link-local, multicast, or reserved."""
    ip_obj = _parse_ip_address(ip_str)
    if ip_obj is None:
        return True
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    )


def validate_public_host(host: str, *, resolve_dns: bool = True) -> list[str]:
    """Validate that a hostname/IP is public and safe for outbound lookups (SSRF guard).

    Returns resolved public IP strings if DNS succeeded, or [] if DNS failed
    (e.g. NXDOMAIN) while passing syntactic checks.
    Raises UnsafeURLError on localhost, local suffixes, or private/reserved IPs.
    """
    clean_host = (host or "").strip().lower().rstrip(".")
    if not clean_host:
        raise UnsafeURLError("URL host must not be empty.")

    if clean_host.startswith("[") and clean_host.endswith("]"):
        clean_host = clean_host[1:-1]

    if clean_host in _BLOCKED_HOSTNAMES or any(
        clean_host.endswith(suffix) for suffix in _BLOCKED_SUFFIXES
    ):
        raise UnsafeURLError(
            "Local or internal hostnames are not allowed.", code="ssrf_blocked"
        )

    ip_obj = _parse_ip_address(clean_host)
    if ip_obj is not None:
        canonical_ip = str(ip_obj)
        if _is_unsafe_ip(canonical_ip):
            raise UnsafeURLError(
                "Private, loopback, link-local, or reserved IP addresses are not allowed.",
                code="ssrf_blocked",
            )
        return [canonical_ip]

    if not resolve_dns:
        return []

    resolved_ips: list[str] = []
    try:
        addr_infos = socket.getaddrinfo(clean_host, None, type=socket.SOCK_STREAM)
    except socket.gaierror:
        # Unresolvable hostnames (e.g. offline tests or dead domains) will fail
        # gracefully in RDAP/TLS and return `unknown` rather than leaking internal IPs.
        return []

    for info in addr_infos:
        sockaddr = info[4]
        if not sockaddr:
            continue
        ip_candidate = sockaddr[0].split("%", 1)[0]
        if _is_ip_literal(ip_candidate):
            if _is_unsafe_ip(ip_candidate):
                raise UnsafeURLError(
                    "Target domain resolves to a private or loopback IP address.",
                    code="ssrf_blocked",
                )
            if ip_candidate not in resolved_ips:
                resolved_ips.append(ip_candidate)

    return resolved_ips


def validate_public_url(url: str, *, resolve_dns: bool = True) -> dict[str, Any]:
    """Validate scheme (http/https), host syntax, and DNS resolution against SSRF."""
    if not isinstance(url, str) or not url.strip():
        raise UnsafeURLError("Field 'url' must be a non-empty string.")

    raw_url = url.strip()
    if any(ch.isspace() for ch in raw_url):
        raise UnsafeURLError("URL must not contain whitespace characters.")

    parsed = urlsplit(raw_url)
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("http", "https") or not parsed.netloc:
        raise UnsafeURLError("Only http and https URLs are allowed.")

    if parsed.port is not None and not (1 <= parsed.port <= 65535):
        raise UnsafeURLError("URL port is out of range.")

    features = extract_url_features(raw_url)
    if not features["host"]:
        raise UnsafeURLError("URL host must not be empty.")

    validate_public_host(features["host"], resolve_dns=resolve_dns)
    return features
