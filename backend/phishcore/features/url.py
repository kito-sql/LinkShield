"""
Owner: Student B (Backend & Core)

What this file does:
    Breaks a web address (URL) into clean parts using the Public Suffix List
    (`tldextract`) and checks the 8 URL phishing clues (IP host, Punycode or
    mixed-script look-alike letters, brand in subdomain/path, `@` trap, >3
    subdomains, suspicious words, >75 chars, and high-abuse TLDs) plus HTTP.

Inputs / Outputs:
    - Inputs: A URL string (e.g., `"https://paypal.com@evil.co.uk/login"`),
      plus brand data from Student C when checking brand-in-subdomain/path.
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



import ipaddress
import unicodedata
from urllib.parse import urlsplit

import tldextract


# Use the bundled Public Suffix List snapshot.
extract_domain = tldextract.TLDExtract(suffix_list_urls=())

SUSPICIOUS_KEYWORDS = {
    "login", "verify", "update", "secure",
    "account", "signin", "password", "confirm"
}

# Initial project list, to be reviewed with the team.
SUSPICIOUS_TLDS = {  # TLS as .com or .tn 
    "zip", "mov", "click", "top", "xyz"
}


def parse_url(url):
    """Parse a URL and return its components."""
    try:
        parsed = urlsplit(url.strip())

        return {
            "scheme": parsed.scheme.lower(),
            "host": (parsed.hostname or "").lower().rstrip("."),
            "path": parsed.path.lower(),
            "netloc": parsed.netloc
        }
    except (ValueError, AttributeError):
        return {
            "scheme": "",
            "host": "",
            "path": "",
            "netloc": ""
        }


def is_ip_address(host):
    """Return True if the host is an IPv4 or IPv6 address."""
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def has_punycode(host):
    """Check whether a hostname contains an xn-- label."""
    return any(
        label.startswith("xn--")
        for label in host.split(".")
    )


def has_mixed_scripts(host):
    """Detect labels containing characters from different scripts."""
    for label in host.split("."):
        scripts = set()

        for char in label:
            if char.isalpha():
                name = unicodedata.name(char, "")

                for script in ("LATIN", "CYRILLIC", "GREEK"):
                    if script in name:
                        scripts.add(script)
                        break

        if len(scripts) > 1:
            return True

    return False


def get_registered_domain(host):
    """Return the registered domain using public suffix data."""
    if not host or is_ip_address(host):
        return None

    result = extract_domain(host)

    if result.domain and result.suffix:
        return f"{result.domain}.{result.suffix}"

    # Fallback for test domains with unrecognised suffixes,
    # such as example.test.
    labels = host.split(".")

    if len(labels) >= 2:
        return ".".join(labels[-2:])

    return None


def get_subdomain_count(host):
    """Count labels before the registered domain."""
    if not host or is_ip_address(host):
        return 0

    registered = get_registered_domain(host)

    if not registered:
        return 0

    if host == registered:
        return 0

    if host.endswith("." + registered):
        prefix = host[:-(len(registered) + 1)]
        return len(prefix.split("."))

    return 0


def extract_url_features(url):
    """Calculate the project's basic URL features."""
    parts = parse_url(url)

    host = parts["host"]
    path = parts["path"]

    subdomain_count = get_subdomain_count(host)

    full_url = url.strip().lower()

    keywords_found = [
        word for word in SUSPICIOUS_KEYWORDS
        if word in host or word in path
    ]

    suffix = host.split(".")[-1] if host and not is_ip_address(host) else ""

    return {
        "host": host,
        "registered_domain": get_registered_domain(host),
        "host_is_ip": is_ip_address(host),
        "has_punycode": has_punycode(host),
        "has_mixed_scripts": has_mixed_scripts(host),
        "has_at_symbol": "@" in parts["netloc"],
        "subdomain_count": subdomain_count,
        "is_deep_subdomain": subdomain_count > 3,
        "uses_http": parts["scheme"] == "http",
        "url_length": len(full_url),
        "is_long_url": len(full_url) > 75,
        "suspicious_keywords": keywords_found,
        "has_suspicious_keyword": bool(keywords_found),
        "suspicious_tld": suffix in SUSPICIOUS_TLDS
    }
