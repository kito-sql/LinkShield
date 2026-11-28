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


from datetime import datetime, timezone
import requests

from backend.phishcore.features.url import get_registered_domain, parse_url

RDAP_TIMEOUT = 3


def classify_domain_age(registration_date, today=None):
    """Classify a domain according to its registration age."""

    if registration_date is None:
        return "unknown"

    if registration_date.tzinfo is None:
        registration_date = registration_date.replace(
            tzinfo=timezone.utc
        )

    if today is None:
        today = datetime.now(timezone.utc)

    if today.tzinfo is None:
        today = today.replace(tzinfo=timezone.utc)

    age_days = (today - registration_date).days

    if age_days < 0:
        return "unknown"
    elif age_days < 30:
        return "under_30_days"
    elif age_days <= 180:
        return "30_to_180_days"
    else:
        return "over_180_days"



def normalize_whois_date(value):
    """Turn a WHOIS date value into one timezone-aware datetime, or None."""

    if isinstance(value, (list, tuple)):
        dates = [d for d in value if isinstance(d, datetime)]

        if not dates:
            return None

        dates = [
            d if d.tzinfo else d.replace(tzinfo=timezone.utc)
            for d in dates
        ]
        return min(dates)

    if isinstance(value, datetime):
        if value.tzinfo is None:
            return value.replace(tzinfo=timezone.utc)
        return value

    return None


def get_registration_date_rdap(domain):
    """Retrieve the registration date using RDAP."""

    try:
        response = requests.get(
            f"https://rdap.org/domain/{domain}",
            timeout=RDAP_TIMEOUT
        )

        response.raise_for_status()
        data = response.json()

        for event in data.get("events", []):
            if event.get("eventAction") == "registration":
                date_text = event.get("eventDate")

                if date_text:
                    return datetime.fromisoformat(
                        date_text.replace("Z", "+00:00")
                    )

    except (requests.RequestException, ValueError, TypeError):
        return None

    return None


def get_registration_date_whois(domain):
    """Retrieve the registration date using classic WHOIS (fallback)."""

    try:
        import whois

        record = whois.whois(domain)
        return normalize_whois_date(record.creation_date)

    except Exception:
        return None

def check_domain_age(url):
    """Check domain registration age using RDAP."""

    parsed = parse_url(url)
    domain = get_registered_domain(parsed["host"])

    if not domain:
        return {
            "domain": None,
            "age_category": "unknown",
            "registration_date": None
        }

    
    registration_date = get_registration_date_rdap(domain)
    
    if registration_date is None:
        registration_date = get_registration_date_whois(domain)

    return {
        "domain": domain,
        "age_category": classify_domain_age(registration_date),
        "registration_date": (
            registration_date.isoformat()
            if registration_date else None
        )
    }
