"""
Owner: Student A (Browser Extension & Page Signals)

What this file does:
    This Python module turns the raw webpage clues collected by extension/content.js
    (Contract I2) into clean detection indicators for the backend scoring engine.
    For example, it checks whether a password field is present, whether a form sends
    data to a different domain, whether there are hidden iframes, and whether more
    than half of the page's links go to outside websites.

Connects with / Outputs:
    - Input: Contract I2 signals dictionary from extension/content.js (and page domain)
    - Called by: backend/phishcore/__init__.py (owned by Student B)
    - Output: Triggered indicator IDs from Contract I3 (e.g., "has_password_field",
      "form_third_party", "hidden_iframe_or_trick", "offdomain_links_gt_50pct")
    - Tested by: tests/test_content.py

Key beginner rule:
    Only return official indicator IDs listed in docs/interfaces/I3_indicators_weights.md
    (do not invent new ID names here). Safely handle missing or unexpected values in
    the signals dictionary so malformed input never crashes the backend.
"""

from __future__ import annotations

import math
import re
from html.parser import HTMLParser
from typing import Any
from urllib.parse import urljoin, urlparse

import tldextract

_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())

MAX_TITLE_LENGTH = 500
OFFDOMAIN_LINK_THRESHOLD = 0.50


def _to_bool(value: Any, default: bool = False) -> bool:
    """Safely convert common boolean representations without raising."""
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        if isinstance(value, float) and (math.isnan(value) or math.isinf(value)):
            return default
        return value != 0
    if isinstance(value, str):
        lowered = value.strip().lower()
        if lowered in {"true", "1", "yes"}:
            return True
        if lowered in {"false", "0", "no", ""}:
            return False
    return default


def _to_nonneg_int(value: Any, default: int = 0) -> int:
    """Safely parse a non-negative integer, rejecting booleans and NaN/Inf."""
    if isinstance(value, bool):
        return default
    if isinstance(value, int):
        return max(0, value)
    if isinstance(value, float):
        if math.isnan(value) or math.isinf(value):
            return default
        return max(0, int(value))
    if isinstance(value, str):
        try:
            parsed = int(value.strip())
            return max(0, parsed)
        except ValueError:
            return default
    return default


def _to_ratio(value: Any, default: float = 0.0) -> float:
    """Safely parse a float ratio clamped to [0.0, 1.0]."""
    if isinstance(value, bool):
        return default
    try:
        parsed = float(value)
    except (TypeError, ValueError):
        return default
    if math.isnan(parsed) or math.isinf(parsed):
        return default
    return max(0.0, min(1.0, parsed))


def _normalize_host(raw: str) -> str:
    """Extract a clean lowercase hostname from a host, host:port, or URL string."""
    text = raw.strip().lower()
    if not text:
        return ""
    if "://" in text:
        parsed = urlparse(text)
        host = (parsed.hostname or "").strip().lower()
        return host.rstrip(".")
    # Strip path/query/fragment if accidentally included without scheme
    text = text.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in text:
        text = text.rsplit("@", 1)[-1]
    if text.startswith("[") and "]" in text:
        host = text[1 : text.index("]")]
        return host.lower().rstrip(".")
    # Strip :port for single-colon host:port
    if text.count(":") == 1:
        text = text.split(":", 1)[0]
    return text.strip().lower().rstrip(".")


def _to_string_list(value: Any, *, as_hosts: bool = False) -> list[str]:
    """Safely convert a list/tuple/set of items into deduplicated lowercase strings."""
    if not isinstance(value, (list, tuple, set)):
        return []
    seen: set[str] = set()
    result: list[str] = []
    for item in value:
        if not isinstance(item, str):
            continue
        cleaned = _normalize_host(item) if as_hosts else item.strip().lower()
        if cleaned and cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def extract_registered_domain(host_or_url: str) -> str:
    """Return the PSL registered domain, falling back to full host for .test/IPs."""
    if not isinstance(host_or_url, str) or not host_or_url.strip():
        return ""
    host = _normalize_host(host_or_url)
    if not host:
        return ""
    extracted = _EXTRACTOR(host)
    top_domain = getattr(extracted, "top_domain_under_public_suffix", "") or ""
    return top_domain.lower() if top_domain else host


def normalize_signals(signals: dict[str, Any] | None) -> dict[str, Any]:
    """Normalize raw or partial Contract I2 signals into safe typed defaults."""
    raw = signals if isinstance(signals, dict) else {}

    title_raw = raw.get("title", "")
    title = title_raw.strip()[:MAX_TITLE_LENGTH] if isinstance(title_raw, str) else ""

    normalized: dict[str, Any] = {
        "has_password_field": _to_bool(raw.get("has_password_field"), default=False),
        "form_action_domains": _to_string_list(raw.get("form_action_domains"), as_hosts=True),
        "title": title,
        "brand_hits": _to_string_list(raw.get("brand_hits"), as_hosts=False),
        "hidden_iframes": _to_nonneg_int(raw.get("hidden_iframes"), default=0),
        "offdomain_link_ratio": _to_ratio(raw.get("offdomain_link_ratio"), default=0.0),
    }

    # Optional structural DOM trick fields supported gracefully if supplied
    if "has_hidden_iframe" in raw:
        normalized["has_hidden_iframe"] = _to_bool(raw.get("has_hidden_iframe"), default=False)
    if "meta_refresh" in raw:
        normalized["meta_refresh"] = _to_bool(raw.get("meta_refresh"), default=False)
    if "right_click_blocked" in raw:
        normalized["right_click_blocked"] = _to_bool(raw.get("right_click_blocked"), default=False)
    if "num_external_scripts" in raw:
        normalized["num_external_scripts"] = _to_nonneg_int(
            raw.get("num_external_scripts"), default=0
        )
    if "text_keywords" in raw:
        normalized["text_keywords"] = _to_string_list(raw.get("text_keywords"), as_hosts=False)

    return normalized


def _same_brand_ecosystem(page_reg: str, target_reg: str) -> bool:
    """Return True when page_reg and target_reg are both official domains of one brand."""
    if not page_reg or not target_reg:
        return False
    try:
        from backend.phishcore.features.brand import _is_official_domain, load_brands
    except ImportError:
        return False

    for brand in load_brands():
        if _is_official_domain(page_reg, brand) and _is_official_domain(target_reg, brand):
            return True
    return False


def has_third_party_form(
    form_action_domains: list[str],
    registered_domain: str = "",
    page_url: str = "",
) -> bool:
    """Return True if any form submits to an unrelated external registered domain."""
    if not form_action_domains:
        return False

    page_reg = ""
    if isinstance(registered_domain, str) and registered_domain.strip():
        page_reg = extract_registered_domain(registered_domain)
    elif isinstance(page_url, str) and page_url.strip():
        page_reg = extract_registered_domain(page_url)

    for domain in form_action_domains:
        target_reg = extract_registered_domain(domain)
        if not target_reg:
            continue
        if not page_reg:
            # Per Contract I2, form_action_domains is empty when all actions are same-origin.
            return True
        if target_reg != page_reg and not _same_brand_ecosystem(page_reg, target_reg):
            return True
    return False


def extract_content_indicators(
    signals: dict[str, Any] | None,
    registered_domain: str = "",
    page_url: str = "",
) -> list[str]:
    """Map Contract I2 signals to Contract I3 content indicator IDs."""
    norm = normalize_signals(signals)
    indicators: list[str] = []

    if norm["has_password_field"]:
        indicators.append("has_password_field")

    if has_third_party_form(
        norm["form_action_domains"],
        registered_domain=registered_domain,
        page_url=page_url,
    ):
        indicators.append("form_third_party")

    has_hidden_or_trick = (
        norm["hidden_iframes"] > 0
        or bool(norm.get("has_hidden_iframe", False))
        or bool(norm.get("meta_refresh", False))
        or bool(norm.get("right_click_blocked", False))
    )
    if has_hidden_or_trick:
        indicators.append("hidden_iframe_or_trick")

    if norm["offdomain_link_ratio"] > OFFDOMAIN_LINK_THRESHOLD:
        indicators.append("offdomain_links_gt_50pct")

    return indicators


class _SignalHTMLParser(HTMLParser):
    """Lightweight stdlib HTML parser extracting Contract I2 signals safely."""

    def __init__(self, page_url: str = "") -> None:
        super().__init__(convert_charrefs=True)
        self.page_url = page_url
        self.page_host = _normalize_host(page_url)
        self.page_reg = extract_registered_domain(page_url)
        self.has_password_field = False
        self.form_action_domains: list[str] = []
        self._seen_form_domains: set[str] = set()
        self._in_title = False
        self._title_parts: list[str] = []
        self.hidden_iframes = 0
        self.total_links = 0
        self.offdomain_links = 0
        self.meta_refresh = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_lower = tag.lower()
        attr_map = {k.lower(): (v or "") for k, v in attrs}

        if tag_lower == "title":
            self._in_title = True
            return

        if tag_lower == "input":
            input_type = attr_map.get("type", "").strip().lower()
            autocomplete = attr_map.get("autocomplete", "").strip().lower()
            if input_type == "password" or autocomplete in {"current-password", "new-password"}:
                self.has_password_field = True
            return

        if tag_lower == "form":
            action = attr_map.get("action", "").strip()
            if action and not action.startswith(("#", "javascript:", "mailto:", "data:")):
                resolved = urljoin(self.page_url, action) if self.page_url else action
                parsed = urlparse(resolved)
                if parsed.scheme in ("http", "https") and parsed.hostname:
                    host = parsed.hostname.strip().lower().rstrip(".")
                    target_reg = extract_registered_domain(host)
                    if not self.page_reg or (target_reg and target_reg != self.page_reg):
                        if host not in self._seen_form_domains:
                            self._seen_form_domains.add(host)
                            self.form_action_domains.append(host)
            return

        if tag_lower == "iframe":
            if self._is_hidden_iframe(attr_map):
                self.hidden_iframes += 1
            return

        if tag_lower == "a":
            href = attr_map.get("href", "").strip()
            if href and not href.startswith(("#", "javascript:", "mailto:", "tel:", "data:")):
                resolved = urljoin(self.page_url, href) if self.page_url else href
                parsed = urlparse(resolved)
                if parsed.scheme in ("http", "https") and parsed.hostname:
                    self.total_links += 1
                    link_reg = extract_registered_domain(parsed.hostname)
                    if self.page_reg and link_reg and link_reg != self.page_reg:
                        self.offdomain_links += 1
            return

        if tag_lower == "meta":
            if attr_map.get("http-equiv", "").strip().lower() == "refresh":
                self.meta_refresh = True

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "title":
            self._in_title = False

    def handle_data(self, data: str) -> None:
        if self._in_title and data:
            self._title_parts.append(data)

    @staticmethod
    def _is_hidden_iframe(attrs: dict[str, str]) -> bool:
        if "hidden" in attrs:
            return True
        style = attrs.get("style", "").lower()
        if re.search(r"display\s*:\s*none|visibility\s*:\s*hidden|opacity\s*:\s*0(?:\.0+)?\b", style):
            return True
        for dim in ("width", "height"):
            raw_dim = attrs.get(dim, "").strip().lower().rstrip("px")
            if raw_dim.isdigit() and int(raw_dim) <= 2:
                return True
        return False


def extract_signals_from_html(html: str, page_url: str = "") -> dict[str, Any]:
    """Extract Contract I2 signals from offline HTML for snapshot/evaluation tooling."""
    if not isinstance(html, str) or not html:
        return normalize_signals(None)

    parser = _SignalHTMLParser(page_url=page_url)
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        return normalize_signals(None)

    ratio = (
        round(parser.offdomain_links / parser.total_links, 4)
        if parser.total_links > 0
        else 0.0
    )
    title = " ".join("".join(parser._title_parts).split())[:MAX_TITLE_LENGTH]
    return normalize_signals(
        {
            "has_password_field": parser.has_password_field,
            "form_action_domains": parser.form_action_domains,
            "title": title,
            "brand_hits": [],
            "hidden_iframes": parser.hidden_iframes,
            "offdomain_link_ratio": ratio,
        }
    )
