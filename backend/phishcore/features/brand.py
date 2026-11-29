"""
Owner: Student C (Data, Brands & Evaluation)

What this file does:
    This module checks whether a webpage address or page title/text mentions a known
    brand (like a bank or email provider) while being hosted on an unrelated domain.
    It also includes a similarity/look-alike check to catch clever misspellings,
    homoglyph substitutions, and typosquatting brand names.

Connects with / Outputs:
    - Reads brand list from: data/brands.json
    - Called by: backend/phishcore/__init__.py (for URL brand checks and content
      brand-mismatch checks)
    - Triggers Contract I3 indicator IDs: "brand_in_subdomain_or_path" (+20) and
      "brand_mismatch_content" (+25)

Key beginner rule:
    Always compare against the page's registered domain (e.g. "paypal.com", not
    "paypal.com.evil.tk"), and write unit tests covering official domains (must NOT
    flag), unrelated sites, and deliberate typos/look-alikes (must flag).
"""

from __future__ import annotations

import ipaddress
import json
import re
from difflib import SequenceMatcher
from functools import lru_cache
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import idna
import tldextract

from backend.phishcore.features.url import SUSPICIOUS_TLDS

DEFAULT_BRANDS_PATH = Path(__file__).resolve().parents[3] / "data" / "brands.json"

# Offline PSL extractor so brand.py never triggers network calls.
_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())
_RISKY_CCTLD_EXCEPTIONS: frozenset[str] = SUSPICIOUS_TLDS | frozenset({"pw"})

# Student A confusables + leetspeak tables for visual skeleton normalization.
CONFUSABLES: dict[str, str] = {
    "а": "a", "в": "b", "е": "e", "к": "k", "м": "m", "н": "h", "о": "o", "р": "p",
    "с": "c", "т": "t", "у": "y", "х": "x", "ѕ": "s", "і": "i", "ј": "j", "ԁ": "d",
    "ԝ": "w", "һ": "h", "ӏ": "l", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ν": "v",
    "ο": "o", "ρ": "p", "τ": "t", "υ": "u", "χ": "x", "ɡ": "g", "ı": "i", "ł": "l",
    "à": "a", "á": "a", "â": "a", "ä": "a", "é": "e", "è": "e", "ê": "e", "ë": "e",
    "í": "i", "ì": "i", "î": "i", "ï": "i", "ó": "o", "ò": "o", "ô": "o", "ö": "o",
    "ú": "u", "ù": "u", "û": "u", "ü": "u", "ç": "c", "ñ": "n",
}
LEET: dict[str, str] = {
    "0": "o", "1": "l", "3": "e", "4": "a", "5": "s", "7": "t", "8": "b",
    "@": "a", "$": "s", "¡": "i",
}
_SKELETON_TRANS = str.maketrans({**CONFUSABLES, **LEET})


def _skeleton(text: str) -> str:
    """Normalize confusable Unicode homoglyphs and leetspeak to a canonical visual skeleton."""
    norm = text.lower().translate(_SKELETON_TRANS)
    return norm.replace("rn", "m").replace("vv", "w")


_normalize_skeleton = _skeleton


def _damerau_levenshtein(a: str, b: str) -> int:
    """Compute optimal string alignment (restricted Damerau-Levenshtein) distance."""
    if a == b:
        return 0
    la, lb = len(a), len(b)
    if la == 0:
        return lb
    if lb == 0:
        return la
    dp = [[0] * (lb + 1) for _ in range(la + 1)]
    for i in range(la + 1):
        dp[i][0] = i
    for j in range(lb + 1):
        dp[0][j] = j
    for i in range(1, la + 1):
        for j in range(1, lb + 1):
            cost = 0 if a[i - 1] == b[j - 1] else 1
            dp[i][j] = min(
                dp[i - 1][j] + 1,
                dp[i][j - 1] + 1,
                dp[i - 1][j - 1] + cost,
            )
            if (
                i > 1
                and j > 1
                and a[i - 1] == b[j - 2]
                and a[i - 2] == b[j - 1]
            ):
                dp[i][j] = min(dp[i][j], dp[i - 2][j - 2] + cost)
    return dp[la][lb]


@lru_cache(maxsize=4)
def _load_brands_cached(path_str: str) -> tuple[dict[str, Any], ...]:
    path = Path(path_str)
    if not path.exists():
        return ()
    data = json.loads(path.read_text(encoding="utf-8"))
    raw_brands = data.get("brands", [])
    normalized: list[dict[str, Any]] = []
    for entry in raw_brands:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name", "")).strip().lower()
        if not name:
            continue
        official = tuple(
            str(d).strip().lower() for d in entry.get("official_domains", []) if str(d).strip()
        )
        keywords = tuple(
            str(k).strip().lower() for k in entry.get("keywords", []) if str(k).strip()
        )
        lookalikes = tuple(
            str(p).strip().lower() for p in entry.get("lookalike_patterns", []) if str(p).strip()
        )
        normalized.append(
            {
                "name": name,
                "official_domains": official,
                "keywords": keywords or (name,),
                "lookalike_patterns": lookalikes,
            }
        )
    return tuple(normalized)


def load_brands(path: Path | str | None = None) -> list[dict[str, Any]]:
    """Load curated brand definitions from data/brands.json."""
    target = str(Path(path) if path is not None else DEFAULT_BRANDS_PATH)
    return [dict(item) for item in _load_brands_cached(target)]


def _decode_idna_host(host: str) -> str:
    """Decode Punycode (xn--) labels to Unicode for homoglyph inspection."""
    if "xn--" not in host:
        return host
    labels: list[str] = []
    for label in host.split("."):
        if label.startswith("xn--"):
            try:
                labels.append(idna.decode(label))
            except idna.IDNAError:
                labels.append(label)
        else:
            labels.append(label)
    return ".".join(labels)


def _extract_host_and_registered_domain(url: str) -> tuple[str, str, str]:
    """Return (host, registered_domain, subdomain) in lowercase."""
    parsed = urlparse(url.strip())
    host = (parsed.hostname or "").strip().lower().rstrip(".")
    if not host:
        return "", "", ""

    try:
        ipaddress.ip_address(host)
        reg_domain = host
        subdomain = ""
    except ValueError:
        ext = _EXTRACTOR(host)
        if ext.domain and ext.suffix:
            reg_domain = f"{ext.domain}.{ext.suffix}".lower()
            subdomain = ext.subdomain.lower()
        else:
            reg_domain = host
            subdomain = ""

    return host, reg_domain, subdomain


def _is_official_domain(registered_domain: str, brand: dict[str, Any]) -> bool:
    """Return True if registered_domain belongs to the brand's official domains or safe ccTLD."""
    reg = registered_domain.strip().lower()
    if not reg:
        return False
    official = brand.get("official_domains", ())
    for dom in official:
        dom_l = dom.lower()
        if reg == dom_l or reg.endswith("." + dom_l):
            return True
        # Also allow official_domains that include a subdomain like accounts.google.com
        ext = _EXTRACTOR(dom_l)
        if ext.domain and ext.suffix and f"{ext.domain}.{ext.suffix}" == reg:
            return True

    # Safe 2-letter ccTLD official matching (e.g., amazon.fr, paypal.de), excluding risky TLDs.
    reg_ext = _EXTRACTOR(reg)
    domain_label = reg_ext.domain.lower()
    suffix = reg_ext.suffix.lower()
    last_tld = suffix.split(".")[-1] if suffix else ""
    if (
        domain_label
        and len(last_tld) == 2
        and last_tld.isalpha()
        and last_tld not in _RISKY_CCTLD_EXCEPTIONS
    ):
        brand_tokens = {brand["name"]} | {
            kw for kw in brand.get("keywords", ()) if " " not in kw and "-" not in kw
        }
        if domain_label in brand_tokens:
            return True

    return False


def _match_token_or_phrase(
    text: str,
    tokens: list[str],
    brand: dict[str, Any],
    *,
    allow_substring: bool = False,
    allow_fuzzy: bool = False,
) -> dict[str, str] | None:
    """Check if text/tokens mention or imitate a brand keyword or lookalike."""
    brand_name = brand["name"]

    # 1. Explicit lookalike patterns (exact token match, or substring in host only)
    for pattern in brand.get("lookalike_patterns", ()):
        if pattern in tokens or (allow_substring and len(pattern) >= 6 and pattern in text):
            return {"brand": brand_name, "token": pattern, "match_type": "lookalike_pattern"}

    # 2. Exact keyword / phrase match
    for kw in brand.get("keywords", ()):
        if " " in kw or "-" in kw:
            if re.search(rf"(?<![a-z0-9]){re.escape(kw)}(?![a-z0-9])", text):
                return {"brand": brand_name, "token": kw, "match_type": "keyword_phrase"}
            collapsed = re.sub(r"[\s\-]+", "", kw)
            if collapsed in tokens or (allow_substring and len(collapsed) >= 6 and collapsed in text):
                return {"brand": brand_name, "token": collapsed, "match_type": "keyword_collapsed"}
        else:
            if kw in tokens:
                return {"brand": brand_name, "token": kw, "match_type": "keyword_token"}
            if allow_substring and len(kw) >= 6 and kw in text:
                return {"brand": brand_name, "token": kw, "match_type": "keyword_substring"}

    if not allow_fuzzy:
        return None

    # 3. Algorithmic skeleton / homoglyph & length-gated fuzzy check (host tokens only).
    canonical_targets = [
        kw for kw in brand.get("keywords", ()) if " " not in kw and "-" not in kw and len(kw) >= 5
    ]
    if len(brand_name) >= 5 and brand_name not in canonical_targets:
        canonical_targets.append(brand_name)

    for tok in tokens:
        if len(tok) < 5:
            continue
        tok_skel = _skeleton(tok)
        for target in canonical_targets:
            target_skel = _skeleton(target)
            if tok_skel == target_skel and tok != target:
                return {"brand": brand_name, "token": tok, "match_type": "homoglyph_skeleton"}
            if len(target_skel) >= 6 and target_skel in tok_skel and tok != target:
                return {"brand": brand_name, "token": tok, "match_type": "homoglyph_skeleton_substring"}

            # Visual i/l swaps on skeletons (e.g., paypai vs paypal)
            tok_il = tok_skel.replace("i", "l")
            target_il = target_skel.replace("i", "l")
            if tok_il == target_il and tok != target:
                return {"brand": brand_name, "token": tok, "match_type": "homoglyph_il"}

            # Length-gated fuzzy match only on >=6-char canonical brand names to avoid
            # false positives on short common words like mail/gmail, apply/apple, stream/steam.
            if len(target_skel) < 6:
                continue
            if abs(len(tok_skel) - len(target_skel)) <= 2:
                ratio = SequenceMatcher(None, tok_skel, target_skel).ratio()
                max_dist = 1 if len(target_skel) <= 7 else 2
                dist = _damerau_levenshtein(tok_skel, target_skel)
                if ratio >= 0.8 and 0 < dist <= max_dist:
                    return {"brand": brand_name, "token": tok, "match_type": f"edit_distance_{dist}"}

    return None


def check_url_brand(
    url: str,
    registered_domain: str | None = None,
    brands: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Detect known brand mentions or lookalikes in URL subdomain, path, or non-official domain.

    Triggers Contract I3 indicator ID: ``brand_in_subdomain_or_path``.
    """
    brand_list = brands if brands is not None else load_brands()
    host, extracted_reg, subdomain = _extract_host_and_registered_domain(url)
    reg_domain = (registered_domain or extracted_reg).strip().lower()

    parsed = urlparse(url.strip())
    path_and_query = f"{parsed.path or ''} {parsed.query or ''}".lower().strip()

    # Separate host surface (runs skeleton/fuzzy/long-substring checks) from path/query
    # surface (runs exact token/phrase/lookalike token checks to prevent /purchase/ -> chase FPs).
    reg_label = reg_domain.split(".")[0] if reg_domain else ""
    decoded_host = _decode_idna_host(host) if host else ""
    host_surface = f"{subdomain} {reg_label} {decoded_host}".strip().lower()
    if not host_surface and host:
        host_surface = host
    host_tokens = re.findall(r"[^\W_]+", host_surface)
    path_tokens = re.findall(r"[^\W_]+", path_and_query) if path_and_query else []

    matched_brands: list[str] = []
    lookalike_matches: list[dict[str, str]] = []

    for brand in brand_list:
        if _is_official_domain(reg_domain, brand):
            continue
        match = _match_token_or_phrase(
            host_surface,
            host_tokens,
            brand,
            allow_substring=True,
            allow_fuzzy=True,
        )
        if match is None and path_and_query:
            match = _match_token_or_phrase(
                path_and_query,
                path_tokens,
                brand,
                allow_substring=False,
                allow_fuzzy=False,
            )
        if match is not None:
            matched_brands.append(brand["name"])
            lookalike_matches.append(match)

    triggered = len(matched_brands) > 0
    return {
        "indicators": ["brand_in_subdomain_or_path"] if triggered else [],
        "brand_in_subdomain_or_path": triggered,
        "matched_brands": sorted(set(matched_brands)),
        "lookalike_matches": lookalike_matches,
    }


def check_content_brand(
    registered_domain: str,
    signals: dict[str, Any] | None = None,
    brands: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Detect brand impersonation in page title or Contract I2 brand_hits vs registered_domain.

    Triggers Contract I3 indicator ID: ``brand_mismatch_content``.
    """
    brand_list = brands if brands is not None else load_brands()
    reg_domain = (registered_domain or "").strip().lower()
    sigs = signals if isinstance(signals, dict) else {}

    title = str(sigs.get("title") or "").strip().lower()
    raw_hits = sigs.get("brand_hits") or []
    brand_hits = [str(h).strip().lower() for h in raw_hits if str(h).strip()] if isinstance(raw_hits, list) else []

    matched_brands: list[str] = []
    lookalike_matches: list[dict[str, str]] = []

    # 1. Check Contract I2 brand_hits against curated brands & registered domain
    reg_sld = reg_domain.split(".")[0] if reg_domain else ""
    known_by_key: dict[str, dict[str, Any]] = {}
    for brand in brand_list:
        known_by_key[brand["name"]] = brand
        known_by_key[re.sub(r"[\s\-]+", "", brand["name"])] = brand
        for kw in brand.get("keywords", ()):
            known_by_key[kw] = brand
            collapsed_kw = re.sub(r"[\s\-]+", "", kw)
            if collapsed_kw:
                known_by_key[collapsed_kw] = brand

    for hit in brand_hits:
        collapsed_hit = re.sub(r"[\s\-]+", "", hit)
        brand = known_by_key.get(hit) or known_by_key.get(collapsed_hit)
        if brand is not None:
            if not _is_official_domain(reg_domain, brand):
                matched_brands.append(brand["name"])
                lookalike_matches.append(
                    {"brand": brand["name"], "token": hit, "match_type": "content_brand_hit"}
                )
        else:
            # Fallback for synthetic/unlisted brand_hits passed in signals
            hit_clean = re.sub(r"[^a-z0-9]", "", hit)
            if len(hit_clean) >= 3 and hit_clean != reg_sld and hit_clean not in reg_domain:
                matched_brands.append(hit)
                lookalike_matches.append(
                    {"brand": hit, "token": hit, "match_type": "content_brand_hit_unlisted"}
                )

    # 2. Check page title against brands.json (exact token/phrase/lookalike, no fuzzy FPs)
    if title:
        title_tokens = re.findall(r"[^\W_]+", title)
        for brand in brand_list:
            if _is_official_domain(reg_domain, brand):
                continue
            match = _match_token_or_phrase(
                title,
                title_tokens,
                brand,
                allow_substring=False,
                allow_fuzzy=False,
            )
            if match is not None:
                matched_brands.append(brand["name"])
                lookalike_matches.append(match)

    triggered = len(matched_brands) > 0
    return {
        "indicators": ["brand_mismatch_content"] if triggered else [],
        "brand_mismatch_content": triggered,
        "matched_brands": sorted(set(matched_brands)),
        "lookalike_matches": lookalike_matches,
    }


def check_brand(
    url: str,
    signals: dict[str, Any] | None = None,
    registered_domain: str | None = None,
    brands: list[dict[str, Any]] | None = None,
) -> dict[str, Any]:
    """Run both URL and content brand checks, returning combined Contract I3 indicator IDs."""
    brand_list = brands if brands is not None else load_brands()
    _, extracted_reg, _ = _extract_host_and_registered_domain(url)
    reg_domain = (registered_domain or extracted_reg).strip().lower()

    url_res = check_url_brand(url, registered_domain=reg_domain, brands=brand_list)
    content_res = check_content_brand(reg_domain, signals=signals, brands=brand_list)

    indicators: list[str] = []
    if url_res["brand_in_subdomain_or_path"]:
        indicators.append("brand_in_subdomain_or_path")
    if content_res["brand_mismatch_content"]:
        indicators.append("brand_mismatch_content")

    return {
        "indicators": indicators,
        "brand_in_subdomain_or_path": url_res["brand_in_subdomain_or_path"],
        "brand_mismatch_content": content_res["brand_mismatch_content"],
        "matched_brands": sorted(set(url_res["matched_brands"]) | set(content_res["matched_brands"])),
        "lookalike_matches": url_res["lookalike_matches"] + content_res["lookalike_matches"],
    }
