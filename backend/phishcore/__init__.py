"""
Owner: Student B (Backend & Core)

What this file does:
    This is the main coordinator of LinkShield's shared analysis library
    (`phishcore`), implementing Contract I4 (`analyze(url, signals, options)`).
    It brings together Student B's URL, domain age, and HTTPS certificate
    checks, Student A's page content rules (`features/content.py`), and
    Student C's brand checks (`features/brand.py`) and scoring engine
    (`scoring/rules.py`).

Inputs / Outputs:
    - Inputs: A target `url` string, optional page `signals` from the browser
      (Contract I2), and optional `options` (such as `offline=True` for saved
      snapshot tests or `use_allowlist=True/False`).
    - Outputs: A Contract I1 dictionary containing `score` (0-100), `level`
      ("low", "suspicious", or "likely_phishing"), sorted `reasons`, `unknown`
      (checks that failed or timed out), `model_proba`, and `took_ms`.

Important beginner rule / pitfall:
    Keep `phishcore` as the ONE TRUE SCORER! Both the live Flask server
    (`backend/app.py`) and Student C's offline evaluator (`eval/run_eval.py`)
    must call `phishcore.analyze()` so live protection and offline test scores
    never drift apart. Also, in `offline=True` mode, make zero network calls.
"""

from __future__ import annotations

import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend.phishcore.features.tls_check import check_tls
from backend.phishcore.features.url import (
    UnsafeURLError,
    extract_url_features,
    features_to_indicators,
    validate_public_url,
)
from backend.phishcore.features.whois_age import check_domain_age

try:
    from backend.phishcore.features.content import (
        extract_content_indicators,
        normalize_signals,
    )
except ImportError:  # pragma: no cover - fallback only if sibling stub missing
    def normalize_signals(signals: dict[str, Any] | None) -> dict[str, Any]:
        return signals if isinstance(signals, dict) else {}

    def extract_content_indicators(
        signals: dict[str, Any] | None,
        registered_domain: str = "",
        page_url: str = "",
    ) -> list[str]:
        _ = (signals, registered_domain, page_url)
        return []

try:
    from backend.phishcore.features.brand import check_brand
except ImportError:  # pragma: no cover - fallback only if sibling stub missing
    def check_brand(
        url: str,
        signals: dict[str, Any] | None = None,
        registered_domain: str | None = None,
    ) -> dict[str, Any]:
        _ = (url, signals, registered_domain)
        return {"indicators": []}

try:
    from backend.phishcore.scoring.rules import score_indicators
except ImportError:  # pragma: no cover - fallback only if sibling stub missing
    def score_indicators(
        triggered_indicators: list[str],
        registered_domain: str = "",
        use_allowlist: bool = True,
    ) -> dict[str, Any]:
        _ = (triggered_indicators, registered_domain, use_allowlist)
        return {
            "score": 0,
            "level": "low",
            "reasons": [],
            "combo_bonus_applied": False,
            "allowlist_applied": False,
            "triggered_indicators": [],
        }

_LAST_META_LOCAL = threading.local()


def get_last_analysis_meta() -> dict[str, Any] | None:
    """Return internal telemetry metadata for the most recent analyze() call on this thread."""
    return getattr(_LAST_META_LOCAL, "meta", None)


def _compute_optional_model_proba(
    url: str,
    registered_domain: str,
    norm_signals: dict[str, Any],
    whois_res: dict[str, Any],
    tls_res: dict[str, Any],
) -> float | None:
    """Optionally compute ML probability when `options['use_ml']` is True."""
    try:
        from eval.ml import load_model, predict_proba
    except Exception:
        return None

    model = load_model()
    if model is None:
        return None

    record = {
        "url": url,
        "registered_domain": registered_domain,
        "signals": norm_signals,
        "offline_facts": {
            "domain_age_days": whois_res.get("domain_age_days"),
            "whois_status": whois_res.get("whois_status", "unknown"),
            "tls_valid": tls_res.get("tls_valid"),
            "tls_age_days": tls_res.get("tls_age_days"),
            "tls_status": tls_res.get("tls_status", "unknown"),
        },
    }
    try:
        return float(predict_proba(record, model))
    except Exception:
        return None


def analyze(
    url: str,
    signals: dict[str, Any] | None = None,
    options: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Analyze a URL and optional DOM signals using the single shared scoring engine.

    Args:
        url: Target http/https URL string.
        signals: Contract I2 content signals dict (defaults safely if None/partial).
        options: Optional execution flags (`offline`, `offline_facts`,
            `use_allowlist`, `use_ml`, `timeout`, `cache`).

    Returns:
        Contract I1-compatible dictionary:
        {score, level, reasons, unknown, model_proba, took_ms}.
    """
    start = time.perf_counter()
    opts = options if isinstance(options, dict) else {}
    offline = bool(opts.get("offline", False))
    offline_facts = opts.get("offline_facts") if isinstance(opts.get("offline_facts"), dict) else None
    use_allowlist = bool(opts.get("use_allowlist", True))
    use_ml = bool(opts.get("use_ml", False))
    timeout = float(opts.get("timeout", 3.0))
    cache = opts.get("cache")

    # 1. URL parsing & SSRF guard (live mode enforces public URL/DNS before lookups).
    if offline:
        url_features = extract_url_features(url)
    else:
        url_features = validate_public_url(url, resolve_dns=True)

    scheme = url_features["scheme"]
    host = url_features["host"]
    registered_domain = url_features["registered_domain"]

    # 2. Content signal normalization & indicators (Student A).
    norm_signals = normalize_signals(signals)
    content_indicators = extract_content_indicators(
        norm_signals,
        registered_domain=registered_domain,
        page_url=url,
    )

    # 3. URL & Brand indicators (Student B + Student C).
    url_indicators = features_to_indicators(url_features)
    brand_res = check_brand(
        url,
        signals=norm_signals,
        registered_domain=registered_domain,
    )
    brand_indicators = list(brand_res.get("indicators", []))

    # 4. Domain age (RDAP/WHOIS) and TLS certificate checks (parallel in live mode).
    if offline:
        whois_res = check_domain_age(
            registered_domain,
            offline=True,
            offline_facts=offline_facts,
            cache=cache,
            timeout=timeout,
        )
        tls_res = check_tls(
            host,
            scheme,
            registered_domain=registered_domain,
            offline=True,
            offline_facts=offline_facts,
            cache=cache,
            timeout=timeout,
        )
    else:
        with ThreadPoolExecutor(max_workers=2) as pool:
            whois_future = pool.submit(
                check_domain_age,
                registered_domain,
                offline=False,
                cache=cache,
                timeout=timeout,
            )
            tls_future = pool.submit(
                check_tls,
                host,
                scheme,
                registered_domain=registered_domain,
                offline=False,
                cache=cache,
                timeout=timeout,
            )
            whois_res = whois_future.result()
            tls_res = tls_future.result()

    # 5. Aggregate indicators & unknown flags (fail-honest).
    unknown: list[str] = []
    if whois_res.get("unknown"):
        unknown.append("whois")
    if tls_res.get("unknown"):
        unknown.append("tls")

    all_indicators = (
        url_indicators
        + brand_indicators
        + content_indicators
        + list(whois_res.get("indicators", []))
        + list(tls_res.get("indicators", []))
    )

    # 6. Score via Student C's single scoring rules engine.
    scored = score_indicators(
        all_indicators,
        registered_domain=registered_domain,
        use_allowlist=use_allowlist,
    )

    # 7. Optional ML probability (never overrides rule score/level).
    model_proba: float | None = None
    if use_ml:
        model_proba = _compute_optional_model_proba(
            url, registered_domain, norm_signals, whois_res, tls_res
        )

    took_ms = max(0, int((time.perf_counter() - start) * 1000))

    _LAST_META_LOCAL.meta = {
        "registered_domain": registered_domain,
        "host": host,
        "scheme": scheme,
        "whois_cache_hit": bool(whois_res.get("cache_hit", False)),
        "tls_cache_hit": bool(tls_res.get("cache_hit", False)),
        "whois_source": whois_res.get("source", "none"),
        "tls_source": tls_res.get("source", "none"),
        "domain_age_days": whois_res.get("domain_age_days"),
        "tls_age_days": tls_res.get("tls_age_days"),
        "combo_bonus_applied": bool(scored.get("combo_bonus_applied", False)),
        "allowlist_applied": bool(scored.get("allowlist_applied", False)),
        "triggered_indicators": list(scored.get("triggered_indicators", [])),
    }

    return {
        "score": int(scored["score"]),
        "level": str(scored["level"]),
        "reasons": list(scored["reasons"]),
        "unknown": unknown,
        "model_proba": model_proba,
        "took_ms": took_ms,
    }


__all__ = ["UnsafeURLError", "analyze", "get_last_analysis_meta"]
