"""
Owner: Student C (Scoring, Data & Evaluation)

What this file does:
    Combines all triggered phishing clues into a single clear risk score from
    0 to 100 and builds the plain-English explanation list (`reasons[]`). It
    reads clue descriptions from `indicators.json`, point weights from
    `weights.json`, and trusted popular domains from `data/allowlist.txt`, then
    returns the scored result to Student B's `phishcore/__init__.py`.

Inputs / Outputs:
    - Inputs: Triggered indicator IDs from URL, domain, TLS, brand, and content
      checks, plus `registered_domain` and `options["use_allowlist"]` (Contract I4).
    - Outputs: Final `score` (0-100), `level` ("low" 0-29, "suspicious" 30-59,
      "likely_phishing" 60-100), and `reasons` sorted highest-points first,
      returned to Student B's `phishcore/__init__.py`.

Important beginner rule / pitfall:
    Follow Contract I3's exact math order: (1) sum `weights[id]`, (2) add
    `+15` `combo_bonus` if `has_password_field` AND (`domain_age_lt_30d` OR
    `brand_mismatch_content`), (3) if `use_allowlist` is True and the domain
    is on `data/allowlist.txt` AND `form_third_party` did NOT trigger, cap at
    `<= 10`, (4) cap final score at `100`. Keep scoring centralized here—never
    hard-code weights in Python!
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from functools import lru_cache
from pathlib import Path
from typing import Any

SCORING_DIR = Path(__file__).resolve().parent
DEFAULT_INDICATORS_PATH = SCORING_DIR / "indicators.json"
DEFAULT_WEIGHTS_PATH = SCORING_DIR / "weights.json"
DEFAULT_ALLOWLIST_PATH = Path(__file__).resolve().parents[3] / "data" / "allowlist.txt"

COMBO_BONUS_ID = "combo_bonus"
COMBO_BONUS_TEXT = (
    "Page asks for a password on a very new domain or while imitating another brand."
)


@lru_cache(maxsize=4)
def _load_json_cached(path_str: str) -> dict[str, Any]:
    path = Path(path_str)
    return json.loads(path.read_text(encoding="utf-8"))


def load_indicators(path: Path | str | None = None) -> dict[str, dict[str, str]]:
    """Load Contract I3 indicator metadata and plain-English reason templates."""
    target = str(Path(path) if path is not None else DEFAULT_INDICATORS_PATH)
    raw = _load_json_cached(target)
    return {
        k: dict(v)
        for k, v in raw.items()
        if not k.startswith("_") and isinstance(v, dict)
    }


def load_weights(path: Path | str | None = None) -> dict[str, Any]:
    """Load Contract I3 weights, combo bonus, allowlist cap, max score, and thresholds."""
    target = str(Path(path) if path is not None else DEFAULT_WEIGHTS_PATH)
    raw = _load_json_cached(target)
    return {
        "indicators": dict(raw.get("indicators", {})),
        "combo_bonus": int(raw.get("combo_bonus", 15)),
        "allowlist_cap": int(raw.get("allowlist_cap", 10)),
        "max_score": int(raw.get("max_score", 100)),
        "thresholds": dict(raw.get("thresholds", {"suspicious": 30, "likely_phishing": 60})),
    }


@lru_cache(maxsize=4)
def _load_allowlist_cached(path_str: str) -> frozenset[str]:
    path = Path(path_str)
    if not path.exists():
        return frozenset()
    domains: set[str] = set()
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.split("#", 1)[0].strip().lower()
        if stripped:
            domains.add(stripped)
    return frozenset(domains)


def load_allowlist(path: Path | str | None = None) -> set[str]:
    """Load popular trusted registered domains from data/allowlist.txt."""
    target = str(Path(path) if path is not None else DEFAULT_ALLOWLIST_PATH)
    return set(_load_allowlist_cached(target))


def is_allowlisted(registered_domain: str | None, allowlist: set[str] | frozenset[str] | None = None) -> bool:
    """Return True if registered_domain is an exact entry on the allowlist."""
    if not registered_domain:
        return False
    domain = registered_domain.strip().lower().rstrip(".")
    if not domain:
        return False
    allowed = allowlist if allowlist is not None else _load_allowlist_cached(str(DEFAULT_ALLOWLIST_PATH))
    return domain in allowed


def determine_level(score: int, thresholds: dict[str, int] | None = None) -> str:
    """Map numeric score (0-100) to Contract I1/I3 risk level enum."""
    thresh = thresholds or {"suspicious": 30, "likely_phishing": 60}
    likely_min = int(thresh.get("likely_phishing", 60))
    suspicious_min = int(thresh.get("suspicious", 30))
    if score >= likely_min:
        return "likely_phishing"
    if score >= suspicious_min:
        return "suspicious"
    return "low"


def score_indicators(
    triggered_indicators: Iterable[str],
    registered_domain: str = "",
    use_allowlist: bool = True,
    *,
    weights: dict[str, Any] | None = None,
    indicators: dict[str, dict[str, str]] | None = None,
    allowlist: set[str] | frozenset[str] | None = None,
) -> dict[str, Any]:
    """Score triggered Contract I3 indicator IDs according to frozen Contract I3 rules.

    Args:
        triggered_indicators: Iterable of triggered indicator IDs (deduplicated internally).
        registered_domain: PSL-extracted registered domain (used for allowlist cap).
        use_allowlist: Whether to apply the <=10 popular-domain cap (unless form_third_party fired).
        weights: Optional weights config override (defaults to scoring/weights.json).
        indicators: Optional indicator metadata override (defaults to scoring/indicators.json).
        allowlist: Optional allowlist domain set override (defaults to data/allowlist.txt).

    Returns:
        Dictionary containing:
            - score (int): Final 0..100 risk score
            - level (str): "low" | "suspicious" | "likely_phishing"
            - reasons (list[dict]): [{"id": str, "points": int, "text": str}, ...] sorted desc by points
            - combo_bonus_applied (bool): Whether +15 combo bonus fired
            - allowlist_applied (bool): Whether <=10 allowlist cap was triggered/applied
            - triggered_indicators (list[str]): Valid deduplicated indicator IDs sorted
    """
    w = weights if weights is not None else load_weights()
    ind_meta = indicators if indicators is not None else load_indicators()
    ind_weights: dict[str, int] = w["indicators"]

    # Deduplicate and keep only valid indicator IDs defined in weights.json
    triggered_set: set[str] = {
        str(ind).strip()
        for ind in (triggered_indicators or ())
        if str(ind).strip() in ind_weights
    }

    score = 0
    reasons: list[dict[str, Any]] = []

    for ind_id in sorted(triggered_set):
        pts = int(ind_weights[ind_id])
        score += pts
        meta = ind_meta.get(ind_id, {})
        text = str(meta.get("text") or meta.get("label") or ind_id)
        reasons.append({"id": ind_id, "points": pts, "text": text})

    # Step 2: Combo bonus (+15) if has_password_field AND (domain_age_lt_30d OR brand_mismatch_content)
    combo_bonus_applied = (
        "has_password_field" in triggered_set
        and ("domain_age_lt_30d" in triggered_set or "brand_mismatch_content" in triggered_set)
    )
    if combo_bonus_applied:
        combo_pts = int(w.get("combo_bonus", 15))
        score += combo_pts
        reasons.append(
            {
                "id": COMBO_BONUS_ID,
                "points": combo_pts,
                "text": COMBO_BONUS_TEXT,
            }
        )

    # Step 3: Popular Allowlist Cap (<= 10) unless form_third_party triggered
    allowlist_applied = False
    if (
        use_allowlist
        and "form_third_party" not in triggered_set
        and is_allowlisted(registered_domain, allowlist=allowlist)
    ):
        cap = int(w.get("allowlist_cap", 10))
        if score > cap:
            score = cap
        allowlist_applied = True

    # Step 4: Hard cap [0, max_score]
    max_score = int(w.get("max_score", 100))
    score = max(0, min(score, max_score))

    # Step 5: Risk level
    level = determine_level(score, thresholds=w.get("thresholds"))

    # Step 6: Sort reasons descending by points (tie-break by id ascending)
    reasons.sort(key=lambda r: (-int(r["points"]), str(r["id"])))

    return {
        "score": score,
        "level": level,
        "reasons": reasons,
        "combo_bonus_applied": combo_bonus_applied,
        "allowlist_applied": allowlist_applied,
        "triggered_indicators": sorted(triggered_set),
    }
