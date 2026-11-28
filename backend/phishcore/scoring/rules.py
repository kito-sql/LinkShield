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


import json
from pathlib import Path


SCORING_DIR = Path(__file__).resolve().parent
PROJECT_ROOT = SCORING_DIR.parents[2]   # scoring -> phishcore -> backend -> root
ALLOWLIST_PATH = PROJECT_ROOT / "data" / "allowlist.txt"

DEFAULT_COMBO_BONUS = 15
DEFAULT_ALLOWLIST_CAP = 10


def _read_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def load_weights(path=None):
    """Return (weights, combo_bonus, allowlist_cap) from weights.json."""

    data = _read_json(path or SCORING_DIR / "weights.json")
    weights = data.get("weights", data)

    clean = {k: v for k, v in weights.items()
             if isinstance(v, (int, float)) and not isinstance(v, bool)}

    combo = data.get("combo_bonus", DEFAULT_COMBO_BONUS)
    cap = data.get("allowlist_cap", DEFAULT_ALLOWLIST_CAP)
    combo = combo if isinstance(combo, (int, float)) else DEFAULT_COMBO_BONUS
    cap = cap if isinstance(cap, (int, float)) else DEFAULT_ALLOWLIST_CAP

    return clean, combo, cap


def load_texts(path=None):
    """Return {indicator_id: human-readable text} from indicators.json."""

    data = _read_json(path or SCORING_DIR / "indicators.json")
    texts = {}

    if isinstance(data, dict):
        data = data.get("indicators", data)

    if isinstance(data, dict):
        for key, val in data.items():
            if isinstance(val, str):
                texts[key] = val
            elif isinstance(val, dict):
                texts[key] = val.get("text") or val.get("description") or key
    elif isinstance(data, list):
        for item in data:
            if isinstance(item, dict) and "id" in item:
                texts[item["id"]] = (
                    item.get("text") or item.get("description") or item["id"]
                )

    return texts


def load_allowlist(path=None):
    """Return a set of lowercase allowlisted registered domains."""

    try:
        with open(path or ALLOWLIST_PATH, encoding="utf-8") as f:
            return {
                line.strip().lower()
                for line in f
                if line.strip() and not line.strip().startswith("#")
            }
    except OSError:
        return set()


def level_for(score):
    if score < 30:
        return "low"
    if score < 60:
        return "suspicious"
    return "likely_phishing"


def score_indicators(
    indicators,
    registered_domain=None,
    has_password_field=False,
    options=None,
    weights=None,
    texts=None,
    allowlist=None,
    combo_bonus=None,
    allowlist_cap=None,
):
    """Turn triggered indicator IDs into score, level and reasons (Contract I3)."""

    options = options or {}

    if weights is None:
        weights, file_combo, file_cap = load_weights()
        combo_bonus = file_combo if combo_bonus is None else combo_bonus
        allowlist_cap = file_cap if allowlist_cap is None else allowlist_cap
    combo_bonus = DEFAULT_COMBO_BONUS if combo_bonus is None else combo_bonus
    allowlist_cap = DEFAULT_ALLOWLIST_CAP if allowlist_cap is None else allowlist_cap

    if texts is None:
        try:
            texts = load_texts()
        except (OSError, ValueError):
            texts = {}

    triggered = set(indicators or [])

    # (1) Sum the weights of triggered indicators. Unknown IDs are ignored.
    reasons = []
    for ind_id in triggered:
        points = weights.get(ind_id)
        if points:
            reasons.append({
                "id": ind_id,
                "points": int(points),
                "text": texts.get(ind_id, ind_id),
            })

    score = sum(r["points"] for r in reasons)

    # (2) Combination bonus.
    if has_password_field and (
        "domain_age_lt_30d" in triggered
        or "brand_mismatch_content" in triggered
    ):
        reasons.append({
            "id": "combo_bonus",
            "points": int(combo_bonus),
            "text": "Password field combined with a new domain or brand mismatch",
        })
        score += int(combo_bonus)

    # (3) Allowlist cap, unless a form sends data to a third party.
    if options.get("use_allowlist", True) and "form_third_party" not in triggered:
        if allowlist is None:
            allowlist = load_allowlist()
        if registered_domain and registered_domain.lower() in allowlist:
            score = min(score, int(allowlist_cap))

    # (4) Final cap.
    score = max(0, min(score, 100))

    reasons.sort(key=lambda r: (-r["points"], r["id"]))

    return {"score": score, "level": level_for(score), "reasons": reasons}
