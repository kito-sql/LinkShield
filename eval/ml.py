"""
Owner: Student C (Data, Brands & Evaluation) — OPTIONAL Task (C8)

What this file does:
    Optional machine-learning baseline (Logistic Regression) trained strictly on
    the 70% development split to compare against the rule-based detector and
    optionally provide `model_proba` (Contract I1/I4) behind a config flag.

Connects with / Outputs:
    - Reads feature rows from: eval/datasets/ (development split ONLY)
    - Compares results against: eval/run_eval.py rule-based baseline
    - Saves JSON model artifact + CV comparison metrics to: eval/results/

Key beginner rule:
    Do NOT let ML silently replace the rule score. Use cross-validation ONLY
    inside the 70% development set, and report honestly if ML does not improve
    results.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any

import numpy as np

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.phishcore.features.brand import check_brand
from eval.collect import extract_registered_domain, load_jsonl
from eval.run_eval import compute_classification_metrics

try:
    from sklearn.linear_model import LogisticRegression as _SklearnLogReg  # type: ignore

    HAS_SKLEARN = True
except ImportError:
    _SklearnLogReg = None
    HAS_SKLEARN = False

DEFAULT_MODEL_PATH = Path(__file__).resolve().parent / "results" / "ml_model.json"
DEFAULT_ML_METRICS_PATH = Path(__file__).resolve().parent / "results" / "ml_cv_metrics.json"

FEATURE_NAMES: list[str] = [
    "url_length",
    "is_http",
    "has_at_symbol",
    "has_punycode",
    "subdomain_depth",
    "has_password_field",
    "form_third_party_count",
    "hidden_iframes",
    "offdomain_link_ratio",
    "brand_in_url",
    "brand_mismatch_content",
    "domain_age_lt_30d",
    "domain_age_30_180d",
    "whois_unknown",
    "tls_invalid",
    "tls_age_lt_14d",
]


def extract_feature_vector(record: dict[str, Any]) -> list[float]:
    """Extract deterministic numeric features from a Contract I5 record."""
    url = str(record.get("url") or "")
    signals = record.get("signals") or {}
    facts = record.get("offline_facts") or {}

    reg_domain = record.get("registered_domain") or extract_registered_domain(url)
    from urllib.parse import urlparse

    parsed = urlparse(url)
    host = (parsed.hostname or "").lower()
    authority = parsed.netloc
    subdomain_depth = 0
    if host and reg_domain and host.endswith(reg_domain) and len(host) > len(reg_domain):
        sub = host[: -(len(reg_domain) + 1)]
        subdomain_depth = len([p for p in sub.split(".") if p])

    brand_res = check_brand(url, signals=signals, registered_domain=reg_domain)

    age_days = facts.get("domain_age_days")
    whois_status = str(facts.get("whois_status") or "unknown").lower()
    tls_valid = facts.get("tls_valid")
    tls_age_days = facts.get("tls_age_days")
    tls_status = str(facts.get("tls_status") or "unknown").lower()

    return [
        float(min(len(url), 250)) / 100.0,
        1.0 if parsed.scheme.lower() == "http" else 0.0,
        1.0 if "@" in authority else 0.0,
        1.0 if "xn--" in host else 0.0,
        float(subdomain_depth),
        1.0 if signals.get("has_password_field") else 0.0,
        float(len(signals.get("form_action_domains") or [])),
        float(int(signals.get("hidden_iframes") or 0)),
        float(signals.get("offdomain_link_ratio") or 0.0),
        1.0 if brand_res["brand_in_subdomain_or_path"] else 0.0,
        1.0 if brand_res["brand_mismatch_content"] else 0.0,
        1.0 if (isinstance(age_days, (int, float)) and age_days < 30) else 0.0,
        1.0 if (isinstance(age_days, (int, float)) and 30 <= age_days <= 180) else 0.0,
        1.0 if (age_days is None or whois_status in ("unknown", "redacted")) else 0.0,
        1.0 if (tls_valid is False or tls_status in ("invalid", "missing")) else 0.0,
        1.0 if (isinstance(tls_age_days, (int, float)) and tls_age_days < 14) else 0.0,
    ]


def _sigmoid(z: np.ndarray) -> np.ndarray:
    z_clipped = np.clip(z, -30.0, 30.0)
    return 1.0 / (1.0 + np.exp(-z_clipped))


def fit_logistic_model(
    X: np.ndarray,
    y: np.ndarray,
    *,
    l2_reg: float = 0.5,
    lr: float = 0.2,
    n_iter: int = 500,
) -> dict[str, Any]:
    """Fit a deterministic L2-regularized Logistic Regression model (sklearn or numpy)."""
    mean = X.mean(axis=0)
    std = X.std(axis=0)
    std = np.where(std < 1e-6, 1.0, std)
    X_norm = (X - mean) / std

    if HAS_SKLEARN and len(np.unique(y)) >= 2:
        clf = _SklearnLogReg(C=1.0 / max(l2_reg, 1e-6), max_iter=1000, random_state=42)
        clf.fit(X_norm, y)
        weights = clf.coef_[0].tolist()
        bias = float(clf.intercept_[0])
        backend_name = "scikit-learn"
    else:
        n_samples, n_features = X_norm.shape
        w = np.zeros(n_features, dtype=np.float64)
        b = 0.0
        for _ in range(n_iter):
            probs = _sigmoid(X_norm @ w + b)
            err = probs - y
            grad_w = (X_norm.T @ err) / max(n_samples, 1) + (l2_reg / max(n_samples, 1)) * w
            grad_b = float(err.mean()) if n_samples else 0.0
            w -= lr * grad_w
            b -= lr * grad_b
        weights = w.tolist()
        bias = float(b)
        backend_name = "numpy"

    return {
        "model_type": "logistic_regression",
        "backend": backend_name,
        "feature_names": list(FEATURE_NAMES),
        "mean": mean.tolist(),
        "std": std.tolist(),
        "weights": weights,
        "bias": bias,
    }


def predict_proba(record: dict[str, Any], model: dict[str, Any]) -> float:
    """Predict phishing probability in [0.0, 1.0] for one Contract I5 record."""
    vec = np.asarray(extract_feature_vector(record), dtype=np.float64)
    mean = np.asarray(model["mean"], dtype=np.float64)
    std = np.asarray(model["std"], dtype=np.float64)
    weights = np.asarray(model["weights"], dtype=np.float64)
    bias = float(model["bias"])
    z = float(((vec - mean) / std) @ weights + bias)
    prob = float(_sigmoid(np.array([z]))[0])
    return round(max(0.0, min(1.0, prob)), 6)


def train_and_cv(
    records: list[dict[str, Any]],
    *,
    k_folds: int = 5,
    allow_all_splits: bool = False,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Train and cross-validate ONLY on the 70% dev split (Contract I5 leakage guard)."""
    dev_records = records if allow_all_splits else [r for r in records if r.get("split", "dev") == "dev"]
    if len(dev_records) < 4:
        raise ValueError("Need at least 4 dev records to train ML baseline.")

    X = np.asarray([extract_feature_vector(r) for r in dev_records], dtype=np.float64)
    y = np.asarray([int(r["label"]) for r in dev_records], dtype=np.float64)

    n = len(dev_records)
    folds = min(k_folds, n)
    indices = list(range(n))
    oof_probs: list[float] = [0.5] * n

    for fold_idx in range(folds):
        val_idx = [i for i in indices if i % folds == fold_idx]
        train_idx = [i for i in indices if i % folds != fold_idx]
        if not train_idx or not val_idx:
            continue
        fold_model = fit_logistic_model(X[train_idx], y[train_idx])
        for i in val_idx:
            oof_probs[i] = predict_proba(dev_records[i], fold_model)

    oof_scores = [int(round(p * 100)) for p in oof_probs]
    cv_metrics = compute_classification_metrics([int(v) for v in y], oof_scores, threshold=50)
    full_model = fit_logistic_model(X, y)

    report = {
        "backend": full_model["backend"],
        "dev_count": len(dev_records),
        "k_folds": folds,
        "cv_metrics_threshold_0_5": cv_metrics,
    }
    return full_model, report


def save_model(model: dict[str, Any], path: Path | str = DEFAULT_MODEL_PATH) -> Path:
    """Save trained ML model parameters as pure JSON."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(model, indent=2), encoding="utf-8")
    return p


def load_model(path: Path | str = DEFAULT_MODEL_PATH) -> dict[str, Any] | None:
    """Load ML model parameters from JSON (returns None if missing)."""
    p = Path(path)
    if not p.exists():
        return None
    return json.loads(p.read_text(encoding="utf-8"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Train and cross-validate optional ML baseline on dev split.")
    parser.add_argument("--dataset", type=Path, required=True, help="Input Contract I5 .jsonl dataset (dev split).")
    parser.add_argument("--out-model", type=Path, default=DEFAULT_MODEL_PATH, help="Output JSON model path.")
    parser.add_argument("--out-metrics", type=Path, default=DEFAULT_ML_METRICS_PATH, help="Output CV metrics JSON.")
    parser.add_argument("--folds", type=int, default=5, help="Number of CV folds on dev split.")
    args = parser.parse_args(argv)

    records = load_jsonl(args.dataset)
    model, report = train_and_cv(records, k_folds=args.folds)
    save_model(model, args.out_model)
    args.out_metrics.parent.mkdir(parents=True, exist_ok=True)
    args.out_metrics.write_text(json.dumps(report, indent=2), encoding="utf-8")
    print(json.dumps(report, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
