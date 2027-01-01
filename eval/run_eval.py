"""
Owner: Student C (Data, Brands & Evaluation)

What this file does:
    Evaluates LinkShield's shared `phishcore.analyze()` engine on saved Contract I5
    records in strictly offline mode (`options={"offline": True}`). Computes
    Confusion Matrix (TP, FN, FP, TN), Recall, False-Positive Rate, Precision, F1,
    ROC/AUC, median/p95 latency, unreachable counts, and side-by-side
    Allowlist ON vs. Allowlist OFF comparisons.

Connects with / Outputs:
    - Reads dataset & snapshots from: eval/datasets/ or eval/snapshots/
    - Calls directly: backend/phishcore.analyze(..., options={"offline": True}) (Contract I4)
    - Saves metrics JSON, ROC curve PNG, and confusion matrix PNG to: eval/results/

Key beginner rule:
    Call phishcore directly in Python (do NOT send HTTP requests to the Flask server),
    always report results BOTH with the allowlist ON and allowlist OFF, and run the
    30% held-out test set ONLY ONCE at the end after all weights are frozen.
"""

from __future__ import annotations

import argparse
import json
import math
import statistics
import sys
from pathlib import Path
from typing import Any

import matplotlib

matplotlib.use("Agg")
import matplotlib.pyplot as plt

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend import phishcore
from eval.collect import load_jsonl

DEFAULT_RESULTS_DIR = Path(__file__).resolve().parent / "results"


def compute_roc_auc(y_true: list[int], y_scores: list[float]) -> tuple[list[float], list[float], float]:
    """Compute ROC curve (fprs, tprs) and exact trapezoidal AUC."""
    n_pos = sum(1 for y in y_true if y == 1)
    n_neg = sum(1 for y in y_true if y == 0)
    if n_pos == 0 or n_neg == 0:
        return [0.0, 1.0], [0.0, 1.0], 0.5

    thresholds = sorted({float(s) for s in y_scores}, reverse=True)
    fprs = [0.0]
    tprs = [0.0]
    for thr in thresholds:
        tp = sum(1 for y, s in zip(y_true, y_scores, strict=True) if y == 1 and s >= thr)
        fp = sum(1 for y, s in zip(y_true, y_scores, strict=True) if y == 0 and s >= thr)
        tprs.append(tp / n_pos)
        fprs.append(fp / n_neg)
    fprs.append(1.0)
    tprs.append(1.0)

    auc = 0.0
    for i in range(1, len(fprs)):
        auc += (fprs[i] - fprs[i - 1]) * (tprs[i] + tprs[i - 1]) / 2.0
    return fprs, tprs, round(auc, 4)


def compute_classification_metrics(
    y_true: list[int],
    scores: list[int],
    threshold: int = 30,
) -> dict[str, Any]:
    """Compute Confusion Matrix, Precision, Recall, F1, FPR, Accuracy, and ROC/AUC."""
    tp = fn = fp = tn = 0
    for y, s in zip(y_true, scores, strict=True):
        pred = 1 if s >= threshold else 0
        if y == 1 and pred == 1:
            tp += 1
        elif y == 1 and pred == 0:
            fn += 1
        elif y == 0 and pred == 1:
            fp += 1
        else:
            tn += 1

    recall = tp / (tp + fn) if (tp + fn) > 0 else 0.0
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    precision = tp / (tp + fp) if (tp + fp) > 0 else 0.0
    f1 = (2 * precision * recall / (precision + recall)) if (precision + recall) > 0 else 0.0
    accuracy = (tp + tn) / len(y_true) if y_true else 0.0
    fprs, tprs, auc = compute_roc_auc(y_true, [s / 100.0 for s in scores])

    return {
        "threshold": threshold,
        "confusion_matrix": {"tp": tp, "fn": fn, "fp": fp, "tn": tn},
        "recall": round(recall, 4),
        "fpr": round(fpr, 4),
        "precision": round(precision, 4),
        "f1": round(f1, 4),
        "accuracy": round(accuracy, 4),
        "roc_auc": auc,
        "roc_curve": {"fpr": fprs, "tpr": tprs},
    }


def evaluate_pass(
    records: list[dict[str, Any]],
    *,
    use_allowlist: bool,
    use_ml: bool = False,
    threshold: int = 30,
) -> dict[str, Any]:
    """Run phishcore.analyze(..., options={'offline': True}) across all records."""
    y_true: list[int] = []
    scores: list[int] = []
    latencies: list[int] = []
    unknown_whois = 0
    unknown_tls = 0
    false_positives: list[dict[str, Any]] = []
    false_negatives: list[dict[str, Any]] = []

    for rec in records:
        res = phishcore.analyze(
            rec["url"],
            signals=rec.get("signals"),
            options={
                "offline": True,
                "offline_facts": rec.get("offline_facts"),
                "use_allowlist": use_allowlist,
                "use_ml": use_ml,
            },
        )
        label = int(rec["label"])
        score = int(res["score"])
        y_true.append(label)
        scores.append(score)
        latencies.append(int(res.get("took_ms", 0)))

        unk = res.get("unknown", [])
        if "whois" in unk:
            unknown_whois += 1
        if "tls" in unk:
            unknown_tls += 1

        pred = 1 if score >= threshold else 0
        if label == 0 and pred == 1:
            false_positives.append(
                {
                    "url": rec["url"],
                    "score": score,
                    "level": res["level"],
                    "reasons": [r["id"] for r in res.get("reasons", [])],
                }
            )
        elif label == 1 and pred == 0:
            false_negatives.append(
                {
                    "url": rec["url"],
                    "score": score,
                    "level": res["level"],
                    "reachable": rec.get("reachable", True),
                    "reasons": [r["id"] for r in res.get("reasons", [])],
                }
            )

    metrics = compute_classification_metrics(y_true, scores, threshold=threshold)
    metrics_at_60 = compute_classification_metrics(y_true, scores, threshold=60)
    sorted_lat = sorted(latencies)
    p95_idx = max(0, min(len(sorted_lat) - 1, math.ceil(0.95 * len(sorted_lat)) - 1)) if sorted_lat else 0

    return {
        "use_allowlist": use_allowlist,
        "count": len(records),
        **metrics,
        "likely_phishing_threshold_60": {
            "confusion_matrix": metrics_at_60["confusion_matrix"],
            "recall": metrics_at_60["recall"],
            "fpr": metrics_at_60["fpr"],
            "precision": metrics_at_60["precision"],
            "f1": metrics_at_60["f1"],
        },
        "latency_ms": {
            "median": round(statistics.median(latencies), 2) if latencies else 0.0,
            "p95": sorted_lat[p95_idx] if sorted_lat else 0,
        },
        "unknown_counts": {
            "whois": unknown_whois,
            "tls": unknown_tls,
        },
        "error_analysis": {
            "false_positives": false_positives[:25],
            "false_negatives": false_negatives[:25],
        },
    }


def _save_plots(allow_on: dict[str, Any], allow_off: dict[str, Any], out_dir: Path) -> dict[str, str]:
    """Generate ROC curve comparison and Confusion Matrix PNGs."""
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. ROC curve
    fig, ax = plt.subplots(figsize=(6, 4.5))
    ax.plot(
        allow_on["roc_curve"]["fpr"],
        allow_on["roc_curve"]["tpr"],
        label=f"Allowlist ON (AUC={allow_on['roc_auc']:.3f})",
        linewidth=2,
    )
    ax.plot(
        allow_off["roc_curve"]["fpr"],
        allow_off["roc_curve"]["tpr"],
        linestyle="--",
        label=f"Allowlist OFF (AUC={allow_off['roc_auc']:.3f})",
        linewidth=2,
    )
    ax.plot([0, 1], [0, 1], color="gray", linestyle=":", linewidth=1)
    ax.set_xlabel("False Positive Rate")
    ax.set_ylabel("True Positive Rate (Recall)")
    ax.set_title("LinkShield Offline Evaluation — ROC Curve")
    ax.legend(loc="lower right")
    ax.grid(alpha=0.25)
    roc_path = out_dir / "roc_curve.png"
    fig.tight_layout()
    fig.savefig(roc_path, dpi=150)
    plt.close(fig)

    # 2. Confusion matrices side by side
    fig, axes = plt.subplots(1, 2, figsize=(8, 3.8))
    for ax, title, res in [
        (axes[0], "Allowlist ON", allow_on),
        (axes[1], "Allowlist OFF", allow_off),
    ]:
        cm = res["confusion_matrix"]
        mat = [[cm["tn"], cm["fp"]], [cm["fn"], cm["tp"]]]
        ax.imshow(mat, cmap="Blues")
        ax.set_xticks([0, 1])
        ax.set_yticks([0, 1])
        ax.set_xticklabels(["Pred Legit", "Pred Phish"])
        ax.set_yticklabels(["Actual Legit", "Actual Phish"])
        ax.set_title(f"{title} (F1={res['f1']:.2f})")
        for i in range(2):
            for j in range(2):
                ax.text(j, i, str(mat[i][j]), ha="center", va="center", color="black", fontweight="bold")
    cm_path = out_dir / "confusion_matrix.png"
    fig.tight_layout()
    fig.savefig(cm_path, dpi=150)
    plt.close(fig)

    return {"roc_curve": str(roc_path), "confusion_matrix": str(cm_path)}


def run_evaluation(
    dataset_path: Path | str,
    *,
    out_dir: Path | str = DEFAULT_RESULTS_DIR,
    split_filter: str | None = None,
    threshold: int = 30,
    use_ml: bool = False,
) -> dict[str, Any]:
    """Run full offline evaluation comparing Allowlist ON vs Allowlist OFF."""
    records = load_jsonl(dataset_path)
    if split_filter in ("dev", "heldout"):
        records = [r for r in records if r.get("split") == split_filter]

    total = len(records)
    reachable_count = sum(1 for r in records if r.get("reachable", True))
    unreachable_count = total - reachable_count

    allow_on = evaluate_pass(records, use_allowlist=True, use_ml=use_ml, threshold=threshold)
    allow_off = evaluate_pass(records, use_allowlist=False, use_ml=use_ml, threshold=threshold)

    out_path = Path(out_dir)
    plots = _save_plots(allow_on, allow_off, out_path)

    report = {
        "dataset": str(dataset_path),
        "split_filter": split_filter or "all",
        "integrity": {
            "total_records": total,
            "phishing_count": sum(1 for r in records if r["label"] == 1),
            "legit_count": sum(1 for r in records if r["label"] == 0),
            "reachable_count": reachable_count,
            "unreachable_count": unreachable_count,
            "unreachable_rate": round(unreachable_count / total, 4) if total else 0.0,
        },
        "allowlist_on": allow_on,
        "allowlist_off": allow_off,
        "plots": plots,
    }
    (out_path / "metrics.json").write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run offline LinkShield evaluation via phishcore.analyze().")
    parser.add_argument("--dataset", type=Path, required=True, help="Input Contract I5 .jsonl file.")
    parser.add_argument("--out-dir", type=Path, default=DEFAULT_RESULTS_DIR, help="Directory for metrics and plots.")
    parser.add_argument("--split", choices=["dev", "heldout", "all"], default="all", help="Optional split filter.")
    parser.add_argument("--threshold", type=int, default=30, help="Score cutoff for positive prediction (default 30).")
    parser.add_argument("--use-ml", action="store_true", help="Enable optional model_proba computation.")
    args = parser.parse_args(argv)

    split_filter = None if args.split == "all" else args.split
    report = run_evaluation(
        args.dataset,
        out_dir=args.out_dir,
        split_filter=split_filter,
        threshold=args.threshold,
        use_ml=args.use_ml,
    )
    summary = {
        "integrity": report["integrity"],
        "allowlist_on": {
            k: report["allowlist_on"][k]
            for k in ("confusion_matrix", "recall", "fpr", "precision", "f1", "roc_auc", "latency_ms")
        },
        "allowlist_off": {
            k: report["allowlist_off"][k]
            for k in ("confusion_matrix", "recall", "fpr", "precision", "f1", "roc_auc", "latency_ms")
        },
        "plots": report["plots"],
    }
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
