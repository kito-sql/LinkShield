"""
Owner: Student C (Data, Brands & Evaluation)

What this file does:
    This script measures how well LinkShield actually works. It loads saved labelled
    examples and snapshots, runs Student B's shared analysis engine on every example,
    and outputs accuracy metrics (TP, FN, FP, TN, Recall, False-Positive Rate,
    Precision, F1, ROC/AUC, and median speed) plus charts.

Connects with / Outputs:
    - Reads dataset & snapshots from: eval/datasets/ and eval/snapshots/
    - Calls directly: backend/phishcore.analyze(..., options={"offline": True}) (Contract I4)
    - Saves tables, metrics JSON, and plots to: eval/results/ (also viewable on /dashboard)

Key beginner rule:
    Call phishcore directly in Python (do NOT send HTTP requests to the Flask server),
    always report results BOTH with the allowlist ON and allowlist OFF, and run the
    30% held-out test set ONLY ONCE at the end after all weights are frozen.
"""
