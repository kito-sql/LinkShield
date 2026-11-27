"""
Owner: Student C (Data, Brands & Evaluation) — OPTIONAL Task (C8)

What this file does:
    If time permits after the rule-based detector and evaluation are completely
    finished, this script tests whether a simple machine-learning model (Logistic
    Regression or Random Forest) trained ONLY on the 70% development set improves
    detection compared to the rule-based baseline.

Connects with / Outputs:
    - Reads feature rows from: eval/datasets/ (development split ONLY)
    - Compares results against: eval/run_eval.py rule-based baseline
    - Optional exported model can be loaded behind a config flag in phishcore (B9)

Key beginner rule:
    Do NOT start this until the core rule-based system and tests work completely.
    Use cross-validation ONLY inside the 70% development set, never let ML silently
    replace the rule score, and report honestly if ML does not improve results.
"""
