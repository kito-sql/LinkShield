"""
Owner: Student C (Data, Brands & Evaluation)

What this file does:
    This script downloads and cleans labelled phishing URLs (from approved public
    feeds like OpenPhish/PhishTank) and legitimate URLs (from Tranco plus real
    bank, email, and university login pages), removes duplicates, and splits them
    into a 70% development set and a 30% held-out test set.

Connects with / Outputs:
    - Outputs JSON Lines (.jsonl) dataset files into: eval/datasets/
    - Every saved record follows Contract I5 (docs/interfaces/I5_dataset_record.json)
    - Consumed next by: eval/snapshot.py and eval/run_eval.py

Key beginner rule (Avoid Dataset Leakage):
    Remove duplicates FIRST, group URLs by their registered domain so related links
    never appear in both splits, include legitimate login/deep pages (not just
    homepages), and FREEZE the 30% held-out test set so you never tune rules on it.
"""
