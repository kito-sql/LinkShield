"""
Owner: Student C (Data, Brands & Evaluation)

What this file does:
    Real phishing sites often disappear within hours. This script safely collects and
    saves technical snapshots (Contract I2 page clues plus domain age and TLS facts)
    for collected URLs so the detector can be evaluated offline later without
    reopening live websites.

Connects with / Outputs:
    - Reads URLs from: eval/datasets/
    - Reuses Student A's content extraction rules and Student B's domain/TLS checks
    - Writes saved snapshots and updated records to: eval/snapshots/ and eval/datasets/
    - Read by: eval/run_eval.py (in offline mode)

Key beginner rule (Safety & Honesty):
    Only visit approved public dataset URLs inside an isolated VM or container with
    short timeouts, no real passwords, and no downloads. Count and report URLs that
    could not be reached instead of silently deleting them.
"""
