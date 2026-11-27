"""
Owner: Student A (Browser Extension & Page Signals)

What this file does:
    This test file checks your Python content rules in backend/phishcore/features/content.py
    using hand-written sample signal dictionaries (no live browser or network needed).
    It verifies that each rule turns on when a clue is present, stays off when the page
    is normal, and handles missing fields without crashing.

Connects with / Outputs:
    - Tests: backend/phishcore/features/content.py
    - Uses sample input shapes from: docs/interfaces/I2_content_signals.json
    - Run with: pytest tests/test_content.py

Key beginner rule:
    Write at least one positive test (clue triggers) and one negative test (normal
    safe page does NOT trigger) for every content rule, plus a test with missing/empty
    fields to prove your code fails safely.
"""
