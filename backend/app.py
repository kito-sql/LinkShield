"""
Owner: Student B (Backend & Core)

What this file does:
    Runs the local Flask web server (`http://127.0.0.1:5000`) that connects the
    browser extension to `phishcore`. It provides `GET /health` (is the server
    awake?), `POST /api/v1/analyze` (score a page using Contract I1), and
    `GET /dashboard` (serve the live monitoring page) plus safe JSON telemetry
    feeds for the dashboard.

Inputs / Outputs:
    - Inputs: JSON body `{"url": "...", "content": {...}}` sent to
      `POST /api/v1/analyze` (matching Contracts I1 and I2).
    - Outputs: Contract I1 JSON `{score, level, reasons, unknown, model_proba,
      took_ms}`, or a clean JSON error (`400`, `413`, `429`, `500`), plus the
      HTML page for `/dashboard`.

Important beginner rule / pitfall:
    Never accept unsafe URLs! SSRF (Server-Side Request Forgery) happens if an
    attacker tricks your server into scanning private/local addresses. Always
    block everything except `http://` and `https://`, reject localhost and
    private IPs (including after DNS lookup) BEFORE making WHOIS/TLS requests,
    limit request body size (64 KB), enforce rate limiting, and restrict CORS
    to the extension and local dashboard.
"""

from __future__ import annotations

import json
import re
import statistics
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from flask import Flask, jsonify, render_template, request, send_from_directory
from flask_cors import CORS
from werkzeug.exceptions import RequestEntityTooLarge

_REPO_ROOT = Path(__file__).resolve().parents[1]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

from backend import phishcore
from backend.phishcore.cache import get_default_cache
from backend.phishcore.features.url import (
    UnsafeURLError,
    extract_url_features,
    validate_public_url,
)

ALLOWED_ORIGINS = [
    re.compile(r"^chrome-extension://.*$"),
    re.compile(r"^moz-extension://.*$"),
    re.compile(r"^http://127\.0\.0\.1:5000$"),
    re.compile(r"^http://localhost:5000$"),
]

MAX_BODY_BYTES = 64 * 1024
MAX_URL_LENGTH = 2048
DEFAULT_RATE_LIMIT_MAX = 120
DEFAULT_RATE_LIMIT_WINDOW = 60.0
EVAL_RESULTS_DIR = _REPO_ROOT / "eval" / "results"

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = MAX_BODY_BYTES
app.config["RATE_LIMIT_MAX"] = DEFAULT_RATE_LIMIT_MAX
app.config["RATE_LIMIT_WINDOW"] = DEFAULT_RATE_LIMIT_WINDOW
CORS(app, origins=ALLOWED_ORIGINS)

_HISTORY_LOCK = threading.Lock()
_SCAN_HISTORY: deque[dict[str, Any]] = deque(maxlen=100)
_TOTAL_SCANS = 0
_UNKNOWN_WHOIS_COUNT = 0
_UNKNOWN_TLS_COUNT = 0
_CACHE_HIT_SCANS = 0

_RATE_LOCK = threading.Lock()
_RATE_BUCKETS: dict[str, deque[float]] = {}


def reset_runtime_state() -> None:
    """Clear in-memory scan history and rate-limit buckets (useful in tests)."""
    global _TOTAL_SCANS, _UNKNOWN_WHOIS_COUNT, _UNKNOWN_TLS_COUNT, _CACHE_HIT_SCANS
    with _HISTORY_LOCK:
        _SCAN_HISTORY.clear()
        _TOTAL_SCANS = 0
        _UNKNOWN_WHOIS_COUNT = 0
        _UNKNOWN_TLS_COUNT = 0
        _CACHE_HIT_SCANS = 0
    with _RATE_LOCK:
        _RATE_BUCKETS.clear()


def _check_rate_limit(client_key: str) -> tuple[bool, int]:
    """Sliding-window in-memory rate limiter; returns (allowed, retry_after_sec)."""
    limit = int(app.config.get("RATE_LIMIT_MAX", DEFAULT_RATE_LIMIT_MAX))
    window = float(app.config.get("RATE_LIMIT_WINDOW", DEFAULT_RATE_LIMIT_WINDOW))
    if limit <= 0 or window <= 0:
        return True, 0

    now = time.monotonic()
    with _RATE_LOCK:
        bucket = _RATE_BUCKETS.setdefault(client_key, deque())
        cutoff = now - window
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()
        if len(bucket) >= limit:
            retry_after = max(1, int(window - (now - bucket[0])) + 1)
            return False, retry_after
        bucket.append(now)
        return True, 0


def _record_scan(url: str, result: dict[str, Any], meta: dict[str, Any] | None) -> None:
    """Record a completed scan safely in memory for /dashboard telemetry."""
    global _TOTAL_SCANS, _UNKNOWN_WHOIS_COUNT, _UNKNOWN_TLS_COUNT, _CACHE_HIT_SCANS

    reg_domain = ""
    if isinstance(meta, dict) and meta.get("registered_domain"):
        reg_domain = str(meta["registered_domain"])
    else:
        try:
            reg_domain = extract_url_features(url)["registered_domain"]
        except Exception:
            reg_domain = ""

    unknown = list(result.get("unknown") or [])
    cache_hit = bool(
        isinstance(meta, dict)
        and (meta.get("whois_cache_hit") or meta.get("tls_cache_hit"))
    )
    reasons = list(result.get("reasons") or [])

    entry = {
        "timestamp": datetime.now(timezone.utc).strftime("%H:%M:%S UTC"),
        "url": url[:200],
        "registered_domain": reg_domain,
        "score": int(result.get("score", 0)),
        "level": str(result.get("level", "low")),
        "reasons": reasons,
        "top_reason": reasons[0]["text"] if reasons else "No risk clues triggered.",
        "unknown": unknown,
        "model_proba": result.get("model_proba"),
        "took_ms": int(result.get("took_ms", 0)),
        "cache_hit": cache_hit,
        "combo_bonus_applied": bool(meta.get("combo_bonus_applied")) if isinstance(meta, dict) else False,
        "allowlist_applied": bool(meta.get("allowlist_applied")) if isinstance(meta, dict) else False,
        "triggered_indicators": list(meta.get("triggered_indicators", [])) if isinstance(meta, dict) else [],
    }

    with _HISTORY_LOCK:
        _SCAN_HISTORY.appendleft(entry)
        _TOTAL_SCANS += 1
        if "whois" in unknown:
            _UNKNOWN_WHOIS_COUNT += 1
        if "tls" in unknown:
            _UNKNOWN_TLS_COUNT += 1
        if cache_hit:
            _CACHE_HIT_SCANS += 1


def _load_eval_results() -> dict[str, Any]:
    """Read saved evaluation JSON summaries and chart filenames from eval/results/."""
    summary: dict[str, Any] = {"available": False, "reports": {}, "charts": []}
    if not EVAL_RESULTS_DIR.exists():
        return summary

    for json_path in sorted(EVAL_RESULTS_DIR.glob("*.json")):
        try:
            summary["reports"][json_path.name] = json.loads(
                json_path.read_text(encoding="utf-8")
            )
            summary["available"] = True
        except Exception:
            continue

    summary["charts"] = sorted(
        p.name for p in EVAL_RESULTS_DIR.glob("*.png") if p.is_file()
    )
    return summary


@app.errorhandler(RequestEntityTooLarge)
def handle_payload_too_large(_error: RequestEntityTooLarge):
    """Return a clean JSON 413 error when the request exceeds MAX_CONTENT_LENGTH."""
    return (
        jsonify(
            {
                "error": "payload_too_large",
                "message": "Request body exceeds the 64 KB limit.",
            }
        ),
        413,
    )


@app.errorhandler(404)
def handle_not_found(_error: Exception):
    """Return a clean JSON 404 error for unknown API routes."""
    return (
        jsonify(
            {
                "error": "not_found",
                "message": "The requested resource was not found.",
            }
        ),
        404,
    )


@app.errorhandler(405)
def handle_method_not_allowed(_error: Exception):
    """Return a clean JSON 405 error for unsupported HTTP methods."""
    return (
        jsonify(
            {
                "error": "method_not_allowed",
                "message": "HTTP method is not allowed for this endpoint.",
            }
        ),
        405,
    )


@app.errorhandler(500)
def handle_internal_error(_error: Exception):
    """Return a clean JSON 500 error for unexpected server failures."""
    return (
        jsonify(
            {
                "error": "internal_error",
                "message": "Unexpected internal error.",
            }
        ),
        500,
    )


@app.get("/health")
def health():
    """Return a simple liveness response for the extension and local checks."""
    return jsonify({"status": "ok"}), 200


@app.get("/dashboard")
def dashboard():
    """Serve the local monitoring dashboard HTML page."""
    return render_template("dashboard.html")


@app.get("/api/v1/dashboard-data")
def dashboard_data():
    """Return live scan history, latency/cache stats, and saved eval summaries."""
    with _HISTORY_LOCK:
        scans = list(_SCAN_HISTORY)[:50]
        total = _TOTAL_SCANS
        unknown_whois = _UNKNOWN_WHOIS_COUNT
        unknown_tls = _UNKNOWN_TLS_COUNT
        cache_hit_scans = _CACHE_HIT_SCANS

    latencies = [s["took_ms"] for s in scans]
    median_ms = round(statistics.median(latencies), 1) if latencies else 0.0
    level_counts = {
        "low": sum(1 for s in scans if s["level"] == "low"),
        "suspicious": sum(1 for s in scans if s["level"] == "suspicious"),
        "likely_phishing": sum(1 for s in scans if s["level"] == "likely_phishing"),
    }

    cache_stats = get_default_cache().stats()
    return (
        jsonify(
            {
                "scans": scans,
                "summary": {
                    "total_scans": total,
                    "recent_count": len(scans),
                    "median_took_ms": median_ms,
                    "unknown_whois_count": unknown_whois,
                    "unknown_tls_count": unknown_tls,
                    "cache_hit_scans": cache_hit_scans,
                    "level_counts": level_counts,
                    "cache": cache_stats,
                },
                "eval_results": _load_eval_results(),
            }
        ),
        200,
    )


@app.get("/api/v1/eval-asset/<path:filename>")
def eval_asset(filename: str):
    """Safely serve PNG evaluation charts from eval/results/."""
    if "/" in filename or "\\" in filename or not filename.lower().endswith(".png"):
        return (
            jsonify(
                {
                    "error": "invalid_asset",
                    "message": "Only PNG chart filenames in eval/results/ are allowed.",
                }
            ),
            400,
        )
    target = EVAL_RESULTS_DIR / filename
    if not target.is_file():
        return jsonify({"error": "not_found", "message": "Chart not found."}), 404
    return send_from_directory(EVAL_RESULTS_DIR, filename)


@app.post("/api/v1/analyze")
def analyze():
    """Validate Contract I1 {url, content} input, guard SSRF, and return phishcore analysis."""
    client_ip = request.remote_addr or "local"
    allowed, retry_after = _check_rate_limit(client_ip)
    if not allowed:
        resp = jsonify(
            {
                "error": "rate_limit_exceeded",
                "message": "Too many analysis requests; please retry shortly.",
            }
        )
        resp.status_code = 429
        resp.headers["Retry-After"] = str(retry_after)
        return resp

    if request.content_length is not None and request.content_length > MAX_BODY_BYTES:
        return handle_payload_too_large(RequestEntityTooLarge())

    data = request.get_json(silent=True)
    if not isinstance(data, dict):
        return (
            jsonify(
                {
                    "error": "invalid_json",
                    "message": "Request body must be a valid JSON object.",
                }
            ),
            400,
        )

    url = data.get("url")
    if not isinstance(url, str) or not url.strip():
        return (
            jsonify(
                {
                    "error": "invalid_url",
                    "message": "Field 'url' must be a non-empty string.",
                }
            ),
            400,
        )

    clean_url = url.strip()
    if len(url) > MAX_URL_LENGTH or len(clean_url) > MAX_URL_LENGTH:
        return (
            jsonify(
                {
                    "error": "invalid_url",
                    "message": f"Field 'url' must not exceed {MAX_URL_LENGTH} characters.",
                }
            ),
            400,
        )

    try:
        url_features = validate_public_url(clean_url, resolve_dns=True)
    except UnsafeURLError as exc:
        return (
            jsonify(
                {
                    "error": exc.code,
                    "message": exc.message,
                }
            ),
            400,
        )

    if "content" not in data or not isinstance(data["content"], dict):
        return (
            jsonify(
                {
                    "error": "invalid_content",
                    "message": "Field 'content' must be a JSON object.",
                }
            ),
            400,
        )

    options = data.get("options") if isinstance(data.get("options"), dict) else None
    result = phishcore.analyze(clean_url, data["content"], options=options)
    meta = phishcore.get_last_analysis_meta()
    _record_scan(clean_url, result, meta)

    if request.args.get("debug") == "1":
        payload = dict(result)
        payload["debug"] = {
            "features": url_features,
            "indicators": list(meta.get("triggered_indicators", [])) if isinstance(meta, dict) else [],
            "registered_domain": meta.get("registered_domain", "") if isinstance(meta, dict) else "",
            "cache_hits": {
                "whois": bool(meta.get("whois_cache_hit", False)) if isinstance(meta, dict) else False,
                "tls": bool(meta.get("tls_cache_hit", False)) if isinstance(meta, dict) else False,
            },
        }
        return jsonify(payload), 200

    return jsonify(result), 200


if __name__ == "__main__":
    app.run(host="127.0.0.1", port=5000)
