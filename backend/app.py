"""
Owner: Student B (Backend & Core)

What this file does:
    Runs the local Flask web server (`http://127.0.0.1:5000`) that connects the
    browser extension to `phishcore`. It provides `GET /health` (is the server
    awake?), `POST /api/v1/analyze` (score a page using Contract I1), and
    `GET /dashboard` (serve the live monitoring page).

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
    limit request body size (e.g., 64 KB), and restrict CORS to the extension
    and local dashboard.
"""

import ipaddress
import socket
from concurrent.futures import ThreadPoolExecutor
from time import perf_counter

from flask import Flask, jsonify, render_template, request

from backend.phishcore import cache
from backend.phishcore.features.tls_check import check_tls
from backend.phishcore.features.url import (
    extract_url_features, get_registered_domain, parse_url,
)
from backend.phishcore.features.whois_age import check_domain_age
from backend.phishcore.scoring.rules import score_indicators

app = Flask(__name__)
app.config["MAX_CONTENT_LENGTH"] = 64 * 1024  # reject bodies over 64 KB

try:
    # Only the extension and the local dashboard may call the API from a browser.
    # Postman is not a browser, so it is not affected by CORS.
    from flask_cors import CORS
    CORS(app, origins=[
        r"^chrome-extension://.*$",
        r"^moz-extension://.*$",
        r"^http://127\.0\.0\.1:5000$",
        r"^http://localhost:5000$",
    ])
except ImportError:
    pass


def error(message, status=400):
    return jsonify({"error": message}), status


@app.errorhandler(404)
def not_found(_):
    return error("not found", 404)


@app.errorhandler(405)
def bad_method(_):
    return error("method not allowed", 405)


@app.errorhandler(413)
def too_large(_):
    return error("request too large", 413)


@app.errorhandler(500)
def server_error(_):
    return error("internal server error", 500)


def is_unsafe_host(host):
    """True if host is, or resolves to, a private/loopback address (SSRF guard)."""
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        try:
            infos = socket.getaddrinfo(host, None)
        except OSError:
            return False  # unresolvable: the lookups will fail as unknown
        addrs = [ipaddress.ip_address(i[4][0]) for i in infos]
    return any(
        a.is_private or a.is_loopback or a.is_link_local
        or a.is_reserved or a.is_unspecified or a.is_multicast
        for a in addrs
    )


def url_indicators(features):
    """Map extract_url_features() output to indicator IDs.
    The key names are GUESSES: check them with ?debug=1 and weights.json."""
    mapping = {
        "ip_host": ["is_ip", "ip_host", "has_ip"],
        "punycode_or_mixed_script": ["has_punycode", "has_mixed_scripts", "punycode", "mixed_script"],
        "at_symbol": ["has_at_symbol", "at_symbol", "has_at"],
        "deep_subdomain": ["deep_subdomain", "has_deep_subdomain"],
        "suspicious_keyword": ["has_suspicious_keyword", "suspicious_keyword", "suspicious_keywords"],
        "long_url": ["is_long_url", "long_url", "url_too_long"],
        "suspicious_tld": ["suspicious_tld", "has_suspicious_tld"],
        "http": ["is_http", "http", "uses_http"],
    }
    return [
        ind_id for ind_id, keys in mapping.items()
        if any(features.get(k) for k in keys)
    ]


def whois_part(domain):
    cached = cache.get_cached(domain, "whois")
    if cached is not None:
        return cached, True
    result = check_domain_age("https://" + domain)
    cache.set_cached(domain, "whois", result)  # refuses unknown results
    return result, False


def tls_part(host, domain, scheme):
    cached = cache.get_cached(domain, "tls")
    if cached is not None:
        return cached, True
    result = check_tls(host, scheme=scheme)
    cache.set_cached(domain, "tls", result)
    return result, False


@app.route("/health", methods=["GET"])
def health():
    return jsonify({
        "status": "ok",
        "message": "Phishing Detector Backend is running"
    })


@app.route("/dashboard", methods=["GET"])
def dashboard():
    return render_template("dashboard.html")


@app.route("/api/v1/analyze", methods=["POST"])
def analyze():
    start = perf_counter()

    body = request.get_json(silent=True)
    if not isinstance(body, dict):
        return error("body must be a JSON object")

    url = body.get("url")
    if not isinstance(url, str) or not url.strip() or len(url) > 2048:
        return error("'url' must be a non-empty string (max 2048 chars)")

    parsed = parse_url(url)
    if parsed["scheme"] not in ("http", "https") or not parsed["host"]:
        return error("only valid http/https URLs are accepted")

    host = parsed["host"]
    if is_unsafe_host(host):
        return error("private or loopback hosts are not allowed")

    # I1/I2: page data arrives as "content" (older drafts used "signals").
    content = body.get("content")
    if not isinstance(content, dict):
        content = body.get("signals")
    if not isinstance(content, dict):
        content = {}

    options = body.get("options") if isinstance(body.get("options"), dict) else {}
    domain = get_registered_domain(host)

    features = extract_url_features(url)
    indicators = url_indicators(features)
    unknown = []
    cache_hits = {}

    if domain:
        with ThreadPoolExecutor(max_workers=2) as pool:
            f_whois = pool.submit(whois_part, domain)
            f_tls = pool.submit(tls_part, host, domain, parsed["scheme"])
            whois_res, cache_hits["whois"] = f_whois.result()
            tls_res, cache_hits["tls"] = f_tls.result()

        age = whois_res.get("age_category")
        if age == "under_30_days":
            indicators.append("domain_age_lt_30d")
        elif age == "30_to_180_days":
            indicators.append("domain_age_30_180d")
        elif age == "unknown":
            indicators.append("whois_unavailable_or_redacted")
            unknown.append("whois")

        indicators += tls_res.get("indicators", [])
        unknown += tls_res.get("unknown", [])
    else:
        unknown.append("whois")  # IP hosts have no registered domain

    scored = score_indicators(
        indicators,
        registered_domain=domain,
        has_password_field=bool(content.get("has_password_field")),
        options=options,
    )

    response = {
        "score": scored["score"],
        "level": scored["level"],
        "reasons": scored["reasons"],
        "unknown": sorted(set(unknown)),
        "model_proba": None,
        "took_ms": int((perf_counter() - start) * 1000),
    }

    if request.args.get("debug") == "1":
        response["debug"] = {
            "features": features,
            "indicators": indicators,
            "registered_domain": domain,
            "cache_hits": cache_hits,
        }
    return jsonify(response)


if __name__ == "__main__":
    app.run(host="127.0.0.1", debug=True, port=5000)