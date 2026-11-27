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
