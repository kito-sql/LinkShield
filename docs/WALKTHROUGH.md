# LinkShield — Beginner-First, Time-Optimized Build Walkthrough

> **Who this guide is for:** A total beginner in cybersecurity, browser extensions, and phishing detection who needs to build **LinkShield** as fast as possible, understand *why* every piece exists, avoid "vibe-coding" traps that break grading or security, and walk into the *soutenance* (live defense) with a rock-solid working demo and honest metrics.

---

## Table of Contents

1. [Current Folder & GitHub Audit Summary](#1-current-folder--github-audit-summary)
2. [Domain Crash Course (Zero to Confident)](#2-domain-crash-course-zero-to-confident)
3. [Best UI & Monitoring Strategy (Time-Boxed & Defense-Ready)](#3-best-ui--monitoring-strategy-time-boxed--defense-ready)
4. [Compressed Fast-Track Step-by-Step Build Guide](#4-compressed-fast-track-step-by-step-build-guide)
5. [Vibe-Coding Guardrails & Prompt Pack](#5-vibe-coding-guardrails--prompt-pack)

---

## 1. Current Folder & GitHub Audit Summary

### 1.1 Exact Current State of `C:\Users\kito\Desktop\LinkShield`

| Item | Current Status | Notes |
| --- | --- | --- |
| `.git/` | **Present & Isolated** | Initialized on branch `main`; `rev-parse --show-toplevel` is `C:/Users/kito/Desktop/LinkShield` (separate from `C:\Users\kito\.git`). |
| `origin` Remote | **Configured** | `https://github.com/kito-sql/LinkShield.git` — currently **empty** (`isEmpty: true`) and **public** (`isPrivate: false`). |
| `.gitignore` | **Present** | Ignores `.venv/`, `__pycache__/`, `node_modules/`, `dist/`, `.env`, `*.sqlite*`, `eval/snapshots/*.html`, `eval/datasets/*.jsonl`, `eval/datasets/*.csv`, `eval/results/*.png`, OS/editor junk; keeps `docs/`, `extension/`, `backend/`, `data/`, `tests/`, `testvectors/`, `eval/*.py`, `README.md`, `requirements.txt` tracked. |
| Local Git Config | **Configured** | `user.name=kito-sql`, `user.email=yamifromtheblackbulls@gmail.com` (set locally inside `LinkShield/.git`). |
| `Sujet-1-Cybersécurité-Détecteur-de-pages-de-phishing.pdf` | **Present** (2 pp., 62,174 B) | Untracked. Official French project brief. |
| `Phishing_Detector_Refined_Architecture_and_Student_Plan.pdf` | **Present** (25 pp., 91,768 B) | Untracked. Detailed architecture, 19 indicators, Contracts I1–I6, 4-week student plan. |
| Code / Tests / Data | **Not created yet** | `extension/`, `backend/`, `data/`, `tests/`, `testvectors/`, `eval/`, `README.md`, `requirements.txt`, `.venv/` do not exist yet. |

> [!CAUTION]
> **CRITICAL PARENT-REPO RULE (`C:\Users\kito\.git`)**
> Your home folder `C:\Users\kito` has an empty `.git` directory. **NEVER** run `git add` or `git commit` from `C:\Users\kito`. Always either `cd C:\Users\kito\Desktop\LinkShield` first or pass `-C "C:\Users\kito\Desktop\LinkShield"` to every `git` command.

> [!WARNING]
> **PUBLIC GITHUB REPO WARNING ABOUT THE 2 PDFs**
> `https://github.com/kito-sql/LinkShield` is currently **PUBLIC** (`isPrivate: false`). Before running your first `git commit` & `git push`, decide one of two options so you don't accidentally publish course/internal PDFs to the public internet:
> - **Option A (Recommended if unsure):** Make the repo private right now:
>   `gh repo edit kito-sql/LinkShield --visibility private`
> - **Option B (Keep repo public, exclude PDFs):** Append `*.pdf` to `.gitignore` (or move the two PDFs to a parent folder outside the repo) before `git add`.

### 1.2 Local Tooling Audit (Windows Machine)

| Tool / Browser / Package | Status | How LinkShield Uses It |
| --- | --- | --- |
| Python `3.14.6` (`C:\Python314\python.exe`) + `uv 0.11.29` | **Installed** | Create isolated project `.venv` with `uv` (much faster than `pip`). |
| Node `v24.16.0` + `npm 11.12.1` | **Installed** | Run JS unit tests (`node --test`) for `lib/urlFeatures.js` against `testvectors/url_features.json` without any heavy bundler. |
| `git 2.53.0` + `gh` CLI (logged in as `kito-sql`) | **Installed** | Isolated repo management + GitHub PRs/issues. |
| Microsoft Edge (`msedge.exe`) & Firefox (`firefox.exe`) | **Installed** | **Edge** loads Chromium Manifest V3 (`extension/`) natively via `edge://extensions`! Use Edge for fast MV3 dev/demo. |
| Google Chrome (`chrome.exe`) | **Missing** | Not needed — Edge is Chromium-based and runs the exact same MV3 extension. |
| `pytest`, `flask-cors`, `tldextract`, `python-whois`, `scikit-learn` | **Missing globally** | Install cleanly inside `.venv` via `uv pip install` (Phase 0). *(Global Python already has Flask, requests, httpx, bs4, cryptography, jsonschema, pandas, numpy, matplotlib, idna.)* |

### 1.3 Exact First Git Commit & Push Workflow (PowerShell)

Run these from PowerShell once you've handled the PDF visibility choice above:

```powershell
# 1. Verify you are targeting LinkShield's isolated .git (NOT C:\Users\kito\.git)
git -C "C:\Users\kito\Desktop\LinkShield" rev-parse --show-toplevel
git -C "C:\Users\kito\Desktop\LinkShield" status -sb

# 2. (Optional) If keeping repo public and you want to exclude the 2 PDFs:
Add-Content -Path "C:\Users\kito\Desktop\LinkShield\.gitignore" -Value "`n# Course & planning PDFs`n*.pdf"

# 3. Stage, commit, and push main
git -C "C:\Users\kito\Desktop\LinkShield" add .gitignore docs/
git -C "C:\Users\kito\Desktop\LinkShield" commit -m "chore: initial repo setup and build walkthrough"
git -C "C:\Users\kito\Desktop\LinkShield" push -u origin main
```

*If HTTPS push asks for credentials or fails because `gh` is configured for SSH, either sign in via Git Credential Manager when prompted or switch `origin` to SSH:*
```powershell
git -C "C:\Users\kito\Desktop\LinkShield" remote set-url origin git@github.com:kito-sql/LinkShield.git
git -C "C:\Users\kito\Desktop\LinkShield" push -u origin main
```

---

## 2. Domain Crash Course (Zero to Confident)

You don't need a cybersecurity degree to build LinkShield well. You only need **9 concrete mental models** — each one directly explains a rule in your code or prevents a classic bug.

### 2.1 URL Anatomy & the Public Suffix List (`.co.uk` Trap)

Every URL has a strict structure defined by RFC 3986 / WHATWG URL standard:

```text
https://www.paypal.com@login.secure.paypal.evil.co.uk:8443/signin/verify?id=42#top
\___/   \____________/\___________/\__________/ \____/ \___/\____________/\____/ \__/
  |           |             |            |         |     |        |          |     |
scheme    userinfo      subdomains   registered  public port    path       query fragment
        (TRAP!)                    domain/eTLD+1 suffix
                                   ("evil.co.uk")
```

**Why naive code fails:**
A beginner often writes `host.split(".")[-2:]` to get the "main domain".
- On `login.bank.com` → `["bank", "com"]` → `bank.com` (happens to work).
- On `login.paypal.co.uk` → `["co", "uk"]` → **`co.uk`** (BROKEN! Every `.co.uk` site would look like it shares one domain, breaking allowlists and off-domain link checks!).

**The right rule:** Use the **Public Suffix List (PSL)** (`tldextract` in Python; PSL-aware suffix check in JS) to split `host` into:
- **Public Suffix (eTLD):** `.com`, `.co.uk`, `.gouv.fr`, `.github.io`
- **Registered Domain (eTLD+1):** `evil.co.uk`, `paypal.com` — the domain someone actually bought and controls.
- **Subdomains:** everything to the left of the registered domain (`login.secure.paypal`).

### 2.2 The `@` Userinfo Trick

Historically, browsers allowed usernames/passwords inside URLs: `https://username@actual-host.com/path`.

```text
What a human reads:     https://www.paypal.com @ evil.example /login
                                \____________/   \__________/
What the browser does:          ignore as user   CONNECT HERE!
```

Even though modern browsers warn or hide userinfo, attackers still use `https://paypal.com-security-check@198.51.100.7/login` in emails and links to fool humans reading left-to-right. **Any `@` in the URL before the path (`url.username` or `@` in authority) immediately adds +10 points.**

### 2.3 Punycode & Homoglyphs (`xn--`)

DNS only understands ASCII letters, digits, and hyphens. To support international domains like `café.fr`, DNS uses **Punycode** — encoding Unicode into ASCII starting with `xn--`.

Attackers abuse **homoglyphs** (characters from different alphabets that look identical):
- Latin `a` (U+0061) vs Cyrillic `а` (U+0430)
- `pаypal.com` (with Cyrillic `а`) encodes in DNS as `xn--pypal-4ve.com`.

**Rule of thumb (+20 points):**
- Check if any hostname label starts with `xn--` (Punycode) **OR** mixes multiple Unicode scripts (e.g., Latin + Cyrillic/Greek) inside the same label.
- *Nuance:* Pure non-Latin legitimate sites (e.g., Japanese or Arabic domains) use Punycode legitimately — don't auto-ban a page for `xn--` alone (+20 is below the 60 threshold!).

### 2.4 Why Valid HTTPS / Let's Encrypt ≠ Safe

> [!IMPORTANT]
> **Biggest beginner myth in security:** "It has the green/HTTPS padlock, so it's safe."
> **Reality:** Over 80% of modern phishing sites use valid HTTPS!

Why? Because **Let's Encrypt** issues free, automated, completely valid TLS certificates in ~30 seconds to *anyone* who controls a domain — including `evil-bank-login.xyz`.

What HTTPS actually proves vs what it does NOT prove:
- **Proves:** Traffic between your browser and `evil-bank-login.xyz` is encrypted (nobody on public Wi-Fi can eavesdrop).
- **Does NOT prove:** `evil-bank-login.xyz` is a real bank.

So in LinkShield:
- Using plain `http://` instead of `https://` adds **+10** (unencrypted transport).
- Having valid HTTPS adds **0** (neutral — *not* minus points!).
- Only **broken TLS** (missing/expired/self-signed/hostname mismatch: **+15**) or a **brand-new certificate issued < 14 days ago** (**+5**, weak clue because Legitimate sites auto-renew certs every 60–90 days too!) adds risk.

### 2.5 RDAP vs WHOIS & Why Failures Must Return `unknown`

Legitimate banks and universities usually own domains registered years ago. Phishing campaigns spin up throwaway domains that get blocked within days — so **domain age** is one of the strongest signals:
- `< 30 days`: **+25 points**
- `30–180 days`: **+10 points**
- `> 180 days`: **0 points**

**How to look it up:**
1. **RDAP first** (Registration Data Access Protocol): modern, structured JSON over HTTPS (`https://rdap.org/domain/<registered_domain>`).
2. **WHOIS fallback**: older unstructured plain-text protocol on port 43 (`python-whois`), messy to parse across TLDs.
3. **Hard 3-second timeout** + run in **parallel** with TLS check + **24-hour SQLite cache** keyed by registered domain.

**Why failures MUST return `unknown` (never "safe"):**
RDAP/WHOIS lookups regularly fail due to timeouts, rate limits, country TLDs without public RDAP, or GDPR redaction of creation dates.
- If a lookup fails, **NEVER** default `age_days = 9999` (pretending it's old/safe) or `age_days = 0` (pretending it's brand new!).
- Instead: record `"whois"` in `response.unknown`, add the small uncertainty weight (**+5** per the 19-indicator table), and display an honest warning in the UI: *"Domain age could not be verified."*

### 2.6 DOM Signals Without Capturing Passwords (Privacy Rule)

Your extension has access to the live webpage DOM inside `content.js`. That creates a huge privacy responsibility: **you are building a security tool, not spyware.**

| What `content.js` MAY read (Contract I2) | What `content.js` MUST NEVER read or send |
| --- | --- |
| `Boolean(document.querySelector('input[type="password"]'))` | `.value` of ANY `<input>`, `<textarea>`, or `<select>` |
| Hostnames extracted from `<form action="...">` attributes | Keystrokes, clipboard, cookies, `localStorage`, session tokens |
| `document.title` and short heading text (`h1`, `h2`) for brand match | Full body HTML, personal emails/names displayed on screen |
| Count of hidden `<iframe>` elements (`display:none`, `0x0`, `visibility:hidden`) | General browsing history saved across sessions |
| Ratio of `<a href>` links pointing outside current registered domain | Query parameters containing tokens when avoidable |

### 2.7 MV3 Extension Architecture + CORS

Chrome and Edge use **Manifest V3 (MV3)**. An MV3 extension is split into three isolated worlds that talk via message passing:

```mermaid
flowchart LR
    subgraph Browser["Edge / Chrome MV3 Extension"]
        CS["content.js<br/>(Runs inside webpage)<br/>Reads DOM → I2 JSON"]
        BG["background.js<br/>(Service Worker)<br/>Tab events, quick URL check,<br/>4s fetch timeout, tab cache, badge"]
        POP["popup.html / popup.js<br/>(Ephemeral UI)<br/>Score, Top-3 reasons, Details, Replay"]
        CS -->|"chrome.runtime.sendMessage (I2)"| BG
        POP <-->|"get/refresh tab result"| BG
    end

    subgraph LocalBackend["Local Python Server (127.0.0.1:5000)"]
        API["Flask app.py<br/>CORS check + SSRF guard<br/>POST /api/v1/analyze (I1)<br/>GET /dashboard (Monitor)"]
        CORE["phishcore.analyze()<br/>URL + Content + Brand +<br/>Parallel RDAP/TLS + SQLite Cache"]
        API --> CORE
    end

    BG -->|"HTTPS/HTTP POST JSON + CORS<br/>(4s AbortController timeout)"| API
```

**Why CORS matters here:**
Because `background.js` runs from an extension origin (`chrome-extension://<extension-id>`), Flask will block or fail `fetch()` preflight (`OPTIONS`) requests unless Flask explicitly returns `Access-Control-Allow-Origin` for your extension origin (never leave wide-open `*` in production/hardened mode if avoidable, or lock it to `chrome-extension://*` / configured extension ID during dev).

### 2.8 SSRF Boundaries (Don't Turn Your Backend into a Scanner)

Your Flask API accepts a `url` from an HTTP client and makes **outbound network connections** (TLS socket on port 443, RDAP HTTPS request, WHOIS port 43).
Without validation, an attacker (or malicious webpage) could send:
- `http://127.0.0.1:5000/...` (loopback — hits your own machine)
- `http://192.168.1.1/admin` (private LAN router)
- `http://169.254.169.254/latest/meta-data/` (cloud metadata SSRF)
- `file:///C:/Windows/win.ini` (local file scheme)

**Mandatory Pre-Flight Guard (in `backend/app.py` / `phishcore` BEFORE any outbound socket/HTTP call):**
1. Allow **only** `http` and `https` schemes.
2. Reject empty hostnames and reject oversized JSON bodies (e.g., > 64 KB).
3. If host is an IP literal, verify with Python's `ipaddress.ip_address()` that it is **global** (NOT `is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved`, `is_unspecified`). Note: if a raw public IP is passed, still score the `ip_host` indicator (+25), or block private/loopback IPs with HTTP `400`.
4. **Before opening TLS/RDAP**, resolve DNS (`socket.getaddrinfo`) and verify **every** resolved IP is global (prevents DNS rebinding like `localtest.me -> 127.0.0.1`).

### 2.9 Evaluation & ML Traps (Why Beginners Get Fake 99% Scores)

| Trap | Why It Happens | LinkShield Fix |
| --- | --- | --- |
| **Accuracy Paradox** | If 95% of pages you test are safe and your detector always says "Safe", you get 95% accuracy and **0% phishing detection**. | Always report **Confusion Matrix (TP/FN/FP/TN)**, **Recall** (`TP/(TP+FN)`), **FPR** (`FP/(FP+TN)`, target `<= 2%` to investigate), **Precision**, **F1**, and **ROC/AUC**. |
| **Dead Phishing URLs** | Phishing domains get taken down in hours. Running live checks next week gives timeouts instead of real DOM/TLS signals. | Save **Offline Feature Snapshots (`C5`)** in an isolated VM/container, count unreachable URLs honestly (never silently drop them!), and evaluate offline via `phishcore.analyze(..., options={"offline": True})`. |
| **Domain Leakage** | `evil.com/login1` is in the 70% dev set and `evil.com/login2` is in the 30% test set. Your detector "memorizes" `evil.com`. | Deduplicate URLs first, then **group by registered domain** before doing the **70% dev / 30% held-out test split**. Freeze the 30% test set and run it **ONCE** at the very end. |
| **Homepage vs Deep-Link Bias** | Comparing `https://google.com` (legit homepage) vs `https://evil.com/auth/login.php?id=99` (phish deep URL) teaches the detector that "long URLs = phishing". | Include **real legitimate login pages and deep URLs** (bank/mail/university logins) in the legitimate class! |
| **Allowlist Illusion** | Legitimate URLs come from Tranco Top 1M, and your popular-domain allowlist also uses Tranco → artificially gives **0% FPR**. | Always report evaluation metrics **both with Allowlist ON and Allowlist OFF**! |

### 2.10 Reference: The 19 Starting Indicators & Frozen Contracts (I1–I6)

#### All 19 Starting Indicators & Scoring Math (Refined Plan pp. 4–5)

| Group | Indicator | Pts | Condition / Notes |
| --- | --- | --- | --- |
| **URL (8)** | IP address host | +25 | Host is IPv4 or IPv6 literal instead of domain |
| | Punycode / mixed-script | +20 | `xn--` label or mixed Unicode scripts |
| | Brand in subdomain/path | +20 | Known brand appears in subdomain/path, not registered domain |
| | `@` symbol in URL | +10 | Userinfo `@` trap before path |
| | `> 3` subdomain levels | +8 | Deep subdomain chain left of registered domain |
| | Suspicious words | +5 | `login`, `verify`, `update`, etc. in host/path |
| | URL length `> 75` chars | +5 | Weak signal alone |
| | Suspicious TLD | +5 | TLD on maintained suspicious list |
| **Transport (1)** | Uses `http://` | +10 | Unencrypted HTTP instead of HTTPS |
| **Domain (3)** | Age `< 30` days | +25 | Very new domain via RDAP/WHOIS |
| | Age `30–180` days | +10 | Relatively new domain |
| | WHOIS/RDAP unavailable/redacted | +5 | Fail-honest weak uncertainty clue (+ added to `unknown`) |
| **Cert (2)** | Missing/expired/self-signed/mismatch | +15 | TLS check failure on port 443 |
| | Cert issued `< 14` days ago | +5 | Weak clue (auto-renewals happen often) |
| **Content (5)** | Password field present | +10 | Weak alone (real logins have password fields!) |
| | Form submits to 3rd-party domain | +25 | `form_action_domains` ≠ page registered domain |
| | Text/title/logo brand mismatch | +25 | Page claims a brand while hosted elsewhere |
| | Hidden iframe / page trick | +5 | `hidden_iframes > 0` |
| | `> 50%` off-domain links | +5 | `offdomain_link_ratio > 0.50` |

**Scoring Combination Rules:**
1. **Sum** all triggered indicator weights from `weights.json`.
2. **Combination Bonus (+15):** Add `+15` if `has_password_field` is true **AND** (`domain_age < 30 days` **OR** `brand_mismatch` is true).
3. **Popular Allowlist Cap (`<= 10`):** If the page's registered domain is on `data/allowlist.txt` **AND** no form submits to a third-party domain, cap `score` at `10`.
4. **Hard Cap (`100`):** `score = min(score, 100)`.
5. **Risk Levels:** `0–29` → `"low"` | `30–59` → `"suspicious"` | `60–100` → `"likely_phishing"` *(agree exact string enum in I1, e.g. `"low"`, `"suspicious"`, `"high"` / `"likely_phishing"`, and keep it identical everywhere!)*.

#### Frozen Contracts I1–I6 (Refined Plan p. 6)

- **I1 — API Request & Response (`POST /api/v1/analyze`):**
  ```json
  // Request
  {
    "url": "https://example-login.test/verify",
    "content": {
      "has_password_field": true,
      "form_action_domains": ["collector.test"],
      "title": "Sign in to your account",
      "brand_hits": ["examplebank"],
      "hidden_iframes": 0,
      "offdomain_link_ratio": 0.40
    }
  }

  // Response (verbatim illustrative snippet from PDF p. 6; under the 0–29 / 30–59 / 60–100 thresholds, score 65 maps to "likely_phishing")
  {
    "score": 65,
    "level": "suspicious",
    "reasons": [
      { "id": "form_third_party", "points": 25, "text": "Your data would be sent to another website." }
    ],
    "unknown": ["whois"],
    "model_proba": null,
    "took_ms": 840
  }
  ```
- **I2 — Content Signals (`content.js` → `background.js`):** exact keys `{has_password_field, form_action_domains, title, brand_hits, hidden_iframes, offdomain_link_ratio}`.
- **I3 — Indicator Catalogue & Weights:** `backend/phishcore/scoring/indicators.json` (stable IDs, groups, plain-English explanations — Student C) + `backend/phishcore/scoring/weights.json` (tunable point values — Student C).
- **I4 — `phishcore` Python Entrypoint:** `analyze(url: str, signals: dict, options: dict | None = None) -> dict` supporting both `offline=False` (live RDAP/TLS) and `offline=True` (pre-saved snapshot facts).
- **I5 — Dataset Record (`eval/datasets/*.jsonl`):** `{url, registered_domain, label, source, collected_at, split, unreachable, signals, domain_facts, tls_facts}`.
- **I6 — Shared URL Test Vectors (`testvectors/url_features.json`):** `>= 40` URLs with expected feature booleans/counts tested by **both** `pytest` (Python) and `node --test` (JS).

---

## 3. Best UI & Monitoring Strategy (Time-Boxed & Defense-Ready)

### 3.1 Why a 2-Part UI Is the Fastest & Strongest Strategy

Do **not** waste 3–5 days setting up React, Vite, TypeScript, Tailwind, or a separate frontend repo. You only need **two ultra-lean interfaces** using plain HTML/CSS/vanilla JS:

```text
+------------------------------------------+     +--------------------------------------------------+
| Part (a): MV3 Extension Popup & Badge    |     | Part (b): Flask Live Console (GET /dashboard)    |
| -> What the end user sees on every tab   |     | -> What YOU & the jury see during soutenance     |
| -> Zero build step (vanilla HTML/CSS/JS) |     | -> Served directly by Flask (zero Vite/React!)   |
+------------------------------------------+     +--------------------------------------------------+
```

### 3.2 Part (a): MV3 Extension Popup & Badge (`extension/popup/`)

Every piece of the popup maps directly to **Tasks A2, A7, A9** and the *soutenance* evaluation criteria (*"ergonomie de l'alerte"*):

1. **Toolbar Badge (Always Visible):**
   - Color + short text/symbol so it never relies on color alone:
     - `LOW` (green, e.g. `✓`)
     - `SUSP` (amber, e.g. `!`)
     - `HIGH` (red, e.g. `✕`)
     - `UNK` (grey/amber, e.g. `?` when checking or when WHOIS/TLS failed heavily)
     - `OFF` (slate, e.g. `⏻` when Flask backend is unreachable)
2. **Popup Header (Above the Fold):**
   - **Risk level in plain words** (`Low Risk`, `Suspicious — Proceed with Caution`, `Likely Phishing`) + **Symbol + Color banner**
   - **Numeric Score:** e.g. `65 / 100`
   - **Scanned Domain:** show the extracted `registered_domain` boldly so users immediately spot `paypal.evil.co.uk` vs `paypal.com`.
3. **Top 3 Reasons First:**
   - Sorted descending by `points` from Contract I1 `reasons[]`, written in plain human language (e.g., *"Your password form sends data to another website (collector.test)"* rather than `"form_third_party: +25"`).
4. **"Details" Accordion (Collapsed by Default):**
   - Remaining triggered indicators (`reasons[3:]`), `unknown` checks banner (e.g., *"⚠ Domain age (WHOIS/RDAP) could not be checked"*), `took_ms`, optional `model_proba`, and quick JS vs backend status.
5. **Explicit Non-Safe Failure States (A2 / A7):**
   - **API Offline State:** Distinct slate/orange banner *"Local analysis server is offline — page has NOT been verified"* + limited local URL warning if JS heuristics fired. **Never** show green!
   - **Unknown State:** Clearly badges which external checks (`whois`, `tls`) timed out or were redacted.
6. **Replay Demo Mode (A9 — Critical for Soutenance!):**
   - A small **"Demo / Replay Mode"** toggle in the popup footer letting you pick from saved safe fixtures (`1. Trusted Site`, `2. Legit Login Page`, `3. Saved Phishing Replay`, `4. Unknown WHOIS`, `5. Backend Offline`).
   - **Why:** During your live defense, you must **NEVER** visit a live malware URL on a projector, and school Wi-Fi can fail. Replay Mode guarantees a flawless, ethical 4-step demo in 60 seconds!

### 3.3 Part (b): Flask-Served Live Monitoring & Telemetry Console (`GET /dashboard`)

Since Flask is already running locally on `127.0.0.1:5000`, adding **one route (`GET /dashboard`)** serving a single `backend/templates/dashboard.html` gives you a "cybersecurity command center" for **~1.5 hours of work** — with **zero** frontend build pipeline!

Include these 6 panels on `GET /dashboard`:

1. **Live URL Scan Feed:** Rolling table of the last 50 `POST /api/v1/analyze` requests (timestamp, URL/domain, score, level badge, top reason, cache hit/miss).
2. **Latency (`took_ms`) & Cache Hit-Rate Panel:** Live median `took_ms` (vs target budget), slow-request indicator, and 24h SQLite cache hit % (proves B5 & B8 directly!).
3. **RDAP / TLS `unknown` Tracker:** Counter/percentage of scans where `whois` or `tls` returned `unknown` (proves fail-honest handling to the jury).
4. **19-Indicator Breakdown Inspector:** Click any row in the scan feed to see every indicator that fired, its points, whether the `+15` combo bonus fired, whether the Allowlist `<= 10` cap fired, and `model_proba`.
5. **Safe Manual Sandbox / Fixture Tester:** Paste any test URL or select a saved I2 JSON fixture to test `phishcore.analyze()` live without opening suspicious pages in the browser.
6. **`eval/results/` Metrics & ROC Viewer:** Reads the latest saved evaluation summary JSON + ROC/confusion-matrix PNGs produced by `eval/run_eval.py` (showing TP, FN, FP, TN, Recall, FPR, Precision, F1, Allowlist ON vs OFF) right inside the browser.

### 3.4 Optional Tier 3: Full-Page Warning Interstitial (`Drop-If-Rushed`)

Only build a full-page blocking warning (`extension/warning.html` injected/redirected on `score >= 60` with a *"Back to safety"* / *"Proceed anyway"* button) **after** Phases 0–4 and the usability test are completely finished. A clean popup + `/dashboard` already fulfills 100% of the subject requirements.

---

## 4. Compressed Fast-Track Step-by-Step Build Guide

### 4.1 Scope Triage Table (What to Build First, What to Drop If Short on Time)

| Priority | Feature / Component | Why |
| --- | --- | --- |
| **MUST-HAVE** | MV3 extension skeleton + badge + readable popup (`low`/`suspicious`/`likely_phishing`/`offline`/`unknown`) | Core user deliverable (`Sujet-1` + `A1, A2, A6, A7`) |
| **MUST-HAVE** | Privacy-safe `content.js` (I2) + `backend/features/content.py` | Detects password + 3rd-party form + off-domain links + hidden iframes |
| **MUST-HAVE** | Flask API (`GET /health`, `POST /api/v1/analyze`) + single shared `phishcore.analyze()` | Prevents live API & offline eval from diverging (`I1, I4`) |
| **MUST-HAVE** | URL checks (`url.py` + `lib/urlFeatures.js`) verified by ≥40 `I6` test vectors | Catches IP hosts, `@`, Punycode, deep subdomains, suspicious words/TLDs |
| **MUST-HAVE** | API hardening (HTTP/HTTPS only, SSRF private/loopback IP block, request limit, CORS) | Mandatory security boundary (`B7`) |
| **MUST-HAVE** | Labelled dataset (PhishTank/OpenPhish + Tranco + legit logins), deduped, domain-grouped 70/30 split + `eval/run_eval.py` | Required for credible TP/FP metrics in report (`Sujet-1` + `C3, C4, C6`) |
| **SHOULD-HAVE** | RDAP-first + WHOIS domain age + TLS port 443 check (parallel, 3s timeout, 24h SQLite cache, `unknown` handling) | Major accuracy boost + core cybersecurity concept (`B4, B5`) |
| **SHOULD-HAVE** | Curated `data/brands.json` (20–30 brands) + `brand.py` + popular `data/allowlist.txt` | Enables brand mismatch (+25) & allowlist ON/OFF comparison (`C2`) |
| **SHOULD-HAVE** | Offline feature snapshots (`C5`) + Popup Replay Mode (`A9`) + `GET /dashboard` monitor | Makes eval reproducible & soutenance demo 100% crash-proof |
| **DROP-IF-RUSHED** | Optional `scikit-learn` ML model (`B9, C8`) | Only add *after* rule-based eval passes; never compromise held-out protocol for ML |
| **DROP-IF-RUSHED** | Full-page warning interstitial (`warning.html`) | Popup + badge is sufficient for v1 |
| **DROP-IF-RUSHED** | Firefox packaging / `web-ext` cross-browser tweaks | Build & demo on Edge MV3 first; port to Firefox only if ahead of schedule |

---

### 4.2 Target Repository Structure (Refined Plan p. 23 + Dashboard)

```text
C:\Users\kito\Desktop\LinkShield\
├── .gitignore
├── README.md
├── requirements.txt
├── extension/
│   ├── manifest.json
│   ├── background.js
│   ├── content.js
│   ├── lib/urlFeatures.js
│   ├── fixtures/demo_responses.json
│   └── popup/
│       ├── popup.html
│       ├── popup.css
│       └── popup.js
├── backend/
│   ├── app.py
│   ├── templates/dashboard.html          # Part (b) Flask Monitoring Console
│   └── phishcore/
│       ├── __init__.py                   # Exports analyze(url, signals, options) (I4)
│       ├── cache.py                      # 24h SQLite cache by registered domain
│       ├── features/
│       │   ├── __init__.py
│       │   ├── url.py                    # Student B
│       │   ├── content.py                # Student A
│       │   ├── brand.py                  # Student C
│       │   ├── whois_age.py              # Student B
│       │   └── tls_check.py              # Student B
│       └── scoring/                      # Student C: C2b (formerly B6)
│           ├── __init__.py
│           ├── rules.py
│           ├── indicators.json           # Catalogue of 19 IDs + human text (I3)
│           └── weights.json              # Tunable weights + thresholds (I3)
├── data/
│   ├── brands.json                       # 20–30 brands + official domains + keywords
│   └── allowlist.txt                     # Top popular legitimate registered domains
├── testvectors/
│   └── url_features.json                 # >= 40 shared Python + JS URL test vectors (I6)
├── tests/
│   ├── test_url.py
│   ├── test_content.py
│   ├── test_whois_tls.py
│   ├── test_scoring.py
│   ├── test_api_security.py
│   └── test_url_js.mjs                   # Node test runner loading testvectors/url_features.json
├── eval/
│   ├── collect.py
│   ├── snapshot.py
│   ├── run_eval.py
│   ├── datasets/                         # dev.jsonl, heldout_test.jsonl (gitignored if huge)
│   ├── snapshots/                        # offline signal snapshots
│   └── results/                          # metrics.json, tuning_log.md, roc.png
└── docs/
    ├── WALKTHROUGH.md                    # This guide
    ├── LinkShield_Walkthrough.html       # Interactive offline studio
    ├── decisions.md                      # Interface change log
    └── interfaces/                       # Frozen I1–I5 sample JSON files
```

---

### 4.3 Chronological Phases (Windows PowerShell Commands & Done Gates)

#### Phase 0 — Environment & Repo Setup (Day 1, ~45 min)

1. Handle the public-repo PDF decision (Section 1.1) and commit initial files.
2. Create `requirements.txt` and spin up `.venv` with `uv`:

```powershell
cd C:\Users\kito\Desktop\LinkShield

# Create requirements.txt (add scikit-learn only later if doing optional ML)
@"
flask>=3.1.0
flask-cors>=5.0.0
requests>=2.32.0
httpx>=0.28.0
tldextract>=5.1.0
python-whois>=0.9.4
idna>=3.10
jsonschema>=4.23.0
beautifulsoup4>=4.12.0
pandas>=2.2.0
numpy>=2.0.0
matplotlib>=3.9.0
pytest>=8.3.0
"@ | Out-File -Encoding utf8 requirements.txt

uv venv .venv
.\.venv\Scripts\Activate.ps1
uv pip install -r requirements.txt
```

**Done Check (Phase 0):**
```powershell
python -c "import flask, flask_cors, tldextract, whois, idna, pytest; print('ENV OK')"
git -C "C:\Users\kito\Desktop\LinkShield" status -sb
```
Expected: `ENV OK` and clean `git status` after committing `.gitignore`, `requirements.txt`, `docs/`.

---

#### Phase 1 — Frozen Contracts I1–I5 & Walking Vertical Slice (Days 1–3)

Goal: **Before writing clever heuristics**, freeze JSON shapes (`docs/interfaces/i1_request.json`, `i1_response.json`, `i2_content.json`, `i5_dataset.json`) and connect a working end-to-end skeleton.

1. **Backend Skeleton (`backend/app.py`):**
   - `GET /health` → `{"status": "ok"}`
   - `POST /api/v1/analyze` → validates I1 request schema, temporarily returns hardcoded I1 sample JSON.
   - `GET /dashboard` → serves `backend/templates/dashboard.html` shell.
2. **Extension Skeleton (`extension/manifest.json` + `popup/` + `background.js`):**
   - Minimal MV3 manifest (`permissions: ["tabs", "storage"]`, `host_permissions: ["http://127.0.0.1:5000/*"]`).
   - Popup with **5 mock fixture buttons/modes** (`low`, `suspicious`, `high`, `unknown`, `offline`) so UI design works without waiting on the backend.
3. **Load Extension in Microsoft Edge (Windows):**
   - Open Edge → go to `edge://extensions`.
   - Turn ON **Developer mode** (left sidebar).
   - Click **Load unpacked** → select `C:\Users\kito\Desktop\LinkShield\extension`.

**Done Check (Phase 1):**
```powershell
# Terminal 1: start Flask
.\.venv\Scripts\Activate.ps1
python backend/app.py

# Terminal 2: test /health and dummy /api/v1/analyze
Invoke-RestMethod http://127.0.0.1:5000/health
Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/api/v1/analyze -ContentType "application/json" -Body '{"url":"https://example.com","content":{"has_password_field":false,"form_action_domains":[],"title":"Example","brand_hits":[],"hidden_iframes":0,"offdomain_link_ratio":0.0}}'
```
Expected: Extension loads cleanly in `edge://extensions`, popup displays all 5 mock states, `/health` returns `ok`, and `POST /api/v1/analyze` returns valid I1 JSON.

---

#### Phase 2 — Core Detection + Python/JS Parity (Days 4–8)

Goal: Implement real URL + Content + Scoring logic with **one shared authority (`phishcore`)** and verified Python/JS parity.

1. **Create `testvectors/url_features.json` (Contract I6, `>= 40` URLs):**
   - Include: normal HTTPS URLs, multi-part TLDs (`login.barclays.co.uk`), raw IPv4 (`http://192.0.2.10/login`), IPv6 (`http://[2001:db8::1]/`), `@` userinfo (`https://paypal.com@evil.test/signin`), Punycode (`https://xn--pypal-4ve.com`), mixed-script, `> 3` subdomains, `> 75` chars, suspicious TLDs (`.tk`, `.xyz`, `.top`), HTTP vs HTTPS, port numbers (`:8443`).
2. **Build `backend/phishcore/features/url.py` AND `extension/lib/urlFeatures.js`:**
   - Both must pass **100%** of `testvectors/url_features.json`.
   - Remember: `urlFeatures.js` is ONLY for instant local badge feedback while waiting on Flask — **never** compute a competing final score in JS!
3. **Build `extension/content.js` & `backend/phishcore/features/content.py`:**
   - Extract strictly I2 fields (zero `.value` reads!).
   - Test `content.js` on >= 20 real normal websites (Wikipedia, GitHub, bank login pages, university portal) without console errors.
4. **Build `scoring/indicators.json`, `scoring/weights.json`, `scoring/rules.py` (Student C: `C2b`), and `phishcore/__init__.py` (Student B):**
   - Implement `analyze(url, signals, options)` combining URL + Content + Brand + Scoring rules, `+15` bonus, `0–100` cap, and ranked `reasons`.
5. **Wire `extension/background.js` → `POST /api/v1/analyze`:**
   - Show grey `?` checking state → `AbortController` 4-second timeout → per-tab cache → honest `OFF` state when Flask is stopped.

**Done Check (Phase 2):**
```powershell
.\.venv\Scripts\Activate.ps1
pytest tests/test_url.py tests/test_content.py tests/test_scoring.py -v
node --test tests/test_url_js.mjs
```
Expected: All Python unit tests and all `>= 40` JS `I6` vector tests pass; stopping Flask causes the popup to show an explicit **Offline** warning (not green).

---

#### Phase 3 — Brand/Allowlist, RDAP/TLS + Cache, and Offline Evaluation (Days 9–14)

Goal: Add external checks safely, build the dataset properly, and measure real metrics.

1. **Brand Matching (`data/brands.json` + `phishcore/features/brand.py`):**
   - Curate 20–30 realistic brands (PayPal, Google, Microsoft, Orange, La Banque Postale, BNP, Crédit Agricole, Amazon, DHL, your university portal, etc.) with `official_domains` and `keywords`.
   - Support exact match + simple typo/similarity check (`difflib` / Levenshtein) and unit-test official domain vs impostor domain.
2. **RDAP/WHOIS + TLS + 24h SQLite Cache (`whois_age.py`, `tls_check.py`, `cache.py`):**
   - Run RDAP-first (fallback WHOIS) and port-443 TLS check **in parallel** (`concurrent.futures.ThreadPoolExecutor`) with **3s timeout** each.
   - Cache by `registered_domain` in SQLite for **24 hours**.
   - **Mock all network calls in `pytest`** so tests run offline in < 1 second and verify timeout → `unknown`.
3. **Dataset Collection, Dedupe & Domain-Grouped 70/30 Split (`eval/collect.py`):**
   - Phishing URLs: public feeds (PhishTank / OpenPhish).
   - Legitimate URLs: Tranco + **real login pages & deep URLs** (banks, webmail, university). Aim `>= 500` per class (report actual count honestly).
   - Deduplicate normalized URLs → group by `registered_domain` (`sklearn.model_selection.GroupShuffleSplit` or deterministic hash grouping) → freeze `dev.jsonl` (70%) and `heldout_test.jsonl` (30%). **Do NOT touch `heldout_test.jsonl` yet!**
4. **Offline Snapshots (`eval/snapshot.py`) & Evaluation (`eval/run_eval.py`):**
   - In an isolated VM/container (short timeouts, no credentials), save `I5` feature snapshots; record unreachable URL count honestly.
   - `eval/run_eval.py` imports `phishcore.analyze(..., options={"offline": True})` directly (no HTTP!).
   - Output `eval/results/metrics.json` (Confusion Matrix, Recall, FPR, Precision, F1, AUC, median `took_ms`, Allowlist ON vs OFF) + ROC PNG plot.
   - Tune `weights.json` **only on `dev.jsonl`**, logging every change and its delta in `eval/results/tuning_log.md`.

**Done Check (Phase 3):**
```powershell
.\.venv\Scripts\Activate.ps1
pytest -v
python eval/run_eval.py --split dev --compare-allowlist
```
Expected: All unit tests (including mocked WHOIS/TLS timeouts & cache hits) pass; one command regenerates dev metrics + Allowlist ON/OFF comparison + ROC plot.

---

#### Phase 4 — Hardening, Monitoring Dashboard & Replay Demo (Days 15–18)

Goal: Lock down security boundaries, finish the 2-part UI, and make the demo unbreakable.

1. **Harden `backend/app.py` (`B7`):**
   - Reject non-`http`/`https` schemes (`400`).
   - Reject loopback/private/link-local/reserved IPs & DNS-rebinding targets **before** RDAP/TLS calls (`400`).
   - Limit request payload size (`MAX_CONTENT_LENGTH = 64 * 1024`).
   - Configure strict extension CORS + basic rate limit if time allows.
   - Add automated security tests (`tests/test_api_security.py`) proving `127.0.0.1`, `169.254.169.254`, `192.168.1.1`, `file://`, and oversized bodies fail *before* outbound sockets run.
2. **Finish Popup UX (`A7`) & Replay Mode (`A9`):**
   - Word level + score/100 + Top 3 reasons + Details accordion + symbol&color + `unknown`/offline banners + Replay selector using `extension/fixtures/demo_responses.json`.
3. **Finish `GET /dashboard` Monitoring Console (`backend/templates/dashboard.html`):**
   - Live scan feed, `took_ms` meter, cache hit rate, `unknown` tracker, 19-indicator breakdown, safe fixture sandbox, and `eval/results/metrics.json` viewer.
4. **Fresh-Clone Install Verification (`B10` / `A9`):**
   - Test `README.md` setup commands in a clean folder or on a teammate's PC.

**Done Check (Phase 4):**
```powershell
.\.venv\Scripts\Activate.ps1
pytest tests/test_api_security.py -v
# Start Flask and open http://127.0.0.1:5000/dashboard in Edge
python backend/app.py
```
Expected: SSRF & validation tests pass; `/dashboard` renders live scans and telemetry cleanly; Replay Mode works even if internet is unplugged.

---

#### Phase 5 — Usability Test, Optional ML Gate, Final Held-Out Eval & Soutenance (Days 19–21+)

1. **Usability Test (`A8`):** Ask 5 classmates to inspect 3 cases (normal, legitimate login, replayed phishing). Record what confused them in a before/after table and refine popup reason wording.
2. **Optional ML Gate (`B9` / `C8` — ONLY if Phases 0–4 are green):**
   - Train Logistic Regression / Random Forest using cross-validation on `dev.jsonl` only.
   - Expose behind `ENABLE_ML=1` flag as `model_proba` without altering rule-based scores when off. If ML doesn't beat rules, report that honestly!
3. **Final Held-Out Evaluation (`C9` — RUN ONCE):**
   ```powershell
   # Freeze weights.json and code first, then run ONCE:
   python eval/run_eval.py --split heldout --compare-allowlist
   ```
4. **Rehearsed 4-Step Soutenance Demo Script (Safe & Offline-Proof):**
   - **Step 1:** Visit a normal trusted site → green `LOW` score.
   - **Step 2:** Visit a real legitimate login page (e.g., university or GitHub login) → shows password field (+10) alone does **NOT** trigger phishing (`LOW` / allowlist cap `<= 10`).
   - **Step 3:** Switch extension to **Replay Mode** → load saved phishing snapshot → red `HIGH` (`>= 60`), Top 3 plain-English reasons, open `GET /dashboard` to show telemetry + eval confusion matrix/ROC.
   - **Step 4:** Stop Flask (`Ctrl+C`) → reload/click popup → honest **API Offline** warning (never green!).

---

### 4.4 Solo Fast-Track vs 3-Person Split

| Role / Track | Owns These Files | Daily Sync / Branch Rule |
| --- | --- | --- |
| **Solo Fast-Track** | Follow Phases 0 → 5 strictly in order; skip Optional ML & Tier-3 interstitial unless ahead. | Work on feature branches or `main` cleanly; commit after each Done Gate. |
| **Student A (Browser & Content)** | `extension/*`, `backend/phishcore/features/content.py`, `tests/test_content.py`, `tests/test_url_js.mjs`, `I2`, usability test (`A8`), packaging (`A9`) | Branch `feat/student-a-A3-content-signals` → PR reviewed & run by **B**. |
| **Student B (Backend, Lookups & Monitor)** | `requirements.txt`, `backend/__init__.py`, `backend/app.py`, `backend/templates/dashboard.html`, `phishcore/{__init__.py,cache.py}`, `features/{__init__.py,url.py,whois_age.py,tls_check.py}`, `testvectors/url_features.json`, `tests/{test_url.py,test_whois_tls.py,test_api_security.py}`, `I1, I4, I6` (`B1–B5, B7–B10`) | Branch `feat/student-b-B7-api-core` → PR reviewed & run by **C**. |
| **Student C (Scoring, Data & Eval)** | `data/{brands.json,allowlist.txt}`, `phishcore/features/brand.py`, `phishcore/scoring/{__init__.py,rules.py,indicators.json,weights.json}`, `tests/test_scoring.py`, `eval/*`, `I3, I5`, optional `ml.py`, report assembly (`C1, C2, C2b [formerly B6], C3–C9`) | Branch `feat/student-c-C2b-scoring` → PR reviewed & run by **A**. |

> **Ownership Boundary Reminder:** Student A owns *both* `content.js` and `backend/phishcore/features/content.py` so there is never a mismatch between extracted signals and Python rules. Student C owns `data/` (`brands.json`, `allowlist.txt`), `brand.py`, `scoring/` (`rules.py`, `indicators.json`, `weights.json`, `test_scoring.py` — `C2b`), and `eval/`. Student B integrates A's `content.py`, C's `brand.py`, and C's `scoring/rules.py` inside `phishcore.analyze()` without duplicating them.

---

## 5. Vibe-Coding Guardrails & Prompt Pack

AI coding assistants make you 5× faster on boilerplate — and 10× faster at creating silent security/evaluation bugs if you prompt blindly. Use this classification table for every file in LinkShield:

### 5.1 Module-by-Module Vibe-Coding Matrix

| Module / File | Safety Tier | Why (The Trap If Blindly Vibe-Coded) |
| --- | --- | --- |
| `extension/manifest.json`, `popup.html`, `popup.css`, `fixtures/demo_responses.json` | **Safe to Vibe-Code** | Standard MV3 boilerplate & CSS; just check minimal permissions and symbol+color accessibility. |
| `backend/templates/dashboard.html` | **Safe to Vibe-Code** | Self-contained HTML/CSS/vanilla JS UI consuming `GET /api/v1/telemetry` & `eval/results/metrics.json`. Verify zero external CDN dependencies if offline demo is needed. |
| `backend/phishcore/cache.py`, `README.md`, `eval/run_eval.py` plotting | **Safe to Vibe-Code** | Standard SQLite TTL CRUD and matplotlib charts; verify `registered_domain` key and 24h expiry test. |
| `extension/content.js` & `background.js` | **Vibe-Code + Strict Audit** | LLMs often accidentally add `input.value` checks, `*://*/*` overly broad data exfiltration, or forget the 4s timeout / offline state (making offline look green!). |
| `backend/phishcore/features/whois_age.py` & `tls_check.py` | **Vibe-Code + Strict Audit** | LLMs love returning `0` or `None` coerced to "safe" on timeout instead of `unknown`, or calling RDAP + TLS sequentially (6s+) instead of in parallel (`ThreadPoolExecutor`). |
| `backend/phishcore/features/brand.py` & `scoring/rules.py` | **Vibe-Code + Strict Audit** | LLMs often hardcode weights instead of reading `weights.json`/`indicators.json`, or mis-implement the Allowlist cap (`<= 10` ONLY when no 3rd-party form action!). |
| `backend/phishcore/features/url.py` & `extension/lib/urlFeatures.js` | **Write / Verify Manually** | Naive `.split('.')` breaks `.co.uk`, IPv6 `[::1]`, ports, `@` userinfo, and Punycode. Must pass 100% of `testvectors/url_features.json` in **both** Python and JS. |
| `backend/app.py` (SSRF & CORS guard) | **Write / Verify Manually** | LLMs routinely check only `url.startswith("http")` or check string `"127.0.0.1"` without DNS resolution (`getaddrinfo`), leaving SSRF wide open. |
| `eval/collect.py` & 70/30 splitting logic | **Write / Verify Manually** | Random `train_test_split` leaks subdomains (`evil.com/1` in dev, `evil.com/2` in test), ignores duplicates, or hides unreachable URLs. |

---

### 5.2 Copy-Paste Prompt Pack (Aligned with Contracts I1–I6)

#### Prompt 1 — MV3 Popup + Replay Mode (`extension/popup/` & `background.js`)
> **Prompt:**
> "Build a Chrome/Edge Manifest V3 popup (`extension/popup/popup.html`, `popup.css`, `popup.js`) and `extension/background.js` for LinkShield.
> Constraints:
> 1. Strict Contract I1 response format: `{score, level, reasons:[{id,points,text}], unknown:[...], model_proba, took_ms}`. Levels: `low` (`0-29`), `suspicious` (`30-59`), `likely_phishing` (`60-100`).
> 2. Display: risk level in plain words + symbol (`✓`, `!`, `✕`, `?`, `⏻`) + color + `score/100` + Top 3 reasons sorted by points + collapsible Details accordion for remaining reasons and `unknown` checks.
> 3. Include a Replay Demo Mode dropdown loading 5 fixtures from `extension/fixtures/demo_responses.json` (`low`, `suspicious`, `high`, `unknown`, `offline`).
> 4. `background.js` calls `POST http://127.0.0.1:5000/api/v1/analyze` with `AbortController` 4000ms timeout and per-tab cache. If offline or timed out, display an explicit Offline state — NEVER display green/safe. No external CDNs."
>
> **Verify immediately:** Load unpacked in `edge://extensions`, toggle all 5 Replay states, then stop Flask and confirm the popup shows `Offline` (`⏻`).

#### Prompt 2 — Privacy-Safe Content Extractor (`extension/content.js` + `backend/phishcore/features/content.py`)
> **Prompt:**
> "Write `extension/content.js` and `backend/phishcore/features/content.py` adhering strictly to Contract I2:
> `{has_password_field: bool, form_action_domains: string[], title: string, brand_hits: string[], hidden_iframes: int, offdomain_link_ratio: float}`.
> Rules:
> - NEVER access `.value` on any `<input>`, `<textarea>`, or form element, and NEVER read cookies or localStorage.
> - Handle missing/malformed `form.action`, relative URLs, `javascript:` links, and pages with 0 links safely (ratio `0.0`).
> - In `content.py`, return indicator IDs matching `indicators.json` (`password_field`, `form_third_party`, `brand_mismatch`, `hidden_iframe`, `offdomain_links`) and include `tests/test_content.py` with positive, negative, and missing-field unit tests."
>
> **Verify immediately:** Grep `content.js` for `.value` (must return 0 matches!) and run `pytest tests/test_content.py -v`.

#### Prompt 3 — Shared URL Features with Python/JS Parity (`url.py` + `lib/urlFeatures.js` + `I6`)
> **Prompt:**
> "Generate `testvectors/url_features.json` with 45 diverse test cases (normal URLs, `.co.uk`/`.gouv.fr` multi-part TLDs, IPv4, IPv6 `[::1]`, `@` userinfo, `xn--` Punycode, mixed-script homoglyphs, >3 subdomain levels, >75 chars, suspicious keywords, suspicious TLDs, HTTP vs HTTPS, custom ports).
> Then implement `backend/phishcore/features/url.py` (using `urllib.parse`, `tldextract`, `ipaddress`, `idna`) and `extension/lib/urlFeatures.js` (vanilla JS, zero npm runtime deps) plus `tests/test_url.py` and `tests/test_url_js.mjs` so both languages produce identical outputs on all 45 vectors. Do NOT implement scoring inside JS."
>
> **Verify immediately:** Run `pytest tests/test_url.py -v && node --test tests/test_url_js.mjs`.

#### Prompt 4 — Parallel RDAP/WHOIS + TLS + 24h SQLite Cache (`whois_age.py`, `tls_check.py`, `cache.py`)
> **Prompt:**
> "Implement `backend/phishcore/cache.py` (SQLite 24h TTL keyed by `registered_domain`), `whois_age.py` (RDAP via `https://rdap.org/domain/{domain}` first, `python-whois` fallback, 3s timeout), and `tls_check.py` (port 443 `ssl`+`socket`, 3s timeout, checks expired/self-signed/hostname mismatch and cert age `< 14` days).
> Critical rule: ANY timeout, network error, or GDPR-redacted missing creation date MUST return status `'unknown'` (never coerce to old/safe). Run RDAP and TLS in parallel via `ThreadPoolExecutor`. Include `tests/test_whois_tls.py` mocking all network calls for `<30d`, `30-180d`, `>180d`, timeout->unknown, cert-expired, and cache-hit."
>
> **Verify immediately:** Disconnect/mock network in `pytest tests/test_whois_tls.py -v` — must finish in `< 1s` and pass all timeout/unknown cases.

#### Prompt 5 — Hardened Flask API + Monitoring Console (`backend/app.py` + `templates/dashboard.html`)
> **Prompt:**
> "Create `backend/app.py` with `GET /health`, `POST /api/v1/analyze` (Contract I1), `GET /api/v1/telemetry`, and `GET /dashboard` serving `backend/templates/dashboard.html`.
> Security requirements BEFORE calling `phishcore.analyze()`:
> 1. Reject JSON payloads > 64 KB (`413`) and invalid I1 payloads (`400`).
> 2. Allow ONLY `http` and `https` schemes.
> 3. Resolve host DNS via `socket.getaddrinfo` and reject any loopback, private, link-local, multicast, or reserved IP (`ipaddress.is_global == False`) with `400` BEFORE any outbound TLS/RDAP lookup.
> 4. Restrict CORS to configured extension origins (plus same-origin `/dashboard`).
> 5. Store the last 50 scans in memory for `/dashboard` showing live scan feed, median `took_ms`, SQLite cache hit rate, `unknown` rate, 19-indicator breakdown, safe fixture tester, and `eval/results/metrics.json` viewer (zero external CDNs)."
>
> **Verify immediately:** Run `pytest tests/test_api_security.py -v` (testing `http://127.0.0.1:5000`, `http://169.254.169.254`, `file:///etc/passwd`, `http://10.0.0.1`) and open `http://127.0.0.1:5000/dashboard` in Edge.

#### Prompt 6 — Leakage-Free Evaluation Pipeline (`eval/collect.py`, `eval/run_eval.py`)
> **Prompt:**
> "Write `eval/collect.py` (collection + dedupe + 70/30 split) and `eval/run_eval.py`.
> Rules:
> 1. Deduplicate normalized URLs before splitting.
> 2. Group by `registered_domain` (`GroupShuffleSplit`) into 70% `dev.jsonl` and 30% `heldout_test.jsonl` so no domain spans both splits.
> 3. `run_eval.py` imports `phishcore.analyze(url, signals, {'offline': True, 'use_allowlist': ...})` directly (no HTTP requests).
> 4. Report Confusion Matrix, Recall, FPR, Precision, F1, ROC/AUC, median `took_ms`, unreachable URL count, and side-by-side Allowlist ON vs OFF results. Save JSON to `eval/results/metrics_{split}.json` and ROC plot to `eval/results/roc_{split}.png`."
>
> **Verify immediately:** Run `python eval/run_eval.py --split dev --compare-allowlist` twice and assert identical JSON outputs (100% deterministic) and zero domain overlap between `dev.jsonl` and `heldout_test.jsonl`.
