# LinkShield — Action-First Beginner Walkthrough

> **Start here if you want to build LinkShield fast without getting lost.** Every step below matches your exact repository files, uses plain everyday English, embeds copy-paste AI prompts locked to your contracts (`I1–I6`), and ends with an exact PowerShell **Done Gate** command.

---

## Table of Contents

- [Section 0 — Where to Begin Right Now (Already Done vs. Your Next Step)](#section-0--where-to-begin-right-now-already-done-vs-your-next-step)
- [Section 1 — 10-Minute Domain Crash Course](#section-1--10-minute-domain-crash-course)
- [Section 2 — Step-by-Step Build Guide (Phase 0 → Phase 5)](#section-2--step-by-step-build-guide-phase-0--phase-5)
- [Section 3 — 2-Tier UI & Monitoring Blueprint](#section-3--2-tier-ui--monitoring-blueprint)
- [Section 4 — Team Sync (Balanced A/B/C) & Soutenance Checklist](#section-4--team-sync-balanced-abc--soutenance-checklist)

---

## Section 0 — Where to Begin Right Now (Already Done vs. Your Next Step)

### What Is Already Ready in Your Repo

You do **not** need to set up tooling or folders from scratch—this workspace is already prepared:

| Item | Current Status |
| --- | --- |
| **Python `.venv`** | **Already installed** at `C:\Users\kito\Desktop\LinkShield\.venv` with `flask`, `flask-cors`, `requests`, `httpx`, `tldextract`, `python-whois`, `idna`, `jsonschema`, `beautifulsoup4`, `pandas`, `numpy`, `matplotlib`, and `pytest`. |
| **Isolated Git & GitHub** | **Already linked & pushed** to `https://github.com/kito-sql/LinkShield.git` (`main`). Both course `.pdf` files stay untracked locally (safe for a public repo). *Never run `git` inside `C:\Users\kito`—that parent folder has an empty `.git`.* |
| **36 Starter Files** | **Already created** across `extension/`, `backend/`, `data/`, `tests/`, `testvectors/`, and `eval/`. Every file has a friendly guide comment at the top telling you who owns it and what it does. |
| **Frozen Contracts (`I1–I6`)** | **Already saved** in `docs/interfaces/` alongside `docs/decisions.md`, `README.md`, `docs/ARCHITECTURE.md`, and `docs/DELIVERABLES.md`. |
| **Browser Target** | **Microsoft Edge** (`msedge.exe`) + **Firefox** (`firefox.exe`) are installed (`chrome.exe` is absent). Edge loads Chrome Manifest V3 (`extension/`) natively via `edge://extensions`. |

### Launch in 3 Commands (Jump Straight to Phase 1 → `p1_2`)

Open PowerShell and run:

```powershell
cd C:\Users\kito\Desktop\LinkShield
.\.venv\Scripts\Activate.ps1
# Now jump directly to Phase 1, Step p1_2 (backend/app.py) -> Step p1_3 (extension/ in Edge)!
```

> **Short on time?** Filter your work by priority: finish **every `MUST-HAVE` step** (`p1_2 → p1_3 → p2_1 → p2_2 → p2_3 → p2_4 → p3_2 → p3_3 → p4_1 → p4_2 → p5_1 → p5_2 → p5_3`) first. Add `SHOULD-HAVE` (`p2_5`, `p3_1`, `p4_3`) next, and treat `OPTIONAL` (`p3_4` ML & Tier-3 warning page) as bonus-only.

### Roadmap at a Glance

| Step | Title | Status / Priority | Owner |
| --- | --- | --- | --- |
| `p0_1`–`p0_3`, `p1_1` | `.venv`, folder skeleton, Git push, frozen `I1–I6` docs | `[Already Done]` · `MUST-HAVE` | All |
| `p1_2` | Flask server skeleton (`/health`, dummy `/api/v1/analyze`) | **DO NEXT** · `MUST-HAVE` | Student B |
| `p1_3` | Edge MV3 extension skeleton + 5-state Mock Popup | `DO NEXT` · `MUST-HAVE` | Student A |
| `p2_1` | `>= 40` shared URL test vectors (`I6`) | `MUST-HAVE` | Student B |
| `p2_2` | URL feature checks (`url.py` + `lib/urlFeatures.js` parity) | `MUST-HAVE` | Student B & A |
| `p2_3` | Privacy-safe DOM collector (`content.js`) + `content.py` | `MUST-HAVE` | Student A |
| `p2_4` | Scoring engine (`scoring/rules.py`, `indicators.json`, `weights.json`) (`C2b`) | `MUST-HAVE` | Student C |
| `p2_5` | Parallel 3s RDAP/WHOIS + TLS check + 24h SQLite cache | `SHOULD-HAVE` | Student B |
| `p3_1` | Brand reference list (`brands.json`), `allowlist.txt` & `brand.py` | `SHOULD-HAVE` | Student C |
| `p3_2` | Labelled dataset + deduplicated domain-grouped 70/30 split | `MUST-HAVE` | Student C |
| `p3_3` | Safe offline snapshots + `run_eval.py` + dev tuning log | `MUST-HAVE` | Student C & B |
| `p3_4` | Optional ML experiment (`eval/ml.py` + `model_proba` flag) | `OPTIONAL` | Student C & B |
| `p4_1` | SSRF IP/DNS guard, HTTP/HTTPS allowlist, strict CORS & size limit | `MUST-HAVE` | Student B |
| `p4_2` | Connect extension to live Flask API (4s timeout + honest Offline UI) | `MUST-HAVE` | Student A |
| `p4_3` | Flask `GET /dashboard` live monitor + Extension Replay Demo Mode | `SHOULD-HAVE` | Student B & A |
| `p5_1` | 5-classmate × 3-case usability test & wording polish | `MUST-HAVE` | Student A |
| `p5_2` | Freeze `weights.json` & run held-out 30% test set **ONCE** | `MUST-HAVE` | Student C |
| `p5_3` | Fresh-clone README check & 4-step *soutenance* demo rehearsal | `MUST-HAVE` | All |

---

## Section 1 — 10-Minute Domain Crash Course

You only need **9 simple concepts** to understand every security and ML rule in LinkShield.

### 1.1 URL Anatomy & the Public Suffix List (`.co.uk` Trap)

```text
https://www.paypal.com@login.secure.paypal.evil.co.uk:8443/signin/verify?id=42#top
\___/   \____________/\___________/\__________/ \____/ \___/\____________/\____/ \__/
  |           |             |            |         |     |        |          |     |
scheme    userinfo      subdomains   registered  public port    path       query fragment
        (TRAP!)                    domain/eTLD+1 suffix
                                   ("evil.co.uk")
```

- **Why naive `host.split(".")[-2:]` fails:** On `login.paypal.co.uk`, splitting the last 2 parts returns **`co.uk`** instead of **`paypal.co.uk`**. Always use the **Public Suffix List (PSL)** (`tldextract` in Python; PSL-aware suffix check in JS) to extract `registered_domain`.

### 1.2 The `@` Userinfo Trick

```text
What a human reads:     https://www.paypal.com @ evil.example /login
                                \____________/   \__________/
What the browser does:          ignored as user  CONNECTS HERE!
```

Any `@` before the URL path (`url.username` / authority `@`) triggers `+10` points.

### 1.3 Punycode & Homoglyphs (`xn--`)

DNS only allows ASCII characters. Unicode look-alikes (e.g., Cyrillic `а` U+0430 instead of Latin `a` U+0061 in `pаypal.com`) encode in DNS starting with **`xn--`**. Flagging `xn--` labels or mixed Unicode scripts inside one label adds `+20` points (not an auto-ban, because legitimate non-Latin sites also use IDNA).

### 1.4 Why Valid HTTPS / Let's Encrypt ≠ Safe

Over 80% of modern phishing pages have a valid HTTPS padlock because **Let's Encrypt** gives free certificates in 30 seconds to anyone who owns a domain.
- **HTTPS padlock = encrypted pipe**, NOT trustworthy site.
- Plain `http://` adds `+10`; valid HTTPS adds `0` (never minus points!). Only **broken/mismatched/expired TLS** (`+15`) or **brand-new cert `< 14` days** (`+5`) adds risk.

### 1.5 RDAP vs. WHOIS & Why Failures Must Return `unknown`

Newly registered domains (`< 30d` → `+25`, `30–180d` → `+10`) are strong phishing clues. Query **RDAP** (modern JSON API) first, **WHOIS** as fallback, in parallel with TLS using a **3-second timeout** and a **24-hour SQLite cache**.
- **Fail-honest rule:** When RDAP/WHOIS times out, hits rate limits, or is GDPR-redacted, **NEVER** coerce to "old/safe". Record `"whois"` in `unknown[]` and add the weak uncertainty weight (`+5`).

### 1.6 Privacy-Safe DOM Signals (`I2`)

`content.js` reads **only structural facts** (`input[type="password"]` boolean, `<form action>` domains, `document.title`, hidden `<iframe>` count, external `<a href>` ratio). It must **NEVER** read `.value` typed into forms, keystrokes, cookies, or browsing history.

### 1.7 MV3 Extension Architecture + CORS

```mermaid
flowchart LR
    CS["content.js<br/>(Reads I2 DOM clues)"] -->|"sendMessage"| BG["background.js<br/>(Service Worker, 4s fetch,<br/>tab cache, badge)"]
    POP["popup/<br/>(Score, Top 3, Replay)"] <--> BG
    BG -->|"POST /api/v1/analyze<br/>+ strict CORS"| API["Flask app.py<br/>(:5000)"]
    API --> CORE["phishcore.analyze()"]
```

Because `background.js` calls `http://127.0.0.1:5000` from an extension origin (`chrome-extension://<id>`), Flask must return matching **CORS** headers.

### 1.8 SSRF Boundaries

Because Flask makes outbound TLS (port 443) and RDAP calls for the URL it receives, an unguarded server could be tricked into scanning `127.0.0.1`, `192.168.1.1`, `169.254.169.254` (cloud metadata), or `file:///`.
**Pre-flight order before ANY outbound socket:** allow only `http`/`https` → cap payload at `64 KB` → resolve DNS (`socket.getaddrinfo`) → reject any non-global IP (`loopback`, `private`, `link-local`, `multicast`, `reserved`) with HTTP `400`.

### 1.9 Evaluation & ML Hygiene

- **Don't rely on accuracy:** Always report **Confusion Matrix (TP/FN/FP/TN)**, **Recall**, **FPR** (target `<= 2%` to investigate), **Precision**, **F1**, **ROC/AUC**, and median `took_ms`.
- **Dead URLs → Offline Snapshots:** Phishing sites disappear in hours; save snapshots in an isolated VM/container, count unreachable URLs honestly, and run `eval/run_eval.py` offline via `phishcore.analyze(..., options={"offline": True})`.
- **Domain-Grouped 70/30 Split:** Deduplicate URLs, group by `registered_domain` so `evil.com/1` and `evil.com/2` never straddle dev/test, freeze the 30% held-out test set, and run it **ONCE** at the end.
- **Include real legit logins & compare Allowlist ON vs OFF** so Tranco URLs don't fake `0%` FPR.

### 1.10 Quick Reference: 19 Indicators, Scoring Math & Frozen Contracts (`I1–I6`)

| Group | Indicator | Pts |
| --- | --- | --- |
| **URL (8)** | Raw IP host (`+25`), Punycode/mixed-script (`+20`), Brand in subdomain/path (`+20`), `@` symbol (`+10`), `>3` subdomains (`+8`), Lure words (`+5`), Length `>75` (`+5`), Suspicious TLD (`+5`) | `5–25` |
| **Transport (1)** | Unencrypted `http://` | `+10` |
| **Domain (3)** | Age `<30d` (`+25`), Age `30–180d` (`+10`), WHOIS/RDAP unavailable/redacted (`+5` + `unknown`) | `5–25` |
| **Cert (2)** | Missing/expired/self-signed/mismatch (`+15`), Issued `<14d` (`+5`) | `5–15` |
| **Content (5)** | Password field (`+10`), 3rd-party form action (`+25`), Brand mismatch (`+25`), Hidden iframe (`+5`), `>50%` off-domain links (`+5`) | `5–25` |

- **Combo Bonus:** `+15` if `has_password_field` AND (`domain_age < 30d` OR `brand_mismatch`).
- **Allowlist Cap:** If `registered_domain` is in `data/allowlist.txt` AND `form_third_party` did **not** fire, cap `score <= 10`.
- **Total Cap & Levels:** `min(score, 100)` → `0–29` `"low"` · `30–59` `"suspicious"` · `60–100` `"likely_phishing"`.
- **Contracts (`docs/interfaces/`):** `I1` (`/api/v1/analyze` JSON — *note: PDF p.6 shows `score: 65, level: "suspicious"` strictly as an illustrative snippet; under finalized bands `65` maps to `"likely_phishing"`*), `I2` (6 DOM fields), `I3` (`scoring/indicators.json` + `scoring/weights.json`), `I4` (`phishcore.analyze(url, signals, options)`), `I5` (dataset JSONL schema), `I6` (`testvectors/url_features.json`).

---

## Section 2 — Step-by-Step Build Guide (`Phase 0` → `Phase 5`)

### Phase 0 — Environment & Repo Setup `[Already Done]`

- **`p0_1` `[Already Done]` Isolated `.git` + `.venv`:** `.venv` is installed and `.git` is isolated at `C:\Users\kito\Desktop\LinkShield`.
- **`p0_2` `[Already Done]` Folder Skeleton & `requirements.txt`:** All 36 commented starter files are created.
- **`p0_3` `[Already Done]` Initial GitHub Push:** `main` is pushed to `https://github.com/kito-sql/LinkShield.git`.

**Quick Check (only if verifying a fresh shell):**
```powershell
cd C:\Users\kito\Desktop\LinkShield
.\.venv\Scripts\Activate.ps1
python -c "import flask, flask_cors, tldextract, whois, idna, pytest; print('ENV OK')"
```

---

### Phase 1 — Freeze Contracts & Walking Vertical Slice

#### `p1_1` `[Already Done]` Freeze Contracts `I1–I5` in `docs/interfaces/`
- **Owner & Priority:** `All` · `MUST-HAVE` · `0m (already done)`
- **Files to Open:** `docs/interfaces/README.md`, `I1_analyze_api.json`, `I2_content_signals.json`, `I3_indicators_weights.md`, `I4_phishcore_api.md`, `I5_dataset_record.json`
- **Done Gate:**
  ```powershell
  python -c "import json, glob; [json.load(open(f, encoding='utf-8')) for f in glob.glob('docs/interfaces/*.json')]; print('CONTRACTS OK')"
  ```

---

#### `p1_2` Build Flask Skeleton: `GET /health` & Dummy `POST /api/v1/analyze` (`B1`) — **START HERE**
- **Owner & Priority:** `Student B` · `MUST-HAVE` · `~45m`
- **Files to Open:** `backend/app.py` *(read the top comment first!)*
- **What to Do:**
  1. Load Flask + `flask_cors` in `backend/app.py`.
  2. Add `GET /health` returning `{"status": "ok"}`.
  3. Add `POST /api/v1/analyze` validating `{url, content}` and returning a hardcoded Contract `I1` response (`score`, `level`, `reasons`, `unknown`, `model_proba`, `took_ms`).
  4. Add `GET /dashboard` serving `backend/templates/dashboard.html`.
- **Vibe-Code vs Verify:** `Safe to Vibe-Code` (verify JSON keys match `docs/interfaces/I1_analyze_api.json` verbatim).
  > **Copy-Paste Prompt (`p1_2`):**
  > "Implement `backend/app.py` following `docs/interfaces/I1_analyze_api.json`. Expose `GET /health` returning `{'status': 'ok'}`, `GET /dashboard` rendering `backend/templates/dashboard.html`, and `POST /api/v1/analyze` accepting `{url, content}` and temporarily returning a fixed valid Contract I1 JSON response (`score`, `level`, `reasons`, `unknown`, `model_proba`, `took_ms`). Enable `flask_cors` for extension testing and run on `127.0.0.1:5000`."
- **Done Gate:**
  ```powershell
  # Terminal 1: python backend\app.py
  # Terminal 2:
  Invoke-RestMethod http://127.0.0.1:5000/health
  Invoke-RestMethod -Method Post -Uri http://127.0.0.1:5000/api/v1/analyze -ContentType "application/json" -Body '{"url":"https://example.com","content":{"has_password_field":false,"form_action_domains":[],"title":"Example","brand_hits":[],"hidden_iframes":0,"offdomain_link_ratio":0.0}}'
  ```
  *Expected:* `status: ok` and valid `I1` JSON returned.

---

#### `p1_3` Build Edge MV3 Extension Skeleton + 5-State Mock Popup (`A1`, `A2`)
- **Owner & Priority:** `Student A` · `MUST-HAVE` · `~60m`
- **Files to Open:** `extension/manifest.json`, `extension/background.js`, `extension/popup/popup.html`, `extension/popup/popup.css`, `extension/popup/popup.js` *(read top comments first!)*
- **What to Do:**
  1. Configure `manifest.json` (`manifest_version: 3`, minimal permissions `tabs`, `storage`, `host_permissions: ["http://127.0.0.1:5000/*"]`).
  2. Add 5 saved mock responses (`low`, `suspicious`, `likely_phishing`, `unknown`, `offline`) inside `popup.js` / `background.js`.
  3. Render risk level in words + symbol (`✓`, `!`, `✕`, `?`, `⏻`) + color + `score/100` + Top 3 reasons + Details accordion.
  4. Load unpacked in Microsoft Edge (`edge://extensions` → Developer mode → Load unpacked → `extension/`).
- **Vibe-Code vs Verify:** `Safe to Vibe-Code` (verify `unknown` and `offline` states NEVER look green/safe).
  > **Copy-Paste Prompt (`p1_3`):**
  > "Implement `extension/manifest.json` (MV3, minimal permissions `tabs`, `storage`, `host_permissions: ['http://127.0.0.1:5000/*']`) and `extension/popup/{popup.html,popup.css,popup.js}` plus `extension/background.js`. Consume Contract I1 (`docs/interfaces/I1_analyze_api.json`). Include a Mock/Fixture switcher with 5 saved states (`low`, `suspicious`, `likely_phishing`, `unknown`, `offline`). Display word level + symbol (`✓`, `!`, `✕`, `?`, `⏻`) + high-contrast color + `score/100` + Top 3 reasons + collapsed Details accordion. Zero external CDNs."
- **Done Gate:**
  ```powershell
  start msedge "edge://extensions"
  ```
  *Expected:* Extension loads with 0 manifest errors; clicking toolbar icon switches all 5 mock states cleanly.

---

### Phase 2 — Core Detection & Python/JS Parity

#### `p2_1` Write `>= 40` Shared URL Test Vectors (`B2` / `I6`)
- **Owner & Priority:** `Student B` · `MUST-HAVE` · `~45m`
- **Files to Open:** `testvectors/url_features.json`, `tests/test_url.py`, `docs/interfaces/I6_testvectors_spec.md`
- **What to Do:**
  1. Populate `testvectors/url_features.json` with `>= 40` diverse URLs: normal HTTPS, `.co.uk`/`.gouv.fr`, IPv4, IPv6 `[::1]`, `@` userinfo, `xn--` Punycode, mixed-script, `>3` subdomains, `>75` chars, lure words, suspicious TLDs, `http://`, and ports (`:8443`).
  2. Write `tests/test_url.py` to load and validate every vector against `url.py`.
- **Vibe-Code vs Verify:** `Write / Verify Manually` (double-check expected `registered_domain` on `.co.uk` and `@` cases by hand!).
  > **Copy-Paste Prompt (`p2_1`):**
  > "Populate `testvectors/url_features.json` following `docs/interfaces/I6_testvectors_spec.md` with 45 diverse test cases (normal HTTPS, `.co.uk`/`.gouv.fr` multi-part TLDs, IPv4, IPv6 `[::1]`, `@` userinfo, `xn--` Punycode, mixed-script homoglyphs, >3 subdomain levels, >75 chars, suspicious words, suspicious TLDs, HTTP vs HTTPS, ports). Write `tests/test_url.py` loading those vectors to test `backend/phishcore/features/url.py`."
- **Done Gate:**
  ```powershell
  pytest tests\test_url.py -v
  ```
  *Expected:* Test suite loads `>= 40` vectors (ready for `p2_2` implementation).

---

#### `p2_2` Implement URL Feature Checks in Python & JS (`B3`, `A5`)
- **Owner & Priority:** `Student B` (`url.py`) & `Student A` (`lib/urlFeatures.js`) · `MUST-HAVE` · `~75m`
- **Files to Open:** `backend/phishcore/features/url.py`, `extension/lib/urlFeatures.js`, `tests/test_url.py`, `tests/test_url_js.mjs`
- **What to Do:**
  1. In `url.py`, parse URLs with `urllib.parse`, `tldextract`, `ipaddress`, and `idna`—never naive `.split('.')[-2:]`.
  2. Implement all 8 URL checks + `http://` transport flag.
  3. Mirror those exact feature checks in `extension/lib/urlFeatures.js` (vanilla JS, zero npm deps).
  4. Write `tests/test_url_js.mjs` so Node tests the exact same `testvectors/url_features.json`.
- **Vibe-Code vs Verify:** `Write / Verify Manually` — **never** compute a competing risk score inside `urlFeatures.js`; verify 100% parity on all `I6` vectors.
  > **Copy-Paste Prompt (`p2_2`):**
  > "Implement `backend/phishcore/features/url.py` (using `urllib.parse`, `tldextract`, `ipaddress`, `idna`) and `extension/lib/urlFeatures.js` (vanilla JS, zero npm deps) plus `tests/test_url_js.mjs` so both languages produce identical feature outputs on every vector in `testvectors/url_features.json`. Do NOT implement risk scoring in JavaScript."
- **Done Gate:**
  ```powershell
  pytest tests\test_url.py -v; node --test tests\test_url_js.mjs
  ```
  *Expected:* 100% of `I6` vectors pass in **both** `pytest` and `node --test`.

---

#### `p2_3` Implement Privacy-Safe DOM Collector & Python Content Rules (`A3`, `A4`)
- **Owner & Priority:** `Student A` · `MUST-HAVE` · `~60m`
- **Files to Open:** `extension/content.js`, `backend/phishcore/features/content.py`, `tests/test_content.py`, `docs/interfaces/I2_content_signals.json`
- **What to Do:**
  1. In `content.js`, extract strictly the 6 `I2` fields (`has_password_field`, `form_action_domains`, `title`, `brand_hits`, `hidden_iframes`, `offdomain_link_ratio`).
  2. Never access `.value` on any `<input>`/`<textarea>`, cookies, or `localStorage`.
  3. In `content.py`, convert `I2` signals into the frozen Contract `I3` indicator IDs (`has_password_field`, `form_third_party`, `brand_mismatch_content`, `hidden_iframe_or_trick`, `offdomain_links_gt_50pct`).
  4. Write positive, negative, and missing-field unit tests in `tests/test_content.py`.
- **Vibe-Code vs Verify:** `Vibe-Code + Strict Audit` — grep `content.js` for `.value` (must be `0` hits!) and test on 20 normal sites.
  > **Copy-Paste Prompt (`p2_3`):**
  > "Implement `extension/content.js` and `backend/phishcore/features/content.py` strictly matching `docs/interfaces/I2_content_signals.json`. NEVER access `.value` on any `<input>`, `<textarea>`, or form element, and NEVER read cookies or `localStorage`. Safely handle empty/relative `form.action`, `javascript:` links, and pages with 0 links (`ratio: 0.0`). Include `tests/test_content.py` with positive, negative, and malformed-input tests returning stable indicator IDs."
- **Done Gate:**
  ```powershell
  Select-String -Path extension\content.js -Pattern "\.value"
  pytest tests\test_content.py -v
  ```
  *Expected:* Zero `.value` matches in `content.js`; all `test_content.py` tests pass.

---

#### `p2_4` Build Scoring Engine (`C2b`, formerly `B6`)
- **Owner & Priority:** `Student C` · `MUST-HAVE` · `~60m`
- **Files to Open:** `backend/phishcore/scoring/__init__.py`, `backend/phishcore/scoring/rules.py`, `backend/phishcore/scoring/indicators.json`, `backend/phishcore/scoring/weights.json`, `tests/test_scoring.py`, `docs/interfaces/I3_indicators_weights.md`
- **What to Do:**
  1. Populate `indicators.json` (19 IDs + plain-English sentences) and `weights.json` (starting points from Section 1.10).
  2. Implement `rules.py` to sum fired weights, apply the `+15` combo bonus, apply `data/allowlist.txt` cap (`<= 10` ONLY if `form_third_party` did not fire), cap at `100`, assign `low`/`suspicious`/`likely_phishing`, and sort `reasons` descending by `points`.
  3. Write deterministic unit tests in `tests/test_scoring.py`.
- **Vibe-Code vs Verify:** `Vibe-Code + Strict Audit` — verify weights are never hardcoded in `rules.py` and the allowlist cap is bypassed when `form_third_party` fires!
  > **Copy-Paste Prompt (`p2_4`):**
  > "Implement `backend/phishcore/scoring/indicators.json`, `weights.json`, `rules.py`, and `tests/test_scoring.py` following `docs/interfaces/I3_indicators_weights.md`. Load weights from `weights.json` and text from `indicators.json` (zero hardcoded weights). Apply `+15` combo bonus (`has_password_field` AND (`domain_age_lt_30d` OR `brand_mismatch_content`)), cap at `10` if `registered_domain` is in `data/allowlist.txt` AND `form_third_party` did not fire (respecting `use_allowlist` flag), cap total at `100`, map `0-29` `low` / `30-59` `suspicious` / `60-100` `likely_phishing`, and sort `reasons` descending by `points`."
- **Done Gate:**
  ```powershell
  pytest tests\test_scoring.py -v
  ```
  *Expected:* All combo bonus, allowlist cap + 3rd-party bypass, `100` cap, and reason-ordering tests pass.

---

#### `p2_5` Parallel RDAP/WHOIS Age + TLS Cert Check + 24h SQLite Cache (`B4`, `B5`)
- **Owner & Priority:** `Student B` · `SHOULD-HAVE` · `~75m`
- **Files to Open:** `backend/phishcore/features/whois_age.py`, `backend/phishcore/features/tls_check.py`, `backend/phishcore/cache.py`, `tests/test_whois_tls.py`
- **What to Do:**
  1. Implement `cache.py` (SQLite 24h TTL keyed by `registered_domain`).
  2. Implement `whois_age.py` (RDAP `https://rdap.org/domain/{domain}` first, `python-whois` fallback, 3s timeout; `<30d`, `30–180d`, `>180d`, or `"unknown"` on any failure/redaction).
  3. Implement `tls_check.py` (port 443 `ssl` + `socket`, 3s timeout; invalid/expired/mismatched or `<14d`, or `"unknown"` on transient timeout).
  4. Run RDAP and TLS in parallel (`ThreadPoolExecutor`) inside `phishcore/__init__.py` (`I4`) and test offline with mocks in `tests/test_whois_tls.py`.
- **Vibe-Code vs Verify:** `Vibe-Code + Strict Audit` — confirm timeouts return `"unknown"` (never "safe") and mocks run in `< 1s` offline.
  > **Copy-Paste Prompt (`p2_5`):**
  > "Implement `backend/phishcore/cache.py` (SQLite 24h TTL keyed by `registered_domain`), `features/whois_age.py` (RDAP first, `python-whois` fallback, 3s timeout), and `features/tls_check.py` (port 443 `ssl`+`socket`, 3s timeout, checking expired/self-signed/hostname mismatch and age `< 14` days). CRITICAL: any timeout, error, or redacted creation date MUST return status `'unknown'` (never coerce to safe/old). Include `tests/test_whois_tls.py` mocking all network calls for `<30d`, `30-180d`, `>180d`, timeout->unknown, cert-expired, and cache-hit."
- **Done Gate:**
  ```powershell
  pytest tests\test_whois_tls.py -v
  ```
  *Expected:* Offline mocked tests pass in `< 2s`, verifying `unknown` on timeouts and cache hits.

---

### Phase 3 — Brand Data, Allowlist, Snapshots & Offline Eval

#### `p3_1` Brand Reference List (`brands.json`), Allowlist & Matcher (`C2`)
- **Owner & Priority:** `Student C` · `SHOULD-HAVE` · `~60m`
- **Files to Open:** `data/brands.json`, `data/allowlist.txt`, `backend/phishcore/features/brand.py`
- **What to Do:**
  1. Curate 20–30 target brands in `data/brands.json` (banks, mail, payment providers, university portal) with `official_domains` and `keywords`.
  2. Populate `data/allowlist.txt` with popular legitimate registered domains (1 domain per line).
  3. Implement `brand.py` (exact + typo/similarity check against `official_domains`) and add unit tests (`tests/test_brand.py`) for official domains, unrelated names, and misspellings.
- **Vibe-Code vs Verify:** `Vibe-Code + Strict Audit` — ensure `paypal.com` does NOT trigger `brand_mismatch`, while `paypal-secure.evil.example` does.
  > **Copy-Paste Prompt (`p3_1`):**
  > "Populate `data/brands.json` with 25 realistic brands (banks, email, payment, cloud, university) having `official_domains` and `keywords`, and `data/allowlist.txt` with popular trusted domains. Implement `backend/phishcore/features/brand.py` checking URL subdomains/paths and page titles/brand_hits against `brands.json` using exact and `difflib` similarity matching (only flagging when `registered_domain` is NOT an official domain). Add `tests/test_brand.py`."
- **Done Gate:**
  ```powershell
  pytest tests\test_brand.py -v
  ```
  *Expected:* Official domain tests pass negative; look-alike subdomains and titles trigger brand mismatch.

---

#### `p3_2` Collect Labelled Dataset & Freeze 70/30 Domain-Grouped Split (`C3`, `C4`)
- **Owner & Priority:** `Student C` · `MUST-HAVE` · `~90m`
- **Files to Open:** `eval/collect.py`, `docs/interfaces/I5_dataset_record.json`
- **What to Do:**
  1. Download public phishing URLs (PhishTank / OpenPhish) and legitimate URLs (Tranco + **real login pages & deep URLs** of banks/mail/universities). Aim `>= 500`/class.
  2. Normalize and deduplicate URLs.
  3. Group by `registered_domain` (`tldextract`) BEFORE splitting **70% `eval/datasets/dev.jsonl`** and **30% `eval/datasets/heldout_test.jsonl`**.
  4. Verify zero domain overlap and lock `heldout_test.jsonl` untouched until `p5_2`.
- **Vibe-Code vs Verify:** `Write / Verify Manually` — never use random `train_test_split` without domain grouping!
  > **Copy-Paste Prompt (`p3_2`):**
  > "Implement `eval/collect.py` matching `docs/interfaces/I5_dataset_record.json`. Support ingesting public phishing URLs (PhishTank/OpenPhish CSV/JSON) and legitimate URLs (Tranco + curated real login/deep URLs). Normalize and deduplicate URLs, extract `registered_domain` via `tldextract`, and perform a deterministic 70/30 group split by `registered_domain` into `eval/datasets/dev.jsonl` and `eval/datasets/heldout_test.jsonl`. Add `--verify-no-leakage` asserting zero domain overlap and printing class counts."
- **Done Gate:**
  ```powershell
  python eval\collect.py --verify-no-leakage
  ```
  *Expected:* Prints class counts and `0` shared `registered_domain` values between `dev.jsonl` and `heldout_test.jsonl`.

---

#### `p3_3` Collect Safe Snapshots & Run Offline Eval + Dev Tuning (`B8`, `C5`, `C6`, `C7`)
- **Owner & Priority:** `Student C` & `Student B` · `MUST-HAVE` · `~90m`
- **Files to Open:** `eval/snapshot.py`, `eval/run_eval.py`, `backend/phishcore/__init__.py`
- **What to Do:**
  1. In an isolated VM/container (short timeouts, no credentials, no downloads), run `eval/snapshot.py` to save `I5` DOM/domain/TLS facts and count unreachable URLs honestly.
  2. Wire `phishcore.analyze(url, signals, options)` (`I4`) in `backend/phishcore/__init__.py` supporting `options={"offline": True, "use_allowlist": ...}`.
  3. Implement `eval/run_eval.py` calling `phishcore.analyze()` directly (no HTTP!) to output Confusion Matrix, Recall, FPR, Precision, F1, ROC/AUC, median `took_ms`, and **Allowlist ON vs OFF** into `eval/results/`.
  4. Inspect dev FP/FN mistakes and tune `weights.json` on `dev.jsonl` only, logging every change in `eval/results/tuning_log.md`.
- **Vibe-Code vs Verify:** `Vibe-Code + Strict Audit` — verify `run_eval.py` imports `phishcore` directly and never reads `heldout_test.jsonl` during tuning.
  > **Copy-Paste Prompt (`p3_3`):**
  > "Finish `backend/phishcore/__init__.py` (`analyze(url, signals, options)` supporting `offline=True` and `use_allowlist`) and implement `eval/snapshot.py` + `eval/run_eval.py`. `snapshot.py` saves `I5` snapshots with short timeouts and logs unreachable URL counts without dropping them. `run_eval.py` calls `phishcore.analyze()` directly (no HTTP), computes Confusion Matrix, Recall, FPR, Precision, F1, ROC/AUC, and median `took_ms` for BOTH Allowlist ON and OFF, and saves `eval/results/metrics_{split}.json` plus `eval/results/roc_{split}.png`."
- **Done Gate:**
  ```powershell
  python eval\run_eval.py --split dev --compare-allowlist
  ```
  *Expected:* One command deterministically outputs `eval/results/metrics_dev.json` and `roc_dev.png` with Allowlist ON vs OFF metrics.

---

#### `p3_4` Optional ML Comparison (`C8`, `B9`) — *Skip If Short on Time!*
- **Owner & Priority:** `Student C` & `Student B` · `OPTIONAL` · `~60m`
- **Files to Open:** `eval/ml.py`, `backend/phishcore/__init__.py`
- **What to Do:**
  1. Only start after `p3_3` passes cleanly.
  2. Train `LogisticRegression` / `RandomForest` with 5-fold cross-validation on `dev.jsonl` only.
  3. Expose behind `ENABLE_ML=1` (`use_ml` option) returning `model_proba` separately without changing rule scores when off.
- **Vibe-Code vs Verify:** `Vibe-Code + Strict Audit` — never let ML silently overwrite rule scores or touch `heldout_test.jsonl`.
- **Done Gate:**
  ```powershell
  python eval\ml.py --cv 5 --compare-rules
  ```
  *Expected:* Side-by-side comparison table printed; `use_ml=False` leaves rule scores 100% unchanged.

---

### Phase 4 — Hardening, Live Monitor & Replay Demo

#### `p4_1` Harden Flask API: SSRF Guard, Scheme Check, Size Limit & CORS (`B7`)
- **Owner & Priority:** `Student B` · `MUST-HAVE` · `~45m`
- **Files to Open:** `backend/app.py`, `tests/test_api_security.py`
- **What to Do:**
  1. Reject non-`http`/`https` schemes and payloads `> 64 KB`.
  2. Resolve hostname via `socket.getaddrinfo` and reject any loopback, private, link-local, multicast, or reserved IP (`ipaddress.is_global == False`) **before** any outbound TLS/RDAP lookup.
  3. Restrict CORS to configured extension origin(s) and `/dashboard`.
  4. Wire `POST /api/v1/analyze` to real `phishcore.analyze()` and write `tests/test_api_security.py`.
- **Vibe-Code vs Verify:** `Write / Verify Manually` — test DNS rebinding / loopback / cloud metadata (`169.254.169.254`) explicitly!
  > **Copy-Paste Prompt (`p4_1`):**
  > "Harden `backend/app.py` before calling `phishcore.analyze()`: (1) enforce `MAX_CONTENT_LENGTH = 64 * 1024`, (2) validate Contract I1 JSON, (3) allow ONLY `http` and `https` schemes, (4) resolve host via `socket.getaddrinfo` and reject any non-global IP (`127.0.0.1`, `10.x`, `172.16-31.x`, `192.168.x`, `169.254.169.254`, `::1`) with HTTP 400 BEFORE any outbound socket/RDAP call, and (5) restrict CORS to extension origins. Write `tests/test_api_security.py` verifying rejection occurs before outbound calls."
- **Done Gate:**
  ```powershell
  pytest tests\test_api_security.py -v
  ```
  *Expected:* `http://127.0.0.1`, `http://169.254.169.254`, `http://10.0.0.1`, and `file:///etc/passwd` all return HTTP `400`.

---

#### `p4_2` Connect Edge Extension to Live Flask API (`A6`, `A7`)
- **Owner & Priority:** `Student A` · `MUST-HAVE` · `~60m`
- **Files to Open:** `extension/background.js`, `extension/popup/popup.js`, `extension/content.js`
- **What to Do:**
  1. Listen for page navigation in `background.js`, show grey `?` checking badge, request `I2` signals from `content.js`.
  2. Call `POST http://127.0.0.1:5000/api/v1/analyze` with `AbortController` **4000 ms** timeout and cache result per tab.
  3. Display live score/level/Top-3 reasons in `popup.js`, and show an explicit **Backend Offline** (`⏻`) state when Flask is stopped.
- **Vibe-Code vs Verify:** `Vibe-Code + Strict Audit` — stop Flask and confirm the extension never stays stuck on checking or shows green!
  > **Copy-Paste Prompt (`p4_2`):**
  > "Update `extension/background.js` and `extension/popup/popup.js` so tab navigation collects `I2` signals from `content.js`, shows a grey `?` badge, calls `POST http://127.0.0.1:5000/api/v1/analyze` with a 4000ms `AbortController` timeout, caches results per tab, and updates the badge (`✓`, `!`, `✕`, `?`, `⏻`). If the fetch times out or fails, immediately store and display an explicit Offline state (never green/safe)."
- **Done Gate:**
  *Browse 3 safe sites in Edge with Flask running, then press `Ctrl+C` on Flask and reload a tab.*
  *Expected:* Live sites display scores; stopped Flask shows visible `Offline` UI within `<= 4.2s`.

---

#### `p4_3` Build `GET /dashboard` Monitor & Popup Replay Demo Mode (`A9`)
- **Owner & Priority:** `Student B` (`/dashboard`) & `Student A` (`Replay Mode`) · `SHOULD-HAVE` · `~75m`
- **Files to Open:** `backend/app.py`, `backend/templates/dashboard.html`, `extension/popup/popup.js`
- **What to Do:**
  1. Add an in-memory rolling log of the last 50 scans + `GET /api/v1/telemetry` in `backend/app.py`.
  2. Build `backend/templates/dashboard.html` (vanilla HTML/CSS/JS, zero external CDNs) displaying live scans, median `took_ms`, cache hit %, `unknown` rate, 19-indicator breakdown, safe fixture tester, and `eval/results/metrics_*.json` viewer.
  3. Add a **Replay Demo Mode** toggle in `popup.html`/`popup.js` loading saved safe/phishing fixtures for the live *soutenance* without visiting live malware.
- **Vibe-Code vs Verify:** `Safe to Vibe-Code` (verify `/dashboard` works with internet off).
  > **Copy-Paste Prompt (`p4_3`):**
  > "Add an in-memory rolling buffer (last 50 scans) and `GET /api/v1/telemetry` + `GET /api/v1/eval-summary` in `backend/app.py`, and build `backend/templates/dashboard.html` (single-file vanilla HTML/CSS/JS, zero external CDNs). Display live scan feed, median `took_ms`, SQLite cache hit rate, `unknown` rate, clickable 19-indicator breakdown, safe manual sandbox tester, and latest `eval/results/metrics_*.json` viewer."
- **Done Gate:**
  ```powershell
  start msedge "http://127.0.0.1:5000/dashboard"
  ```
  *Expected:* `/dashboard` updates live after extension scans and displays eval metrics cleanly; Popup Replay Mode demonstrates a phishing alert completely offline.

---

### Phase 5 — Usability Test, Final Held-Out Eval & Soutenance

#### `p5_1` Run 5-Classmate Usability Test & Refine Alert Wording (`A8`)
- **Owner & Priority:** `Student A` · `MUST-HAVE` · `~45m`
- **Files to Open:** `extension/popup/popup.html`, `backend/phishcore/scoring/indicators.json`
- **What to Do:**
  1. Ask 5 classmates to inspect 3 safe or replayed pages each (normal site, legitimate login, replayed phishing).
  2. Ask what each warning means and which clue triggered it; note confusing words.
  3. Improve plain-English sentences in `indicators.json` / `popup.html` and save a short before/after table for the report.
- **Vibe-Code vs Verify:** `Manual` (real human feedback!).
- **Done Gate:**
  *Expected:* 5 × 3 usability table recorded with concrete wording improvements applied.

---

#### `p5_2` Freeze `weights.json` & Run Held-Out 30% Test Set ONCE (`C9`)
- **Owner & Priority:** `Student C` · `MUST-HAVE` · `~45m`
- **Files to Open:** `backend/phishcore/scoring/weights.json`, `eval/run_eval.py`, `eval/results/`
- **What to Do:**
  1. Confirm all code, indicators, and `weights.json` are frozen—make zero further edits afterward.
  2. Run `eval/run_eval.py` on `heldout` **once** with `--compare-allowlist`.
  3. Assemble report sections (`A`, `B`, `C`) with TP/FN/FP/TN, Recall, FPR, Precision, F1, AUC, unreachable URL count, and Allowlist ON vs OFF.
- **Vibe-Code vs Verify:** `Write / Verify Manually` (integrity rule: run held-out only ONCE!).
- **Done Gate:**
  ```powershell
  python eval\run_eval.py --split heldout --compare-allowlist
  ```
  *Expected:* `eval/results/metrics_heldout.json` and `roc_heldout.png` generated cleanly.

---

#### `p5_3` Fresh-Clone Check & Rehearse 4-Step Soutenance Script (`A9`, `B10`)
- **Owner & Priority:** `All` · `MUST-HAVE` · `~60m`
- **Files to Open:** `README.md`, `docs/DELIVERABLES.md`
- **What to Do:**
  1. Have a teammate clone into a clean folder and follow `README.md` (`uv venv`, `uv pip install -r requirements.txt`, `pytest`, `node --test`, Edge load unpacked).
  2. Rehearse the 4-step live demo (see Section 4).
- **Done Gate:**
  ```powershell
  pytest -v; node --test tests\test_url_js.mjs
  ```
  *Expected:* Full Python + JS test suite green on a fresh setup; 4-step demo runs smoothly in under 3 minutes.

---

## Section 3 — 2-Tier UI & Monitoring Blueprint

Building React/Vite would waste days. Two plain HTML/CSS/vanilla-JS interfaces cover **100%** of user and jury needs:

1. **Tier 1 — MV3 Extension Popup & Badge (`extension/popup/`):**
   - **Toolbar Badge:** Symbol + color (`✓` low, `!` suspicious, `✕` likely phishing, `?` checking/unknown, `⏻` offline).
   - **Popup Layout:** Plain-word risk level + numeric `score/100` + `registered_domain` + **Top 3 reasons** sorted by points + collapsed **Details** accordion (`reasons[3:]`, `unknown` warnings, `took_ms`, `model_proba`) + explicit **Offline** banner + **Replay Demo Mode** selector.
2. **Tier 2 — Flask Live Monitor (`GET /dashboard` in `backend/templates/dashboard.html`):**
   - Served directly by `backend/app.py` (zero build tools): live URL scan feed, median `took_ms`, 24h SQLite cache hit rate, RDAP/TLS `unknown` tracker, clickable 19-indicator breakdown, safe manual sandbox tester, and `eval/results/` metrics + ROC viewer.
3. **Optional Tier 3 (`Drop-If-Rushed`):** Full-page blocking warning (`score >= 60`) only if Phases 0–5 finish early.

---

## Section 4 — Team Sync (Balanced A/B/C) & Soutenance Checklist

### Balanced 3-Person Ownership (`B6` Reassigned → `C2b`)

| Student | Owned Files & Tasks | Branch & Review Rule |
| --- | --- | --- |
| **Student A** *(Browser & Content)* | `extension/*`, `backend/phishcore/features/content.py`, `tests/test_content.py`, `tests/test_url_js.mjs` (`A1–A9`) | `feat/student-a-...` → reviewed & run by **B** |
| **Student B** *(Server, Security & Lookups)* | `requirements.txt`, `backend/__init__.py`, `backend/app.py`, `backend/templates/dashboard.html`, `phishcore/{__init__.py,cache.py}`, `features/{__init__.py,url.py,whois_age.py,tls_check.py}`, `testvectors/url_features.json`, `tests/{test_url.py,test_whois_tls.py,test_api_security.py}` (`B1–B5, B7–B10`) | `feat/student-b-...` → reviewed & run by **C** |
| **Student C** *(Scoring, Data & Eval)* | `data/{brands.json,allowlist.txt}`, `features/brand.py`, **`scoring/{__init__.py,rules.py,indicators.json,weights.json}`**, **`tests/test_scoring.py`**, `eval/{collect.py,snapshot.py,run_eval.py,ml.py}` (`C1, C2, C2b [formerly B6], C3–C9`) | `feat/student-c-...` → reviewed & run by **A** |

> **Remember:** Student B's `phishcore.analyze()` integrates Student A's `content.py`, Student C's `brand.py`, and Student C's `scoring/rules.py` without duplicating rules. Always run `git` inside `C:\Users\kito\Desktop\LinkShield` (never `C:\Users\kito`).

### Rehearsed 4-Step Soutenance Demo (Safe & Crash-Proof)

1. **Trusted Website:** Open a normal site → green `✓ Low Risk` badge and popup.
2. **Legitimate Login Page:** Open a real login page (e.g., university/GitHub) → proves password box alone does **not** trigger phishing (`low` / allowlist cap `<= 10`).
3. **Saved Phishing Replay + Live Monitor:** Switch popup to **Replay Demo Mode** → red `✕ Likely Phishing`, Top 3 plain-English reasons; switch to `http://127.0.0.1:5000/dashboard` to show live telemetry + confusion matrix/ROC.
4. **Backend Stopped Test:** Press `Ctrl+C` on Flask → show the extension visibly reports **`⏻ Offline`** instead of pretending the page is safe.
