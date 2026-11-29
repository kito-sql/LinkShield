# LinkShield — End-to-End Functional Dissection

> **Scope:** Exhaustive technical dissection of the LinkShield codebase as implemented across `extension/`, `backend/`, `data/`, `testvectors/`, `eval/`, `tests/`, and `docs/interfaces/`. Every file path, symbol name, constant, algorithm, threshold, and verification result below is taken directly from the implemented files and recorded verification output (`#11`, `#13`, `#14`, `#18`).

---

## 1. System Architecture & End-to-End Execution Flows

LinkShield is split into three cooperating subsystems governed by six frozen interface contracts (`I1`–`I6`):

1. **MV3 Browser Extension (`extension/`):** Observes active `http://` / `https://` tabs, extracts privacy-safe structural DOM signals (`content.js` -> Contract `I2`), computes zero-dependency local URL preview flags (`lib/urlFeatures.js` -> Contract `I6`), calls the local Flask analysis server (`background.js` -> `POST http://127.0.0.1:5000/api/v1/analyze` -> Contract `I1`), updates the toolbar badge, and renders the popup (`popup/popup.html`, `popup/popup.js`, `popup/popup.css`).
2. **Local Flask Backend & Shared Scoring Core (`backend/`):** Exposes `POST /api/v1/analyze`, `GET /health`, `GET /dashboard`, `GET /api/v1/dashboard-data`, and `GET /api/v1/eval-asset/<filename>` (`backend/app.py`). All scoring flows through the single shared Python library `backend/phishcore/__init__.py` (`analyze()`, Contract `I4`), which orchestrates URL parsing & SSRF validation (`features/url.py`), DOM signal mapping (`features/content.py`), brand/lookalike detection (`features/brand.py`), parallel RDAP/WHOIS & TLS checks (`features/whois_age.py`, `features/tls_check.py`) backed by a 24-hour SQLite TTL cache (`cache.py`), and the centralized scoring engine (`scoring/rules.py`, Contract `I3`).
3. **Offline Dataset, Evaluation & ML Pipeline (`eval/` & `data/`):** Collects, deduplicates, and domain-splits Contract `I5` `.jsonl` datasets (`eval/collect.py`), extracts HTML signals offline (`eval/snapshot.py`), runs `phishcore.analyze(..., options={"offline": True})` comparing Allowlist ON vs OFF (`eval/run_eval.py`), and trains/cross-validates an optional Logistic Regression baseline strictly on the `dev` split (`eval/ml.py`).

### 1.1 High-Level Component Architecture

```text
+-----------------------------------------------------------------------------------+
| Browser (Chrome / Brave MV3 Extension: extension/)                                |
|                                                                                   |
|  [Webpage DOM] --> content.js (I2 signals, no input.value)                        |
|                        |                                                          |
|                        v  chrome.runtime / chrome.tabs messaging                  |
|                   background.js (SW) <---> lib/urlFeatures.js (I6 preview only)   |
|                     |        |                                                    |
|    chrome.storage   |        +--- POST http://127.0.0.1:5000/api/v1/analyze (4s)  |
|    .session         |                               |                             |
|                     v                               v                             |
|               popup/popup.js                 [Toolbar Badge]                      |
+-----------------------------------------------------+-----------------------------+
                                                      | HTTP JSON (Contract I1)
                                                      v
+-----------------------------------------------------------------------------------+
| Local Backend (http://127.0.0.1:5000 : backend/app.py)                            |
|                                                                                   |
|  CORS (chrome-extension://, moz-extension://, http://127.0.0.1:5000)              |
|  -> Sliding-window Rate Limiter (120 req / 60s -> 429)                            |
|  -> 64 KB MAX_CONTENT_LENGTH (413) -> JSON/Type Check (400)                       |
|  -> SSRF Guard: validate_public_url(resolve_dns=True) (400)                     |
|                        |                                                          |
|                        v                                                          |
|  phishcore.analyze(url, signals, options)  [Contract I4 — Single Scoring Core]    |
|    |-- features/url.py      (PSL via tldextract, 8 URL/transport flags)           |
|    |-- features/content.py  (normalize_signals, 4 content indicators)             |
|    |-- features/brand.py    (data/brands.json: 30 brands, IDNA/homoglyph/DL)      |
|    |-- ThreadPoolExecutor(max_workers=2) in live mode (timeout=3.0s):             |
|    |     |-- features/whois_age.py (SQLite cache -> RDAP -> WHOIS fallback)       |
|    |     +-- features/tls_check.py (SQLite cache -> Port 443 TLS cert inspection) |
|    |-- scoring/rules.py     (19 weights, +15 combo bonus, <=10 allowlist cap)     |
|    +-- eval/ml.py           (optional model_proba when use_ml=True)               |
|                        |                                                          |
|                        v                                                          |
|  _record_scan() --> In-memory deque (max 100) --> GET /dashboard & /dashboard-data|
+-----------------------------------------------------------------------------------+
                         ^
                         | Direct Python import (offline=True, zero network)
+-----------------------------------------------------------------------------------+
| Offline Evaluation & ML Pipeline (eval/)                                          |
|  collect.py (I5 dedupe + 70/30 domain split)                                      |
|  -> snapshot.py (BeautifulSoup I2 extraction, counts unreachable honestly)        |
|  -> run_eval.py (phishcore.analyze offline: Allowlist ON vs OFF, ROC/CM PNGs)     |
|  -> ml.py (16-feature LogisticRegression, dev-only k-fold CV -> ml_model.json)    |
+-----------------------------------------------------------------------------------+
```

### 1.2 Live Tab & Popup Request Flow

```mermaid
sequenceDiagram
    participant Page as Webpage DOM
    participant CS as extension/content.js
    participant BG as extension/background.js
    participant UF as lib/urlFeatures.js
    participant API as backend/app.py
    participant Core as phishcore.analyze()
    participant Pool as ThreadPoolExecutor(2)
    participant Cache as DomainCache (SQLite)
    participant Rules as scoring/rules.py
    participant UI as popup/popup.js

    Page->>CS: document_idle fires
    CS->>CS: extractContentSignals() (never reads input.value)
    CS->>BG: LINKSHIELD_CONTENT_SIGNALS {url, content}
    Note over BG: Also triggered on chrome.tabs.onUpdated (loading/complete)
    BG->>UF: safeUrlPreview(url) -> local I6 preview
    BG->>BG: updateBadge(tabId, "checking" -> "...")
    BG->>API: POST /api/v1/analyze {url, content} (4000ms AbortController)
    API->>API: _check_rate_limit -> 64KB check -> JSON validation
    API->>Core: validate_public_url(url, resolve_dns=True)
    API->>Core: phishcore.analyze(clean_url, content, options)
    Core->>Core: url.py + content.py + brand.py
    Core->>Pool: Submit check_domain_age() & check_tls()
    Pool->>Cache: Check 24h TTL ("whois", domain) & ("tls", domain)
    alt Cache Miss
        Pool->>Pool: validate_public_host() -> RDAP/WHOIS & Port 443 TLS
        Pool->>Cache: Store only valid/non-unknown results
    end
    Pool-->>Core: whois_res, tls_res, unknown[]
    Core->>Rules: score_indicators(all_indicators, registered_domain, use_allowlist)
    Rules-->>Core: {score, level, reasons, combo_bonus_applied, allowlist_applied}
    Core-->>API: Contract I1 dict + thread-local _LAST_META_LOCAL.meta
    API->>API: _record_scan() into _SCAN_HISTORY
    API-->>BG: HTTP 200 Contract I1 JSON
    BG->>BG: saveTabState() to tabCache + chrome.storage.session
    BG->>BG: updateBadge() ("OK" / "?" / "!" / "!!")
    UI->>BG: LINKSHIELD_GET_TAB_STATE / LINKSHIELD_REANALYZE
    BG-->>UI: Cached or fresh tab state
    UI->>UI: renderState() (badge, 0-100 meter, Top 3 reasons, banners, drawer)
```

#### Step-by-Step Live Execution Path
1. **Tab Navigation (`extension/background.js` & `extension/content.js`):**
   - When a tab enters `loading` in `chrome.tabs.onUpdated`, `background.js` sets the badge to `"..."` (`#64748b`) for `http://`/`https://` URLs or clears it for non-HTTP pages.
   - At `document_idle`, `content.js` runs `sendInitialSignals()`, extracting Contract `I2` signals via `extractContentSignals()` and sending `LINKSHIELD_CONTENT_SIGNALS` to `background.js` (which forces `analyzeTab(..., { force: true })`).
   - When `chrome.tabs.onUpdated` reaches `complete`, if no cached result for that tab/URL is younger than `1500 ms`, `background.js` queries `content.js` via `LINKSHIELD_GET_TAB_STATE` / `LINKSHIELD_GET_SIGNALS` (`requestContentSignalsFromTab()`), falling back to `defaultContentSignals(tab.title)` if the content script is not injected.
2. **Deduplication & Local Preview (`extension/background.js`):**
   - Non-`http://`/`https://` URLs produce `status: "non_http"` and clear the badge.
   - If `existing.url === url`, `existing.status === "ok"`, and `Date.now() - existing.timestamp < 600` (`DEDUPE_WINDOW_MS`) without `force`, the cached state is returned immediately.
   - Concurrent calls for the same `${tabId}:${url}` share the same promise in `inFlightRequests`.
   - `safeUrlPreview(url)` invokes `extractUrlFeatures(url)` from `extension/lib/urlFeatures.js` purely for the popup Details drawer; it never computes a risk score.
3. **Backend HTTP Request (`extension/background.js` -> `backend/app.py`):**
   - `fetchBackendAnalysis(url, normalizedContent)` posts `{ url, content }` to `http://127.0.0.1:5000/api/v1/analyze` with an `AbortController` timeout of `4000 ms` (`REQUEST_TIMEOUT_MS`).
   - Network failures or aborts transition tab state to `status: "offline"` (badge `"OFF"`, color `#475569`); HTTP `400` responses transition to `status: "error"` (badge `"OFF"`).
4. **Flask Security Middleware (`backend/app.py`):**
   - `CORS(app, origins=ALLOWED_ORIGINS)` validates `Origin` against `^chrome-extension://.*$`, `^moz-extension://.*$`, and `^http://127\.0\.0\.1:5000$`.
   - `_check_rate_limit(client_ip)` enforces a per-IP sliding window (`120` requests per `60.0s`), returning HTTP `429` with `Retry-After` if exceeded.
   - `MAX_CONTENT_LENGTH = 64 * 1024` (and explicit `request.content_length > MAX_BODY_BYTES`) enforces a `64 KB` cap (`413`).
   - JSON body validation checks for a JSON object (`400 invalid_json`), non-empty string `url` (`400 invalid_url`), SSRF safety via `validate_public_url(clean_url, resolve_dns=True)` (`400 invalid_url` or `ssrf_blocked`), and dict `content` (`400 invalid_content`).
5. **Core Analysis (`backend/phishcore/__init__.py`):**
   - `analyze(url, signals, options)` extracts `url_features` (running `validate_public_url` again in live mode or `extract_url_features` in `offline=True` mode).
   - Runs `normalize_signals()` -> `extract_content_indicators()`, `features_to_indicators()`, and `check_brand()`.
   - In live mode (`offline=False`), submits `check_domain_age()` and `check_tls()` concurrently to `ThreadPoolExecutor(max_workers=2)` with `timeout=3.0` (default).
   - Aggregates `unknown` (`"whois"`, `"tls"`), combines all indicator lists, and calls `score_indicators()`.
   - Optionally runs `_compute_optional_model_proba()` if `options["use_ml"]` is truthy.
   - Stores internal metadata in `_LAST_META_LOCAL.meta` (`threading.local()`) and returns Contract `I1` JSON.
6. **Telemetry & Dashboards (`backend/app.py` & `backend/templates/dashboard.html`):**
   - `app.py` calls `_record_scan(clean_url, result, meta)`, prepending to `_SCAN_HISTORY` (`deque(maxlen=100)`) and updating counters (`_TOTAL_SCANS`, `_UNKNOWN_WHOIS_COUNT`, `_UNKNOWN_TLS_COUNT`, `_CACHE_HIT_SCANS`).
   - `dashboard.html` polls `/health` and `/api/v1/dashboard-data` every `3000 ms`, displaying the latest 50 scans, KPI cards, an Indicator Breakdown Inspector, a Safe Manual Sandbox form, and saved `eval/results/` JSON/PNGs.
7. **Popup UI (`extension/popup/popup.js`):**
   - Queries `background.js` with `LINKSHIELD_GET_TAB_STATE` (or `LINKSHIELD_REANALYZE` on Re-check).
   - Renders risk badge (`symbol` + `label` + CSS class), `0–100` score + meter width, `unknown-banner` if `result.unknown.length > 0`, `offline-banner` if `offline`/`error`, Top 3 `reasons` sorted descending by `points`, remaining reasons inside the collapsed Details drawer, local URL preview chips, and DOM signals. Also supports 5 built-in `DEMO_FIXTURES` (`low`, `suspicious`, `likely_phishing`, `unknown`, `offline`).

### 1.3 Offline Evaluation & ML Pipeline Flow

```mermaid
flowchart LR
    A["Raw URLs / --sample / OpenPhish"] --> B["eval/collect.py"]
    B -->|"normalize_url + deduplicate_records"| C["domain_grouped_split (70/30 by registered_domain)"]
    C -->|"dev.jsonl, heldout_test.jsonl, all.jsonl"| D["eval/snapshot.py"]
    D -->|"BeautifulSoup extract_signals_from_html (no input.value) + reachable flag"| E["snapshots.jsonl + .summary.json"]
    E --> F["eval/run_eval.py"]
    E --> G["eval/ml.py (dev split ONLY)"]
    F -->|"phishcore.analyze(..., offline=True) Allowlist ON vs OFF"| H["eval/results/metrics.json + roc_curve.png + confusion_matrix.png"]
    G -->|"16-feature vector + k-fold CV"| I["eval/results/ml_model.json + ml_cv_metrics.json"]
```

---

## 2. File-by-File & Function-by-Function Dissection

### 2.1 Browser Extension (`extension/`)

#### `extension/manifest.json`
- **Manifest Version:** `3` (`name`: `"LinkShield"`, `version`: `"0.1.0"`).
- **Permissions:** `["activeTab", "tabs", "storage"]`.
- **Host Permissions:** `["http://127.0.0.1:5000/*"]`.
- **Icons:** `16`, `48`, `128` px PNGs (`icons/icon16.png`, `icons/icon48.png`, `icons/icon128.png`).
- **Action:** `default_popup`: `"popup/popup.html"`, `default_title`: `"LinkShield — Phishing Page Check"`.
- **Background:** `service_worker`: `"background.js"`, `type`: `"module"`.
- **Content Scripts:** Matches `["http://*/*", "https://*/*"]`, injects `["content.js"]` at `"run_at": "document_idle"`.

#### `extension/content.js`
Wrapped in a strict IIFE (`(() => { "use strict"; ... })()`). Never accesses `input.value`, form field values, cookies, or keystrokes.

- **Constants:**
  - `MULTI_PART_SUFFIXES`: `Set` of 48 two-part public suffixes (`co.uk`, `org.uk`, `ac.uk`, `gov.uk`, `me.uk`, `net.uk`, `sch.uk`, `com.au`, `net.au`, `org.au`, `edu.au`, `gov.au`, `co.jp`, `ne.jp`, `or.jp`, `ac.jp`, `go.jp`, `co.kr`, `or.kr`, `co.nz`, `org.nz`, `co.za`, `com.br`, `org.br`, `com.cn`, `net.cn`, `org.cn`, `gov.cn`, `com.tw`, `com.hk`, `com.sg`, `com.mx`, `com.ar`, `com.tr`, `co.in`, `org.in`, `gov.in`, `ac.in`, `co.id`, `gouv.fr`, `asso.fr`, `nom.fr`, `co.il`, `org.il`, `com.pl`, `com.ua`, `com.ru`).
  - `BRAND_PATTERNS`: Array of 39 `{ id, regex }` entries covering `examplebank`, `paypal`, `microsoft`, `outlook`, `office365`, `google`, `gmail`, `apple`, `icloud`, `amazon`, `netflix`, `facebook`, `instagram`, `linkedin`, `chase`, `bankofamerica`, `wellsfargo`, `citibank`, `hsbc`, `barclays`, `bnpparibas`, `societegenerale`, `creditagricole`, `stripe`, `meta`, `laposte`, `okta`, `github`, `dropbox`, `adobe`, `docusign`, `fedex`, `dhl`, `usps`, `coinbase`, `binance`, `steam`, `discord`, `zoom`.
- **Functions:**
  - `isIpHost(host)`: Matches IPv4 (`^\d{1,3}(?:\.\d{1,3}){3}$`) or IPv6 (`host.includes(":")`).
  - `getBaseDomain(hostname)`: Strips brackets/trailing dot; returns host as-is for IPs or `<=2` labels; uses `MULTI_PART_SUFFIXES` to return 3 labels (e.g., `example.co.uk`) or falls back to last 2 labels.
  - `detectPasswordField()`: Iterates `document.querySelectorAll("input")`; returns `true` if `type` attribute is `"password"` or `autocomplete` is `"current-password"` or `"new-password"`. Never reads `.value`.
  - `extractFormActionDomains(pageHost, pageBaseDomain)`: Iterates `document.querySelectorAll("form")` using `form.getAttribute("action")` (explicitly avoiding DOM clobbering by `<input name="action">`). Skips empty, `#`, and `javascript:|mailto:|tel:|data:` URIs. Resolves relative URLs against `window.location.href`; keeps only `http:`/`https:` targets whose `targetHost !== pageHost` and `getBaseDomain(targetHost) !== pageBaseDomain`, deduplicated in a `Set`.
  - `extractTitle()`: Returns `(document.title || "").trim().slice(0, 300)`.
  - `extractBrandHits(title)`: Builds a bounded text corpus from `title`, first 10 `h1, h2` elements (`slice(0, 160)` each), first 10 `img[alt]` attributes (`slice(0, 100)` each), and `document.body.innerText.slice(0, 3000)`. Tests all 39 `BRAND_PATTERNS` and returns unique `brand.id` strings.
  - `countHiddenIframes()`: Inspects all `iframe` elements. Counts an iframe as hidden if: (a) `frame.hasAttribute("hidden")`, (b) `width` or `height` attribute (stripping `px`) is numeric `<= 2`, (c) `getComputedStyle(frame)` has `display === "none"`, `visibility === "hidden"`, or `opacity === 0`, or (d) `getBoundingClientRect()` has `width <= 2 || height <= 2`.
  - `computeOffdomainLinkRatio(pageBaseDomain)`: Iterates `a[href]`, skips empty/`#`/`javascript:|mailto:|tel:|data:`, resolves against `window.location.href`, counts `http:`/`https:` links where `linkBase !== pageBaseDomain`, returns `Number((offdomain / total).toFixed(4))` clamped to `[0.0, 1.0]` (or `0.0` if `total === 0`).
  - `extractContentSignals()`: Returns the 6-key Contract `I2` object.
  - `sendInitialSignals()`: Emits `{ type: "LINKSHIELD_CONTENT_SIGNALS", url: window.location.href, content }` on load, safely ignoring `chrome.runtime.lastError`.
  - Message listener: Responds synchronously to `LINKSHIELD_GET_SIGNALS` with `{ ok: true, url: window.location.href, content: extractContentSignals() }`.

#### `extension/lib/urlFeatures.js`
Pure zero-dependency ES module implementing Contract `I6` local URL parsing (preview only; never scores).

- **Exported Constants:**
  - `SUSPICIOUS_TLDS`: `Set` of 27 TLDs (`tk`, `ml`, `ga`, `cf`, `gq`, `xyz`, `top`, `club`, `work`, `click`, `link`, `info`, `biz`, `online`, `site`, `website`, `space`, `icu`, `vip`, `cyou`, `buzz`, `rest`, `cam`, `cfd`, `sbs`, `zip`, `mov`).
  - `SUSPICIOUS_KEYWORDS`: `Set` of 22 tokens (`login`, `signin`, `verify`, `verification`, `update`, `secure`, `security`, `account`, `confirm`, `banking`, `password`, `passwd`, `auth`, `authenticate`, `webscr`, `suspend`, `suspended`, `recover`, `unlock`, `billing`, `invoice`, `wallet`).
- **Internal Constants:**
  - `MULTI_PART_PUBLIC_SUFFIXES`: `Set` of 124 two-part country/institutional suffixes (`.co.uk`, `.org.uk`, `.ac.uk`, `.com.au`, `.gouv.fr`, `.co.jp`, `.com.br`, etc.).
  - `SCRIPT_MATCHERS`: 13 Unicode property escapes (`\p{Script=Latin}` through `\p{Script=Georgian}`), mapping any other `\p{Letter}` to `"OTHER"`.
- **Functions:**
  - `isIpv4(host)` / `isIpv6(host)`: Validates 4 octets in `0..255` (`^\d{1,3}$`) or parses `new URL("http://[" + host + "]/")` for IPv6.
  - `charScript(ch)` & `hasPunycodeOrMixedScript(rawHost)`: Inspects each `.`-separated label of `rawHost` (before `new URL()` Punycode conversion). Triggers `true` if any label starts with `xn--` (case-insensitive) OR contains letters from `> 1` distinct Unicode script.
  - `splitRegisteredDomain(host, isIp)`: Returns `{ registeredDomain, subdomainDepth, suffix }`. For IPs returns `{ registeredDomain: host, subdomainDepth: 0, suffix: "" }`. Uses `MULTI_PART_PUBLIC_SUFFIXES` (`suffixLen = 2`) when `parts.length >= 3`, else `suffixLen = 1`; `subdomainDepth = regIndex`.
  - `extractUrlFeatures(rawUrl)`: Extracts `rawAuthority` via `^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$` split at `[/?#]` to detect `hasAtSymbol = rawAuthority.includes("@")` and extract `rawHost` before `new URL(input)` normalizes IDNs. Computes `pathQuery`, splits `${host} ${pathQuery}` on `[^a-z0-9]+`, checks `SUSPICIOUS_KEYWORDS`, `input.length > 75`, `SUSPICIOUS_TLDS`, and `scheme === "http"`. Returns `{ scheme, host, registered_domain, is_ip, has_at_symbol, has_punycode_or_mixed_script, subdomain_depth, deep_subdomains_gt3, suspicious_keywords, url_length_gt75, suspicious_tld, http_no_https }`.

#### `extension/background.js`
MV3 service worker (`type: "module"`).

- **Constants & State:**
  - `API_ANALYZE_URL = "http://127.0.0.1:5000/api/v1/analyze"`
  - `REQUEST_TIMEOUT_MS = 4000`
  - `DEDUPE_WINDOW_MS = 600`
  - `STORAGE_PREFIX = "tab_state_"`
  - `tabCache = new Map()` (in-memory per-tab state) + `chrome.storage.session` persistence
  - `inFlightRequests = new Map()` keyed by `${tabId}:${url}`
- **Functions:**
  - `isAnalyzableUrl(url)`: True only for `http://` or `https://`.
  - `defaultContentSignals(title = "")`: Returns zeroed Contract `I2` dict with `title.slice(0, 300)`.
  - `safeUrlPreview(url)`: Calls `extractUrlFeatures(url)` inside `try/catch`.
  - `saveTabState(tabId, state)`, `loadTabState(tabId)`, `clearTabState(tabId)`: Synchronize `tabCache` and `chrome.storage.session`.
  - `updateBadge(tabId, status, result)`:
    - `"checking"` -> `"..."` (`#64748b`)
    - `"offline"` / `"error"` -> `"OFF"` (`#475569`)
    - `"non_http"` -> `""` (`#64748b`)
    - `"ok"` + `"likely_phishing"` -> `"!!"` (`#b91c1c`)
    - `"ok"` + `"suspicious"` -> `"!"` (`#d97706`)
    - `"ok"` + `"low"` + `result.unknown.length > 0` -> `"?"` (`#0369a1`)
    - `"ok"` + `"low"` + `unknown` empty -> `"OK"` (`#15803d`)
  - `fetchBackendAnalysis(url, content)`: `POST` JSON with `AbortController` (`4000 ms` timer cleared in `finally`); attaches `err.statusCode = response.status` on non-2xx responses.
  - `requestContentSignalsFromTab(tabId, fallbackTitle)`: Sends `LINKSHIELD_GET_SIGNALS` to tab via `chrome.tabs.sendMessage`; falls back to `defaultContentSignals(fallbackTitle)`.
  - `analyzeTab(tabId, url, content, { force = false })`: Handles `non_http`, `600 ms` dedupe, in-flight coalescing, pending `"checking"` state, backend fetch, and `status === "error"` (when `statusCode === 400`) vs `status === "offline"` (network/timeout/5xx).
- **Listeners:**
  - `chrome.tabs.onUpdated`: Sets `"checking"` / `"non_http"` badge on `"loading"`; on `"complete"`, skips if cached within `1500 ms` for same URL, else queries `content.js` and calls `analyzeTab`.
  - `chrome.tabs.onRemoved`: Calls `clearTabState(tabId)`.
  - `chrome.runtime.onMessage`: Handles `LINKSHIELD_CONTENT_SIGNALS` (runs `analyzeTab(..., { force: true })`), `LINKSHIELD_GET_TAB_STATE` (returns cached non-checking state or triggers fresh `analyzeTab`), and `LINKSHIELD_REANALYZE` (always `force: true`).

#### `extension/popup/popup.html`, `extension/popup/popup.css`, `extension/popup/popup.js`
- **`popup.html` & `popup.css`:** `360px` wide shell with high-contrast, colorblind-safe states (`state-low` `#ecfdf5`/`#15803d`, `state-suspicious` `#fffbeb`/`#d97706`, `state-likely_phishing` `#fef2f2`/`#b91c1c`, `state-offline`/`error`/`non_http`/`checking` `#f1f5f9`/`#475569`, `banner-unknown` `#eff6ff`/`#0369a1`), Replay Demo Mode `<select id="mode-select">`, Top 3 `#reasons-list`, and collapsible `#details-drawer` (`aria-expanded`).
- **`popup.js`:**
  - `DEMO_FIXTURES`: 5 self-contained fixtures (`low`, `suspicious`, `likely_phishing`, `unknown`, `offline`).
  - `LEVEL_META`: Maps `low` (`✓`), `suspicious` (`!`), `likely_phishing` (`✕`), `offline` (`⊘`), `error` (`!`), `checking` (`…`), `non_http` (`—`) to symbol, label, and plain-English summary.
  - `renderState(state, { isDemo })`: Updates status card, score meter (`0–100%`), `#unknown-banner`, `#offline-banner`, Top 3 sorted reasons + overflow in `#extra-reasons-list`, `#meta-grid` (`Registered Domain`, `Backend Latency`, `ML Probability`), `#url-preview-chips` (`flagLabels` warnings), and `#signals-grid`. All DOM text uses `.textContent` (no `innerHTML`).
  - `loadLiveTabState({ force })`: Sends `LINKSHIELD_GET_TAB_STATE` or `LINKSHIELD_REANALYZE` to `background.js`.

---

### 2.2 Backend & `phishcore` (`backend/`)

#### `backend/app.py`
Flask application bound to `127.0.0.1:5000` when run as `__main__`.

- **Configuration & Constants:**
  - `ALLOWED_ORIGINS = [re.compile(r"^chrome-extension://.*$"), re.compile(r"^moz-extension://.*$"), re.compile(r"^http://127\.0\.0\.1:5000$")]` applied via `CORS(app, origins=ALLOWED_ORIGINS)`.
  - `MAX_BODY_BYTES = 64 * 1024` (`65,536` bytes) set on `app.config["MAX_CONTENT_LENGTH"]`.
  - `DEFAULT_RATE_LIMIT_MAX = 120`, `DEFAULT_RATE_LIMIT_WINDOW = 60.0` (seconds).
  - `EVAL_RESULTS_DIR = _REPO_ROOT / "eval" / "results"`.
- **In-Memory Telemetry & Limiter State:**
  - `_HISTORY_LOCK` protecting `_SCAN_HISTORY: deque(maxlen=100)`, `_TOTAL_SCANS`, `_UNKNOWN_WHOIS_COUNT`, `_UNKNOWN_TLS_COUNT`, `_CACHE_HIT_SCANS`.
  - `_RATE_LOCK` protecting `_RATE_BUCKETS: dict[str, deque[float]]`.
- **Helper Functions & Error Handlers:**
  - `reset_runtime_state()`: Resets all history counters and rate buckets.
  - `_check_rate_limit(client_key)`: Sliding-window limiter using `time.monotonic()`; evicts timestamps `<= now - window`, rejects when `len(bucket) >= limit`, returning `(False, max(1, int(window - (now - bucket[0])) + 1))`.
  - `_record_scan(url, result, meta)`: Records bounded `url[:200]`, `registered_domain`, `score`, `level`, `reasons`, `top_reason`, `unknown`, `model_proba`, `took_ms`, `cache_hit`, `combo_bonus_applied`, `allowlist_applied`, `triggered_indicators`, and UTC `%H:%M:%S UTC` timestamp.
  - `_load_eval_results()`: Reads `eval/results/*.json` and lists `eval/results/*.png`.
  - Error handlers: `RequestEntityTooLarge` -> `413 {"error": "payload_too_large", ...}`, `404` -> `404 {"error": "not_found", ...}`, `500` -> `500 {"error": "internal_error", ...}`.
- **Routes:**
  - `GET /health` (`health()`): Returns `200 {"status": "ok"}`.
  - `GET /dashboard` (`dashboard()`): Renders `backend/templates/dashboard.html`.
  - `GET /api/v1/dashboard-data` (`dashboard_data()`): Returns latest 50 scans (`scans`), `summary` (`total_scans`, `recent_count`, `median_took_ms`, `unknown_whois_count`, `unknown_tls_count`, `cache_hit_scans`, `level_counts`, `cache: get_default_cache().stats()`), and `eval_results`.
  - `GET /api/v1/eval-asset/<path:filename>` (`eval_asset()`): Rejects `/` or `\` or non-`.png` with `400 invalid_asset`, `404` if missing, else serves via `send_from_directory(EVAL_RESULTS_DIR, filename)`.
  - `POST /api/v1/analyze` (`analyze()`): Enforces rate limit (`429` + `Retry-After`), body limit (`413`), JSON object (`400 invalid_json`), non-empty string `url` (`400 invalid_url`), `validate_public_url(clean_url, resolve_dns=True)` (`400 invalid_url`/`ssrf_blocked`), dict `content` (`400 invalid_content`), optional dict `options`, calls `phishcore.analyze(clean_url, data["content"], options=options)`, records scan, returns `200`.

#### `backend/templates/dashboard.html`
Single-page dark-themed telemetry console with zero external CDN dependencies:
- **KPI Strip:** Total Live Scans (`low / susp / phish`), Median Latency (`Target budget: < 3500 ms`), 24h SQLite Cache Hit Rate (`hits / misses / entries`), Unknown Checks (`whois / tls`).
- **Live URL Scan Feed & Inspector:** Displays latest 50 scans; clicking a row calls `renderInspector(scan)` showing triggered indicators, points, `+15 Combo Bonus`, `Allowlist Cap (<=10)`, `Cache Hit`, `unknown` warning pill, `took_ms`, and `model_proba`.
- **Safe Manual Sandbox:** Presets (`safe_login`, `phish_replay`, `ssrf_test`), editable URL and Contract `I2` JSON textarea, `"Run with offline snapshot options"` checkbox (`options: { offline: true }`), submits `POST /api/v1/analyze`.
- **Offline Evaluation Summary:** Renders `eval/results/*.json` in `<pre>` and PNG charts via `/api/v1/eval-asset/${encodeURIComponent(file)}`.
- **Security:** All dynamic text passes through `escapeHtml()` before `innerHTML` insertion; auto-refreshes via `setInterval(refreshDashboard, 3000)`.

#### `backend/phishcore/__init__.py`
Implements Contract `I4` (`analyze` and `get_last_analysis_meta`).

- **`analyze(url, signals=None, options=None) -> dict[str, Any]`:**
  - Reads `options`: `offline` (`False`), `offline_facts` (`None`), `use_allowlist` (`True`), `use_ml` (`False`), `timeout` (`3.0`), `cache` (`None`).
  - Step 1: Calls `extract_url_features(url)` if `offline` else `validate_public_url(url, resolve_dns=True)`.
  - Step 2: Calls `normalize_signals(signals)` and `extract_content_indicators(norm_signals, registered_domain=registered_domain, page_url=url)`.
  - Step 3: Calls `features_to_indicators(url_features)` and `check_brand(url, signals=norm_signals, registered_domain=registered_domain)`.
  - Step 4: If `offline`, runs `check_domain_age(..., offline=True, offline_facts=offline_facts)` and `check_tls(..., offline=True, offline_facts=offline_facts)` synchronously. In live mode, runs both concurrently inside `ThreadPoolExecutor(max_workers=2)`.
  - Step 5: Appends `"whois"` / `"tls"` to `unknown` if `whois_res.get("unknown")` / `tls_res.get("unknown")`; concatenates `url_indicators + brand_indicators + content_indicators + whois_res["indicators"] + tls_res["indicators"]`.
  - Step 6: Calls `score_indicators(all_indicators, registered_domain=registered_domain, use_allowlist=use_allowlist)`.
  - Step 7: If `use_ml`, calls `_compute_optional_model_proba(...)` (lazy-importing `eval.ml.load_model` and `predict_proba`; returns `None` if model missing or error).
  - Step 8: Measures `took_ms = max(0, int((time.perf_counter() - start) * 1000))`, writes `_LAST_META_LOCAL.meta` (thread-local), returns `{score, level, reasons, unknown, model_proba, took_ms}`.
- **Resilience Fallbacks:** Wraps imports of `content.py`, `brand.py`, and `scoring/rules.py` in `try ... except ImportError` stubs (used only if a sibling module is absent during isolated development).

#### `backend/phishcore/cache.py`
Thread-safe SQLite TTL cache keyed by `(namespace, registered_domain)`.

- **Constants:** `DEFAULT_TTL_SECONDS = 24 * 60 * 60` (`86,400`), `DEFAULT_DB_PATH = backend/phishcore/linkshield_cache.sqlite`.
- **SQLite Schema:**
  ```sql
  CREATE TABLE IF NOT EXISTS lookup_cache (
      namespace TEXT NOT NULL,
      cache_key TEXT NOT NULL,
      payload_json TEXT NOT NULL,
      updated_at REAL NOT NULL,
      PRIMARY KEY (namespace, cache_key)
  )
  ```
- **Class `DomainCache`:**
  - `__init__(db_path=None, ttl_seconds=DEFAULT_TTL_SECONDS)`: Opens `sqlite3.connect(..., check_same_thread=False)` guarded by `threading.RLock()`, initializes table, tracks `_hits` and `_misses`.
  - `get(namespace, key)`: Normalizes `key` (`strip().lower()`). Returns `None` and increments `_misses` on miss, TTL expiry (`ttl_seconds == 0 or (now - updated_at) > ttl_seconds`, deleting expired row), or invalid JSON/non-dict. Otherwise increments `_hits` and returns parsed dict.
  - `set(namespace, key, value)`: Upserts JSON payload with `time.time()` via `ON CONFLICT(namespace, cache_key) DO UPDATE`.
  - `delete(namespace, key)` & `clear()`: Deletes single row or all rows + resets counters.
  - `stats()`: Returns `{hits, misses, total_lookups, hit_rate, entries, ttl_seconds}`.
  - `close()`: Closes SQLite connection under lock.
- **`get_default_cache()`:** Double-locked singleton protected by `_DEFAULT_CACHE_LOCK`.

#### `backend/phishcore/features/url.py`
- **PSL Extractor:** `_TLD_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)` — offline bundled PSL snapshot, zero network calls.
- **Constants:**
  - `SUSPICIOUS_KEYWORDS`: 22 tokens (identical to `urlFeatures.js`).
  - `SUSPICIOUS_TLDS`: 27 TLDs (identical to `urlFeatures.js`).
  - `_BLOCKED_HOSTNAMES`: `{"localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback"}`.
  - `_BLOCKED_SUFFIXES`: `(".localhost", ".local", ".internal", ".arpa")`.
  - `_SCRIPT_PREFIXES`: 13 Unicode name prefixes (`"LATIN"`, `"CYRILLIC"`, `"GREEK"`, `"ARMENIAN"`, `"HEBREW"`, `"ARABIC"`, `"DEVANAGARI"`, `"CJK"`, `"HIRAGANA"`, `"KATAKANA"`, `"HANGUL"`, `"THAI"`, `"GEORGIAN"`).
- **Exception:** `UnsafeURLError(ValueError)` carrying `.code` (`"invalid_url"` or `"ssrf_blocked"`) and `.message`.
- **URL Parsing & Feature Functions:**
  - `_extract_raw_authority(url)` & `_extract_raw_host(raw_authority)`: Slices between `://` and first `/`, `?`, or `#`; splits rightmost `@` for userinfo; handles `[IPv6]` brackets and single `:port` stripping.
  - `_char_script(ch)` & `_has_punycode_or_mixed_script(raw_host)`: Flags any label starting with `xn--` or containing `> 1` distinct script via `unicodedata.name(ch, "")`.
  - `_normalize_host(raw_host)`: Canonicalizes IP literals via `ipaddress.ip_address()`, encodes non-ASCII hosts via `idna.encode(clean, uts46=True)` (falling back to `.encode("idna")`).
  - `_split_domain_parts(host, is_ip)`: Uses `_TLD_EXTRACTOR(host)` for PSL extraction; for unlisted/reserved TLDs (`.test`, `.example`), falls back to last 2 labels; computes `subdomain_depth`.
  - `extract_url_features(url)`: Computes all Contract `I6` fields plus `subdomain`, `suffix`, `path`, `query`. Tokenizes `f"{host} {path_query}".lower()` via `re.split(r"[^a-z0-9]+", ...)` for keyword checks; checks `len(raw_url) > 75`, `SUSPICIOUS_TLDS`, and `scheme == "http"`.
  - `features_to_indicators(features)` & `extract_url_indicators(url)`: Maps the 8 boolean URL/transport flags to Contract `I3` IDs (`ip_host`, `punycode_mixed_script`, `at_symbol_in_url`, `deep_subdomains_gt3`, `suspicious_keywords`, `url_length_gt75`, `suspicious_tld`, `http_no_https`).
- **SSRF Validation Functions:**
  - `_is_unsafe_ip(ip_str)`: Unwraps IPv4-mapped IPv6 (`ip_obj.ipv4_mapped`) and returns `True` if `is_private`, `is_loopback`, `is_link_local`, `is_multicast`, `is_reserved`, `is_unspecified`, or `not is_global`.
  - `validate_public_host(host, *, resolve_dns=True)`: Blocks empty hosts, brackets/trailing-dot variants, `_BLOCKED_HOSTNAMES`, `_BLOCKED_SUFFIXES`, and unsafe IP literals (`code="ssrf_blocked"`). When `resolve_dns=True`, calls `socket.getaddrinfo(clean_host, None, type=socket.SOCK_STREAM)`; on `socket.gaierror`, returns `[]` (letting RDAP/TLS fail honestly as `unknown`); otherwise verifies every resolved IP with `_is_unsafe_ip()`, raising `UnsafeURLError(..., code="ssrf_blocked")` if any resolved IP is non-public.
  - `validate_public_url(url, *, resolve_dns=True)`: Rejects non-strings, empty strings, whitespace inside URL, schemes other than `http`/`https`, missing `netloc`, and out-of-range ports (`1..65535`); runs `extract_url_features` and `validate_public_host`.

#### `backend/phishcore/features/content.py`
- **Constants:** `_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())`, `MAX_TITLE_LENGTH = 500`, `OFFDOMAIN_LINK_THRESHOLD = 0.50`.
- **Sanitizers:** `_to_bool` (handles bool, non-NaN/Inf int/float, `"true"/"1"/"yes"` vs `"false"/"0"/"no"/""`), `_to_nonneg_int` (rejects bool/NaN/Inf, clamps `>= 0`), `_to_ratio` (clamps `[0.0, 1.0]`, rejects bool/NaN/Inf), `_normalize_host`, `_to_string_list` (deduplicated lowercase strings/hosts), `extract_registered_domain(host_or_url)`.
- **`normalize_signals(signals)`:** Normalizes all 6 Contract `I2` fields (`has_password_field`, `form_action_domains`, `title` truncated to `500`, `brand_hits`, `hidden_iframes`, `offdomain_link_ratio`), plus optional pass-through fields (`has_hidden_iframe`, `meta_refresh`, `right_click_blocked`, `num_external_scripts`, `text_keywords`) when present.
- **`has_third_party_form(form_action_domains, registered_domain="", page_url="")`:** Compares PSL `extract_registered_domain(domain)` against `page_reg`; returns `True` on mismatch (or if `page_reg` is empty and `form_action_domains` is non-empty).
- **`extract_content_indicators(signals, registered_domain="", page_url="")`:** Emits Contract `I3` IDs:
  - `has_password_field` if `norm["has_password_field"]`
  - `form_third_party` if `has_third_party_form(...)`
  - `hidden_iframe_or_trick` if `hidden_iframes > 0` or `has_hidden_iframe` or `meta_refresh` or `right_click_blocked`
  - `offdomain_links_gt_50pct` if `offdomain_link_ratio > 0.50` (strictly greater than `0.50`)
- **`_SignalHTMLParser(HTMLParser)` & `extract_signals_from_html(html, page_url="")`:** Stdlib HTML parser for safe offline extraction (tracks `input[type=password]`/`autocomplete`, third-party `form[action]`, `<title>`, hidden `<iframe>` via `hidden` / `display:none|visibility:hidden|opacity:0` / `width|height <= 2`, `a[href]` off-domain ratio, and `meta[http-equiv=refresh]`).

#### `backend/phishcore/features/whois_age.py`
- **Constants:** `RDAP_BASE_URL = "https://rdap.org/domain/"`, `DEFAULT_TIMEOUT_SECONDS = 3.0`.
- **Date & Age Helpers:** `_parse_datetime(value)` (handles lists by taking `min`, ISO-8601 strings with `Z`, and 4 fallback `strptime` formats into UTC-aware `datetime`), `_age_days_from_dt(created_dt)` (`max(0, delta.days)`).
- **Indicator Mapping (`_indicators_for_age`):**
  - `whois_status in ("unknown", "redacted")` or `domain_age_days is None` -> `(["whois_unavailable_or_redacted"], True)`
  - `domain_age_days < 30` -> `(["domain_age_lt_30d"], False)`
  - `domain_age_days <= 180` -> `(["domain_age_30_180d"], False)`
  - `> 180` -> `([], False)`
- **Lookup Functions:**
  - `_query_rdap(registered_domain, timeout)`: Uses `httpx.Client(timeout=timeout, follow_redirects=False)` up to `4` hops, running `validate_public_url(..., resolve_dns=True)` before each request/redirect. Looks for `events` with `eventAction` in `("registration", "creation", "registered")`; detects `"redact"`/`"privacy"` in `remarks` as `"redacted"`.
  - `_query_whois(registered_domain, timeout)`: Runs `whois.whois(registered_domain)` in a single-worker `ThreadPoolExecutor` with `future.result(timeout=timeout)` and `shutdown(wait=False, cancel_futures=True)`. Extracts `creation_date` or checks `record.text` for `"redact"`/`"privacy"`.
- **`check_domain_age(registered_domain, *, offline=False, offline_facts=None, cache=None, timeout=3.0)`:**
  - `offline=True`: Reads `offline_facts` (`domain_age_days`, `whois_status`) with zero network calls.
  - Empty or IP domain: Returns `unknown=True`, `["whois_unavailable_or_redacted"]`, `source="none"`.
  - Checks `active_cache.get("whois", domain)`.
  - Enforces `validate_public_host(domain, resolve_dns=True)` before any network lookup.
  - Splits timeout: `rdap_timeout = max(0.5, timeout * 0.6)` (`1.8s` default), `whois_timeout = max(0.5, timeout * 0.4)` (`1.2s` default).
  - Tries `_query_rdap`, falls back to `_query_whois` if `status != "ok"`.
  - **Fail-honest caching:** Persists to SQLite cache ONLY when `status == "ok" and age_days is not None`.

#### `backend/phishcore/features/tls_check.py`
- **Constants:** `DEFAULT_TIMEOUT_SECONDS = 3.0`.
- **Certificate Parsing & Mapping:**
  - `_parse_cert_not_before(cert)`: Parses OpenSSL `notBefore` (`"%b %d %H:%M:%S %Y %Z"` or `"%b  %d %H:%M:%S %Y %Z"`) into UTC age in days (`>= 0`).
  - `_indicators_for_tls(scheme, tls_valid, tls_age_days, tls_status)`:
    - `status == "unknown"` -> `([], True)`
    - `scheme == "http" and status == "missing"` -> `([], False)` (already scored by `http_no_https`; not marked unknown)
    - `status in ("invalid", "missing") or tls_valid is False` -> `(["tls_invalid_or_mismatch"], False)`
    - `status == "ok" and tls_valid is True` -> `(["tls_cert_lt_14d"], False)` if `tls_age_days is not None and tls_age_days < 14`, else `([], False)`.
- **Live TLS Probe (`_fetch_live_tls(host, resolved_ips, timeout)`):**
  - Creates `ssl.create_default_context()` with `check_hostname = True` and `verify_mode = ssl.CERT_REQUIRED`.
  - Connects TCP socket directly to `resolved_ips[0]` (preventing DNS rebinding TOCTOU) on port `443` with `timeout`, wraps with `server_hostname=host` for SNI + hostname verification.
  - Catches `ssl.SSLCertVerificationError` / `ssl.SSLError` -> `(False, None, "invalid")`; catches `TimeoutError` / `socket.timeout` / `OSError` -> `(None, None, "unknown")`.
- **`check_tls(host, scheme="https", *, registered_domain="", offline=False, offline_facts=None, cache=None, timeout=3.0)`:**
  - `offline=True`: Evaluates `offline_facts` (`tls_valid`, `tls_age_days`, `tls_status`) with zero network calls.
  - Non-`https` scheme in live mode: Returns `tls_status="missing"`, `unknown=False`, `indicators=[]`.
  - Checks `active_cache.get("tls", cache_key)` keyed by `registered_domain or host`.
  - Runs `resolved_ips = validate_public_host(clean_host, resolve_dns=True)` before connecting. Unresolvable non-IP hostnames return `unknown=True`, `source="none"`.
  - Persists to SQLite cache ONLY when `status in ("ok", "invalid")` (never caches `"unknown"`).

#### `backend/phishcore/features/brand.py`
- **Constants & Caching:**
  - `DEFAULT_BRANDS_PATH = data/brands.json`, `_EXTRACTOR = tldextract.TLDExtract(suffix_list_urls=())`.
  - `_HOMOGLYPH_CHAR_MAP`: Maps leetspeak/symbols (`0->o`, `1->l`, `3->e`, `4->a`, `5->s`, `7->t`, `@->a`, `$->s`, `¡->i`) and Cyrillic confusables (`і->i`, `а->a`, `е->e`, `о->o`, `р->p`, `с->c`, `х->x`, `у->y`).
  - `_load_brands_cached` (`@lru_cache(maxsize=4)`), `load_brands()`.
- **Normalization & Distance Algorithms:**
  - `_normalize_skeleton(text)`: Lowercases, applies `_HOMOGLYPH_CHAR_MAP`, replaces `"rn"` -> `"m"` and `"vv"` -> `"w"`.
  - `_damerau_levenshtein(a, b)`: Optimal string alignment (restricted Damerau-Levenshtein) DP matrix handling insertion, deletion, substitution, and adjacent transposition.
  - `_decode_idna_host(host)`: Decodes `xn--` labels via `idna.decode(label)` so Punycode Cyrillic domains like `xn--ypal-43d9g.com` (`раypal.com`) normalize cleanly through `_HOMOGLYPH_CHAR_MAP`.
- **Official Domain Guard & Matching:**
  - `_is_official_domain(registered_domain, brand)`: Checks exact match, subdomain match (`endswith("." + dom_l)`), and PSL registered domain match for entries containing subdomains (e.g., `accounts.google.com`).
  - `_match_token_or_phrase(text, tokens, brand, *, allow_fuzzy=True)`:
    1. **Explicit `lookalike_patterns`:** Exact token match, or substring match if `len(pattern) >= 5`.
    2. **Exact `keywords`:** Multi-word/hyphenated keywords use word-boundary regex `(?<![a-z0-9]){kw}(?![a-z0-9])` plus collapsed form (`len >= 5`); single-word keywords match exact tokens or substrings when `len(kw) >= 5` (preventing `"ups"` from matching `"setup"` or `"meta"` from matching `"metadata"`).
    3. **Fuzzy skeleton & edit distance:** Runs only on `canonical_targets` with `len >= 5` and single-word `tokens` with `len >= 4`. Matches `_normalize_skeleton` equality (`homoglyph_skeleton`), `i`/`l` visual equivalence (`homoglyph_il`), or `_damerau_levenshtein(tok_skel, target_skel) <= max_dist` where `max_dist = 1 if len(target) <= 6 else 2`.
- **Entrypoints:**
  - `check_url_brand(url, registered_domain=None, brands=None)`: Inspects `f"{subdomain} {reg_label} {decoded_surface} {path_and_query}"` (tokenized via `re.findall(r"[^\W_]+", ...)`). Triggers `brand_in_subdomain_or_path`.
  - `check_content_brand(registered_domain, signals=None, brands=None)`: Cross-checks `signals["brand_hits"]` against `brands.json` (plus a fallback for unlisted synthetic hits with `len >= 3` not matching `reg_sld`/`reg_domain`) and runs `_match_token_or_phrase` on `signals["title"]`. Triggers `brand_mismatch_content`.
  - `check_brand(url, signals=None, registered_domain=None, brands=None)`: Combines both checks into `{indicators, brand_in_subdomain_or_path, brand_mismatch_content, matched_brands, lookalike_matches}`.

#### `backend/phishcore/scoring/rules.py`
- **Loaders:** `load_indicators()`, `load_weights()`, `load_allowlist()` (all `@lru_cache(maxsize=4)`), `is_allowlisted(registered_domain, allowlist=None)`, `determine_level(score, thresholds=None)`.
- **`score_indicators(triggered_indicators, registered_domain="", use_allowlist=True, *, weights=None, indicators=None, allowlist=None)`:**
  1. Deduplicates `triggered_indicators` into `triggered_set`, filtering to keys present in `weights.json["indicators"]`.
  2. Sums `int(ind_weights[ind_id])` and builds `reasons` from `indicators.json`.
  3. Checks `combo_bonus_applied`: `"has_password_field" in triggered_set and ("domain_age_lt_30d" in triggered_set or "brand_mismatch_content" in triggered_set)`. Adds `+15` (`combo_bonus`) and appends `{"id": "combo_bonus", "points": 15, "text": COMBO_BONUS_TEXT}` to `reasons`.
  4. Checks allowlist cap: If `use_allowlist` is `True` AND `"form_third_party" not in triggered_set` AND `is_allowlisted(registered_domain)`, sets `allowlist_applied = True` and caps `score = min(score, 10)` if `score > 10`.
  5. Hard-caps `score = max(0, min(score, 100))`.
  6. Maps `level = determine_level(score, thresholds)` (`<30` `"low"`, `30..59` `"suspicious"`, `>=60` `"likely_phishing"`).
  7. Sorts `reasons` descending by `points` (tie-breaking by `id` ascending).

---

## 3. Frozen Contracts (`I1`–`I6`) & JS/Python Parity

| Contract | File & Freeze Gate | Producer -> Consumer | Code Enforcement & Verification |
| --- | --- | --- | --- |
| **I1** | `docs/interfaces/I1_analyze_api.json` (M1) | `backend/app.py` -> `extension/background.js` / `popup.js` | `POST /api/v1/analyze` validates `{url, content}` and returns `{score, level, reasons, unknown, model_proba, took_ms}`; `GET /health` -> `{"status": "ok"}`; `GET /dashboard` serves HTML. Verified by `tests/test_api_security.py`. |
| **I2** | `docs/interfaces/I2_content_signals.json` (M1) | `extension/content.js` -> `backend/phishcore/features/content.py` | 6 fields: `has_password_field` (bool), `form_action_domains` (list[str]), `title` (str), `brand_hits` (list[str]), `hidden_iframes` (int >= 0), `offdomain_link_ratio` (float in `[0.0, 1.0]`). Normalized defensively by `normalize_signals()`. Verified by `tests/test_content.py` (13 tests). |
| **I3** | `docs/interfaces/I3_indicators_weights.md` (IDs M1; weights M3) | `scoring/indicators.json`, `scoring/weights.json`, `scoring/rules.py` | 19 frozen IDs across 5 groups, weights, `+15` combo bonus, `<=10` allowlist cap with `form_third_party` bypass, `100` max cap, `0-29`/`30-59`/`60-100` levels. Verified by `tests/test_scoring.py`. |
| **I4** | `docs/interfaces/I4_phishcore_api.md` (M1; offline M3) | `backend/phishcore/__init__.py` -> `app.py` & `eval/run_eval.py` | `analyze(url, signals=None, options=None)` serves as sole scoring authority for live API and offline eval (`offline=True`, `offline_facts`, `use_allowlist`, `use_ml`). Verified by `tests/test_whois_tls.py` & `tests/test_scoring.py`. |
| **I5** | `docs/interfaces/I5_dataset_record.json` (M1; split M2) | `eval/collect.py` & `eval/snapshot.py` -> `eval/run_eval.py` & `eval/ml.py` | JSONL schema `{url, registered_domain, label, source, collected_at, split, reachable, signals, offline_facts}` with URL deduplication and domain-grouped 70/30 split (`domain_overlap == 0`). Verified by `tests/test_scoring.py`. |
| **I6** | `docs/interfaces/I6_testvectors_spec.md` (M2) | `testvectors/url_features.json` (46 vectors) | Shared 12-field parity schema verified simultaneously against `backend/phishcore/features/url.py` (`tests/test_url.py`) and `extension/lib/urlFeatures.js` (`tests/test_url_js.mjs`). |

### 3.1 JS / Python URL Parity (`I6`) & Implementation Notes

Both `backend/phishcore/features/url.py` (`extract_url_features`) and `extension/lib/urlFeatures.js` (`extractUrlFeatures`) assert exact equality across all **46 vectors** in `testvectors/url_features.json` on 12 fields:
`scheme`, `host`, `registered_domain`, `is_ip`, `has_at_symbol`, `has_punycode_or_mixed_script`, `subdomain_depth`, `deep_subdomains_gt3`, `suspicious_keywords`, `url_length_gt75`, `suspicious_tld`, `http_no_https`.

Parity mechanisms observed in code:
- **Raw authority inspection before parser normalization:** Both implementations slice `rawAuthority` between `://` and `[/?#]` *before* calling `urlsplit` / `new URL()`, preserving userinfo `@` detection (`has_at_symbol`) and raw Unicode mixed-script inspection (`has_punycode_or_mixed_script`) prior to IDNA Punycode conversion.
- **PSL vs. suffix-set parity:** Python uses offline `tldextract` (bundled PSL) with a 2-label fallback for unlisted TLDs (`.test`, `.example`); JS uses a 124-entry `MULTI_PART_PUBLIC_SUFFIXES` set covering all multi-part PSL suffixes in the test vectors (`.co.uk`, `.org.uk`, `.ac.uk`, `.com.au`, `.gouv.fr`, etc.).
- **Keyword tokenization:** Both lowercase `host + " " + path_query` and split on `[^a-z0-9]+`, testing exact token membership against the identical 22-word `SUSPICIOUS_KEYWORDS` set (avoiding substring false positives such as `"author"` matching `"auth"`).
- **Content/Snapshot parity nuance observed:** `extension/content.js` defines 39 `BRAND_PATTERNS` (including `outlook`, `office365`, `gmail`, `icloud`, `societegenerale`, `usps`, `discord`) and `MULTI_PART_SUFFIXES` (48 entries), whereas `backend/phishcore/features/brand.py` and `eval/snapshot.py` load the 30 canonical brands from `data/brands.json` (where several of those aliases such as `outlook`, `gmail`, `icloud` live inside `keywords` of `microsoft`, `google`, `apple`). `content.js` also excludes `tel:` and `data:` in `form[action]` resolution, while `content.py`'s `_SignalHTMLParser` excludes `#, javascript:, mailto:, data:` on forms and `#, javascript:, mailto:, tel:, data:` on anchors, and `snapshot.py` checks `has_password_field` via `input[type="password"]` whereas `content.js` and `content.py` also check `autocomplete="current-password" | "new-password"`.

---

## 4. Scoring Engine & Data Dissection

### 4.1 Complete Catalogue of All 19 Contract `I3` Indicators

All IDs, groups, labels, and user-facing `text` templates come from `backend/phishcore/scoring/indicators.json`; all integer point weights come from `backend/phishcore/scoring/weights.json`.

| # | Group | Indicator ID | Weight | Exact Trigger Condition in Code | Plain-English `text` (`indicators.json`) |
| ---: | --- | --- | ---: | --- | --- |
| 1 | `url` | `ip_host` | 25 | Host is valid IPv4 or IPv6 literal (`url.py:_is_ip_literal`) | The website address uses a raw IP number instead of a normal domain name. |
| 2 | `url` | `punycode_mixed_script` | 20 | Any label starts with `xn--` or mixes `>1` Unicode scripts (`url.py`) | The domain contains encoded or look-alike characters that can imitate another site. |
| 3 | `url` | `brand_in_subdomain_or_path` | 20 | Brand keyword, lookalike, homoglyph, or DL match in URL outside `official_domains` (`brand.py:check_url_brand`) | The address mentions or imitates a known brand outside its official registered domain. |
| 4 | `url` | `at_symbol_in_url` | 10 | `"@"` present in raw authority before first `/`, `?`, or `#` (`url.py`) | The address uses an '@' symbol, which can hide the true destination host. |
| 5 | `url` | `deep_subdomains_gt3` | 8 | `subdomain_depth > 3` (`url.py`) | The address uses an unusually deep chain of subdomains. |
| 6 | `url` | `suspicious_keywords` | 5 | Any `[^a-z0-9]+` token of `host + path_query` in `SUSPICIOUS_KEYWORDS` (22 words) | The address includes common phishing keywords like login, verify, or update. |
| 7 | `url` | `url_length_gt75` | 5 | `len(raw_url.strip()) > 75` | The address is unusually long, which is a weak warning sign. |
| 8 | `url` | `suspicious_tld` | 5 | Non-IP `suffix` or last label in `SUSPICIOUS_TLDS` (27 TLDs) | The domain ending appears on the project's high-abuse TLD list. |
| 9 | `transport` | `http_no_https` | 10 | `scheme == "http"` | The connection is not encrypted with HTTPS. |
| 10 | `domain` | `domain_age_lt_30d` | 25 | `whois_status == "ok"` and `domain_age_days < 30` (`whois_age.py`) | This domain was registered very recently (under 30 days ago). |
| 11 | `domain` | `domain_age_30_180d` | 10 | `whois_status == "ok"` and `30 <= domain_age_days <= 180` (`whois_age.py`) | This domain is relatively new (30 to 180 days old). |
| 12 | `domain` | `whois_unavailable_or_redacted` | 5 | `whois_status in ("unknown", "redacted")` or `domain_age_days is None`; also adds `"whois"` to `unknown[]` | Domain registration age could not be verified (weak clue, marked unknown). |
| 13 | `certificate` | `tls_invalid_or_mismatch` | 15 | `tls_status in ("invalid", "missing")` (on HTTPS) or `tls_valid is False` (when not plain HTTP missing) (`tls_check.py`) | The HTTPS certificate check failed or did not match this domain. |
| 14 | `certificate` | `tls_cert_lt_14d` | 5 | `tls_status == "ok"`, `tls_valid is True`, and `tls_age_days < 14` (`tls_check.py`) | The security certificate was issued very recently (under 14 days ago). |
| 15 | `content` | `has_password_field` | 10 | `I2.has_password_field` is `True` (`content.py`) | The page asks for a password (normal on real logins, risky when combined with other clues). |
| 16 | `content` | `form_third_party` | 25 | Any host in `I2.form_action_domains` has a different PSL `registered_domain` (`content.py:has_third_party_form`) | A form submits your entered data to a different website domain. |
| 17 | `content` | `brand_mismatch_content` | 25 | `I2.brand_hits` or `I2.title` matches a brand outside `official_domains` (`brand.py:check_content_brand`) | The page content imitates a known brand while hosted on an unrelated domain. |
| 18 | `content` | `hidden_iframe_or_trick` | 5 | `hidden_iframes > 0` or `has_hidden_iframe` or `meta_refresh` or `right_click_blocked` (`content.py`) | The page contains hidden frames or structural tricks worth inspecting. |
| 19 | `content` | `offdomain_links_gt_50pct` | 5 | `I2.offdomain_link_ratio > 0.50` (`content.py`) | Most links on this page lead away to external domains. |

### 4.2 Scoring Math, Thresholds, Combo Bonus, Allowlist Cap & Fail-Honest `unknown`

Implemented deterministically in `backend/phishcore/scoring/rules.py:score_indicators()`:

1. **Deduplicate & Sum:** Each unique valid indicator ID is counted once (`triggered_set`).
2. **Combo Bonus (`+15`):**
   ```python
   combo_bonus_applied = (
       "has_password_field" in triggered_set
       and ("domain_age_lt_30d" in triggered_set or "brand_mismatch_content" in triggered_set)
   )
   ```
   When `True`, adds `+15` and appends `id="combo_bonus"`, `points=15`, `text="Page asks for a password on a very new domain or while imitating another brand."`.
3. **Popular Allowlist Cap (`<= 10`) & Bypass:**
   - Condition: `use_allowlist and ("form_third_party" not in triggered_set) and is_allowlisted(registered_domain)`.
   - Effect: Sets `allowlist_applied = True`; if `score > 10`, clamps `score = 10`.
   - **Critical Bypass:** If `form_third_party` fired (e.g., an allowlisted domain compromised or abused to exfiltrate credentials to an external domain), `allowlist_applied` stays `False` and the cap does **not** apply.
   - Note: Even when `score` is capped at `<= 10`, `reasons[]` retains all individual triggered indicators and points for auditability.
4. **Hard Cap (`100`):** `score = max(0, min(score, 100))`.
5. **Risk Levels (`determine_level()`):**
   - `0–29` -> `"low"`
   - `30–59` -> `"suspicious"`
   - `60–100` -> `"likely_phishing"`
6. **Reason Ordering:** Sorted descending by `points`, tie-broken ascending by `id`.
7. **Fail-Honest `unknown` Semantics:**
   - `whois_age.py` returns `unknown=True` + `whois_unavailable_or_redacted` (`+5`) whenever RDAP/WHOIS fails, times out, is redacted, or `offline_facts` has `domain_age_days=None`/`whois_status in ("unknown", "redacted")`.
   - `tls_check.py` returns `unknown=True` (no TLS points, `"tls"` added to `unknown[]`) on HTTPS connection timeout, DNS `NXDOMAIN`, or `tls_status == "unknown"`. Plain `http://` pages do **not** add `"tls"` to `unknown[]` because `http_no_https` (`+10`) already accounts for lack of encryption.
   - Neither `whois_age.py` nor `tls_check.py` caches `"unknown"` or `"redacted"` results in SQLite.

### 4.3 Curated Reference Datasets (`data/`)

- **`data/brands.json`:** **30** curated brands (`examplebank`, `paypal`, `google`, `microsoft`, `apple`, `amazon`, `chase`, `bankofamerica`, `wellsfargo`, `citibank`, `hsbc`, `barclays`, `bnpparibas`, `creditagricole`, `stripe`, `coinbase`, `binance`, `meta`, `netflix`, `adobe`, `docusign`, `dropbox`, `linkedin`, `github`, `steam`, `dhl`, `fedex`, `laposte`, `okta`, `zoom`), each defining `name`, `official_domains`, `keywords`, and `lookalike_patterns`.
- **`data/allowlist.txt`:** **111** unique registered domains across 7 categories (`examplebank.com`, search/cloud platforms, developer/OSS infrastructure, reference/news, social/media, payments/banking, identity/shipping/commerce, and universities/education).

---

## 5. Security & Privacy Threat Model

| Control / Threat | Implementation Location | Exact Mechanism |
| --- | --- | --- |
| **SSRF — Scheme & Syntax** | `url.py:validate_public_url()` | Rejects non-strings, empty strings, any whitespace in URL, schemes other than `http`/`https`, missing `netloc`, and ports outside `1..65535` (`400 invalid_url`). |
| **SSRF — Hostname & IP Blocking** | `url.py:validate_public_host()`, `_is_unsafe_ip()` | Blocks `_BLOCKED_HOSTNAMES` (`localhost`, `localhost.localdomain`, `ip6-localhost`, `ip6-loopback`) and `_BLOCKED_SUFFIXES` (`.localhost`, `.local`, `.internal`, `.arpa`). For IPv4/IPv6 (including IPv4-mapped IPv6 `::ffff:127.0.0.1`), unwraps `ipv4_mapped` and rejects `is_private`, `is_loopback`, `is_link_local` (e.g., `169.254.169.254`), `is_multicast`, `is_reserved`, `is_unspecified`, or `not is_global` (`400 ssrf_blocked`). |
| **SSRF — DNS Rebinding & TOCTOU** | `app.py`, `url.py`, `whois_age.py`, `tls_check.py` | `app.py` calls `validate_public_url(resolve_dns=True)` before `phishcore.analyze()`. `whois_age.py` re-validates `domain` via `validate_public_host` and validates up to `4` RDAP redirects (`follow_redirects=False` + `validate_public_url` per hop). `tls_check.py` calls `validate_public_host` and opens the TCP socket directly to `resolved_ips[0]` while passing `server_hostname=host` for SNI/cert verification. |
| **CORS Origin Restriction** | `backend/app.py` | `ALLOWED_ORIGINS` regexes allow only `^chrome-extension://.*$`, `^moz-extension://.*$`, and `^http://127\.0\.0\.1:5000$`. Untrusted web origins receive no `Access-Control-Allow-Origin` header. |
| **Payload Size Cap (DoS)** | `backend/app.py` | `MAX_BODY_BYTES = 64 * 1024` (`65,536` bytes) via Flask `MAX_CONTENT_LENGTH` and explicit check, returning JSON `413 payload_too_large`. |
| **Rate Limiting (DoS)** | `backend/app.py:_check_rate_limit()` | Thread-safe sliding window per `request.remote_addr`: `120` requests per `60.0s`, returning `429 rate_limit_exceeded` with `Retry-After` header. |
| **No Credential / History Capture** | `content.js`, `content.py`, `snapshot.py`, `app.py` | `content.js` only reads `input.getAttribute("type")` and `autocomplete`; never reads `input.value`, form inputs, cookies, or keystrokes. `title` is bounded (`300` chars in JS, `200` in `snapshot.py`, `500` in `content.py`); `body.innerText` is sliced to `3000` chars (`4000` in `snapshot.py`) solely for brand keyword scanning and never transmitted. `_SCAN_HISTORY` keeps only `url[:200]` in memory (maxlen `100`). |
| **XSS & Path Traversal Defense** | `popup.js`, `dashboard.html`, `app.py` | `popup.js` builds all DOM nodes via `document.createElement` + `.textContent` (zero `innerHTML` interpolation). `dashboard.html` passes all dynamic strings through `escapeHtml()` and chart names through `encodeURIComponent()`. `/api/v1/eval-asset/<path:filename>` rejects `/`, `\`, and non-`.png` filenames with `400 invalid_asset`. |

---

## 6. Evaluation & ML Pipeline (`eval/`)

### 6.1 `eval/collect.py` — Collection, Deduplication & Leakage-Free Split
- **`extract_registered_domain(url)` & `normalize_url(url)`:** Lowercases scheme/netloc, strips trailing `/` on non-root paths, drops `#fragment`, and resolves `registered_domain` via offline `tldextract`.
- **`make_record(...)`:** Produces Contract `I5` dicts (`url`, `registered_domain`, `label`, `source`, `collected_at`, `split`, `reachable`, `signals`, `offline_facts`).
- **`deduplicate_records(records)`:** Deduplicates using `normalize_url()` **before** splitting.
- **`domain_grouped_split(records, dev_ratio=0.7, seed=42)`:** Groups records by `registered_domain`, stratifies domains into positive vs. negative majority-label buckets, shuffles deterministically with `random.Random(seed)`, partitions each bucket at `round(len(doms) * 0.7)`, assigns `"dev"` / `"heldout"`, and asserts `not (dev_set & hold_set)` to guarantee zero domain leakage.
- **`build_sample_dataset(seed=42)`:** Produces 24 deterministic RFC 2606 / TEST-NET records (12 phishing `label=1` including 1 unreachable record `dead-phish-example.tk`; 12 legitimate `label=0` including deep URLs and real login pages).
- **CLI (`main`):** Supports `--sample`, `--fetch` (live OpenPhish feed), `--phish-file`, `--legit-file`, `--out-dir`, `--dev-ratio`, `--seed`. Writes `dev.jsonl`, `heldout_test.jsonl`, `all.jsonl`, and `split_summary.json`.

### 6.2 `eval/snapshot.py` — Offline Signal Extraction & Unreachable Accounting
- **`extract_signals_from_html(html, page_url)`:** Uses BeautifulSoup (`html.parser`) to extract all 6 Contract `I2` fields (`has_password_field` via `type="password"`, `form_action_domains` via third-party registered domains, `title[:200]`, `brand_hits` matching `len(kw) >= 4` from `load_brands()`, `hidden_iframes`, `offdomain_link_ratio`), never reading `input` values.
- **`snapshot_records(...)`:** Reads HTML from `html_map` or `html_dir/<idx>.html` (or isolated `--live` fetch guarded by `_is_safe_public_url`). Preserves unreachable URLs with `reachable=False` and `signals=None`, reporting `total`, `reachable_count`, `unreachable_count`, and `unreachable_rate` in `<out>.summary.json`.

### 6.3 `eval/run_eval.py` — Offline Evaluator (Allowlist ON vs OFF)
- **`evaluate_pass(records, *, use_allowlist, use_ml=False, threshold=30)`:** Calls `phishcore.analyze(rec["url"], signals=rec.get("signals"), options={"offline": True, "offline_facts": rec.get("offline_facts"), "use_allowlist": use_allowlist, "use_ml": use_ml})`.
- **Metrics (`compute_classification_metrics`, `compute_roc_auc`):**
  - Primary cutoff `threshold=30` (`suspicious` or higher) + secondary reporting at `threshold=60` (`likely_phishing`).
  - Confusion matrix (`tp`, `fn`, `fp`, `tn`), `recall`, `fpr`, `precision`, `f1`, `accuracy`, exact trapezoidal `roc_auc`, `roc_curve` (`fpr`, `tpr`), `latency_ms` (`median`, `p95`), `unknown_counts` (`whois`, `tls`), and `error_analysis` (up to 25 `false_positives` and 25 `false_negatives`).
- **Artifacts:** Saves `metrics.json`, `roc_curve.png` (Allowlist ON vs OFF ROC curves), and `confusion_matrix.png` (side-by-side confusion matrices) to `eval/results/`.

### 6.4 `eval/ml.py` — Optional Dev-Only Logistic Regression Baseline
- **16-Feature Vector (`FEATURE_NAMES` via `extract_feature_vector(record)`):**
  1. `url_length`: `min(len(url), 250) / 100.0`
  2. `is_http`: `1.0` if `scheme == "http"`
  3. `has_at_symbol`: `1.0` if `"@" in authority`
  4. `has_punycode`: `1.0` if `"xn--" in host`
  5. `subdomain_depth`: float count of subdomain labels left of `registered_domain`
  6. `has_password_field`: `1.0` / `0.0`
  7. `form_third_party_count`: `float(len(form_action_domains))`
  8. `hidden_iframes`: `float(int(hidden_iframes))`
  9. `offdomain_link_ratio`: `float`
  10. `brand_in_url`: `1.0` if `check_brand(...)["brand_in_subdomain_or_path"]`
  11. `brand_mismatch_content`: `1.0` if `check_brand(...)["brand_mismatch_content"]`
  12. `domain_age_lt_30d`: `1.0` if `age_days < 30`
  13. `domain_age_30_180d`: `1.0` if `30 <= age_days <= 180`
  14. `whois_unknown`: `1.0` if `age_days is None or whois_status in ("unknown", "redacted")`
  15. `tls_invalid`: `1.0` if `tls_valid is False or tls_status in ("invalid", "missing")`
  16. `tls_age_lt_14d`: `1.0` if `tls_age_days < 14`
- **Training & CV (`fit_logistic_model`, `train_and_cv`):**
  - Strictly filters `dev_records = [r for r in records if r.get("split", "dev") == "dev"]` (`allow_all_splits=False` by default) to prevent held-out leakage.
  - Standardizes features (`(X - mean) / std`, guarding `std < 1e-6 -> 1.0`).
  - Uses `sklearn.linear_model.LogisticRegression` if installed, otherwise falls back deterministically to L2-regularized `numpy` gradient descent (`l2_reg=0.5`, `lr=0.2`, `n_iter=500`).
  - Runs modulo `k_folds=5` out-of-fold CV on `dev`, evaluates at probability threshold `0.5` (`threshold=50` on `round(p * 100)`), saves `ml_model.json` and `ml_cv_metrics.json`.
  - When `options["use_ml"] = True` in `phishcore.analyze()`, `predict_proba()` populates `model_proba` in `[0.0, 1.0]` without ever altering `score` or `level`.

---

## 7. Verification & Extension Deployment Results

All verification numbers below were directly observed in the final integrated verifier pass (`#18`) and test suites (`tests/`).

### 7.1 Automated Test Suites (`147` Total Passing Checks)

| Suite / Command | File | Scope Covered | Result |
| --- | --- | --- | --- |
| `.venv\Scripts\python.exe -m pytest -v` | `tests/test_url.py` | 46 Contract `I6` vectors + vector count (`>=40`) + indicator mapping | **48 passed** |
| `.venv\Scripts\python.exe -m pytest -v` | `tests/test_content.py` | Contract `I2` normalization, 4 content indicators, `0.50` boundary, HTML extraction | **13 passed** |
| `.venv\Scripts\python.exe -m pytest -v` | `tests/test_whois_tls.py` | `DomainCache` TTL/concurrency, RDAP->WHOIS fallback, TLS cert checks, SSRF before network, `offline=True`, allowlist bypass | **7 passed** |
| `.venv\Scripts\python.exe -m pytest -v` | `tests/test_scoring.py` | 19 indicators/weights, 30 brands, 111 allowlist domains, `0-29`/`30-59`/`60-100` math, `+15` combo bonus, `<=10` cap + bypass, `100` cap, brand/homoglyph/DL checks, offline `eval/` pipeline, `I4` shape | **9 passed** |
| `.venv\Scripts\python.exe -m pytest -v` | `tests/test_api_security.py` | `/health`, `/dashboard`, `/api/v1/dashboard-data`, `/api/v1/analyze` `I1`, 17 syntactic SSRF blocks, DNS rebinding SSRF block, `400` bad JSON/missing `content`, `413` >64 KB, `429` rate limit, CORS allow/block | **23 passed** |
| **Total `pytest`** | `tests/*.py` | Full Python unit, security, contract, and pipeline suite | **100 passed in 4.25s** |
| `node --test tests/test_url_js.mjs` | `tests/test_url_js.mjs` | Dataset non-empty + 46 Contract `I6` vectors against `extension/lib/urlFeatures.js` | **47 passed, 0 failed** |

### 7.2 Offline `eval/` Benchmark Results (`#18`, Integrated `phishcore.analyze()`)

- **`eval/collect.py --sample`:** `24` records (`16 dev`, `8 heldout`), `domain_overlap = 0`.
- **`eval/snapshot.py`:** `23` reachable, `1` unreachable (`unreachable_rate = 0.0417`).
- **`eval/run_eval.py --split all`:**
  - **Allowlist ON:** `TP = 11`, `FN = 1`, `FP = 1`, `TN = 11`, `recall = 0.9167`, `fpr = 0.0833`, `f1 = 0.9167`, `roc_auc = 0.9861`, median latency `5.0 ms`.
  - **Allowlist OFF:** `roc_auc = 0.9757`, median latency `4.0 ms`.
  - **Artifacts generated:** `metrics.json`, `roc_curve.png`, `confusion_matrix.png`.
- **`eval/ml.py`:** `backend = "numpy"`, 5-fold `dev` CV: `f1 = 0.9333`, `roc_auc = 0.9844`.

### 7.3 Live Flask Server & Brave MV3 Extension Deployment (`#18`)

- **Live Flask Endpoints (`127.0.0.1:5000`):**
  - `GET /health` -> `200 {"status": "ok"}`.
  - `GET /dashboard` -> `200` (`21,828 B`).
  - `GET /api/v1/dashboard-data` -> `200`.
  - `POST /api/v1/analyze` -> `200` on safe (`score=10, level="low"`, CORS `chrome-extension://*` allowed) and phishing (`score=100, level="likely_phishing"`); `400` on SSRF (`127.0.0.1`, `169.254.169.254`, `file:///`, `localhost`), malformed JSON, and missing `content`; `413` on `>64 KB` payload; arbitrary `Origin: https://evil.example` rejected without CORS header.
- **Unpacked MV3 Extension (`extension/` in Brave `--load-extension` + CDP vs live `:5000`):**
  - Service worker `background.js` loaded with `0` exceptions and `0` console errors.
  - **Safe page (`safe-portal.example:8765/safe`):** `content.js` extracted `has_password_field=false`, `form_action_domains=[]`, `brand_hits=[]`, `hidden_iframes=0`, `offdomain_link_ratio=0`; backend returned `score=15, level="low", unknown=["whois"]`; toolbar badge rendered `"?"`.
  - **Phishing page (`paypal-verify-login.tk:8765/phish`):** `content.js` extracted `has_password_field=true`, `form_action_domains=["collector.evil.test"]`, `brand_hits=["paypal"]`, `hidden_iframes=1`, `offdomain_link_ratio=0.75`; backend returned `score=100, level="likely_phishing"`; toolbar badge rendered `"!!"`.
  - **Live Popup (`chrome.action.openPopup()` -> `popup/popup.html`):** Rendered `Likely Phishing` (`✕`), `100/100`, Top 3 plain-English reasons, visible `unknown` banner, working Details drawer, and all 5 Replay Demo modes (`low`, `suspicious`, `likely_phishing`, `unknown`, `offline`) with `0` JS exceptions; `/api/v1/dashboard-data` recorded `total_scans=4`.
