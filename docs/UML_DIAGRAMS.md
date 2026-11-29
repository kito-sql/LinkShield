# LinkShield — UML Diagrams

> **Basis:** Generated directly from the implemented codebase in `extension/`, `backend/`, `data/`, and `eval/`. Every class, module, method, route, state, and contract reference matches the verified source files.

---

## 1. UML Class & Module Diagram

```mermaid
classDiagram
    direction TB

    class ValueError {
        <<stdlib>>
    }
    class HTMLParser {
        <<stdlib>>
    }

    class FlaskApp {
        <<module backend/app.py>>
        +int MAX_BODY_BYTES = 65536
        +int DEFAULT_RATE_LIMIT_MAX = 120
        +float DEFAULT_RATE_LIMIT_WINDOW = 60.0
        +list ALLOWED_ORIGINS
        -deque _SCAN_HISTORY
        -dict _RATE_BUCKETS
        +health() JSON
        +dashboard() HTML
        +dashboard_data() JSON
        +eval_asset(filename) PNG
        +analyze() JSON
        +reset_runtime_state() void
        -_check_rate_limit(client_key) tuple
        -_record_scan(url, result, meta) void
        -_load_eval_results() dict
    }

    class PhishCoreOrchestrator {
        <<module backend/phishcore/__init__.py>>
        +analyze(url, signals, options) dict
        +get_last_analysis_meta() dict
        -_compute_optional_model_proba(...) float
    }

    class DomainCache {
        <<class backend/phishcore/cache.py>>
        +Path db_path
        +float ttl_seconds = 86400
        -RLock _lock
        -Connection _conn
        -int _hits
        -int _misses
        +get(namespace, key) dict
        +set(namespace, key, value) void
        +delete(namespace, key) void
        +clear() void
        +stats() dict
        +close() void
        -_init_schema() void
    }

    class UnsafeURLError {
        <<exception features/url.py>>
        +str message
        +str code
        +__init__(message, code)
    }

    class UrlFeatures {
        <<module features/url.py>>
        +set SUSPICIOUS_KEYWORDS
        +set SUSPICIOUS_TLDS
        +extract_url_features(url) dict
        +features_to_indicators(features) list
        +extract_url_indicators(url) list
        +validate_public_host(host, resolve_dns) list
        +validate_public_url(url, resolve_dns) tuple
    }

    class ContentFeatures {
        <<module features/content.py>>
        +int MAX_TITLE_LENGTH = 500
        +float OFFDOMAIN_LINK_THRESHOLD = 0.50
        +normalize_signals(signals) dict
        +has_third_party_form(form_action_domains, registered_domain, page_url) bool
        +extract_content_indicators(signals, registered_domain, page_url) list
        +extract_registered_domain(host_or_url) str
        +extract_signals_from_html(html, page_url) dict
    }

    class _SignalHTMLParser {
        <<class features/content.py>>
        +str page_url
        +bool has_password_field
        +list form_action_domains
        +int hidden_iframes
        +bool meta_refresh
        +handle_starttag(tag, attrs) void
        +handle_endtag(tag) void
        +handle_data(data) void
        -_is_hidden_iframe(attrs) bool
    }

    class BrandDetector {
        <<module features/brand.py>>
        +load_brands(path) list
        +check_url_brand(url, registered_domain, brands) dict
        +check_content_brand(registered_domain, signals, brands) dict
        +check_brand(url, signals, registered_domain, brands) dict
        -_normalize_skeleton(text) str
        -_damerau_levenshtein(a, b) int
    }

    class WhoisAgeChecker {
        <<module features/whois_age.py>>
        +str RDAP_BASE_URL
        +float DEFAULT_TIMEOUT_SECONDS = 3.0
        +check_domain_age(registered_domain, offline, offline_facts, cache, timeout) dict
        -_query_rdap(registered_domain, timeout) tuple
        -_query_whois(registered_domain, timeout) tuple
    }

    class TlsChecker {
        <<module features/tls_check.py>>
        +float DEFAULT_TIMEOUT_SECONDS = 3.0
        +check_tls(host, scheme, registered_domain, offline, offline_facts, cache, timeout) dict
        -_fetch_live_tls(host, resolved_ips, timeout) tuple
    }

    class ScoringRules {
        <<module scoring/rules.py>>
        +load_indicators(path) dict
        +load_weights(path) dict
        +load_allowlist(path) set
        +is_allowlisted(registered_domain, allowlist) bool
        +determine_level(score, thresholds) str
        +score_indicators(triggered_indicators, registered_domain, use_allowlist) dict
    }

    class EvalCollector {
        <<module eval/collect.py>>
        +normalize_url(url) str
        +deduplicate_records(records) list
        +domain_grouped_split(records, dev_ratio, seed) tuple
        +build_sample_dataset(seed) list
        +fetch_public_feeds(openphish_limit, timeout) list
        +run_collect(records, out_dir) dict
    }

    class SnapshotBuilder {
        <<module eval/snapshot.py>>
        +extract_signals_from_html(html, page_url) dict
        +snapshot_records(records) tuple
    }

    class EvalRunner {
        <<module eval/run_eval.py>>
        +compute_roc_auc(y_true, y_scores) float
        +compute_classification_metrics(y_true, scores, threshold) dict
        +evaluate_pass(records) dict
        +run_evaluation(dataset_path) dict
    }

    class MlBaseline {
        <<module eval/ml.py>>
        +extract_feature_vector(record) list
        +fit_logistic_model(X, y) dict
        +predict_proba(record, model) float
        +train_and_cv(records) tuple
        +save_model(model, path) void
        +load_model(path) dict
    }

    class ContentScript {
        <<MV3 extension/content.js>>
        +extractContentSignals() dict
        +detectPasswordField() bool
        +extractFormActionDomains() list
        +extractBrandHits(title) list
        +countHiddenIframes() int
        +computeOffdomainLinkRatio() float
        +sendInitialSignals() void
    }

    class UrlFeaturesJS {
        <<ESM extension/lib/urlFeatures.js>>
        +Set SUSPICIOUS_TLDS
        +Set SUSPICIOUS_KEYWORDS
        +extractUrlFeatures(rawUrl) dict
    }

    class BackgroundSW {
        <<MV3 extension/background.js>>
        +Map tabCache
        +Map inFlightRequests
        +analyzeTab(tabId, url, content, options) dict
        +fetchBackendAnalysis(url, content) dict
        +updateBadge(tabId, status, result) void
        +saveTabState(tabId, state) void
        +loadTabState(tabId) dict
    }

    class PopupUI {
        <<MV3 extension/popup/popup.js>>
        +dict DEMO_FIXTURES
        +dict LEVEL_META
        +renderState(state, options) void
        +loadLiveTabState(options) void
    }

    ValueError <|-- UnsafeURLError
    HTMLParser <|-- _SignalHTMLParser
    ContentFeatures ..> _SignalHTMLParser : uses

    FlaskApp --> PhishCoreOrchestrator : calls analyze()
    FlaskApp --> UrlFeatures : calls validate_public_url()
    FlaskApp --> DomainCache : reads stats()

    PhishCoreOrchestrator --> UrlFeatures : extracts and validates URL
    PhishCoreOrchestrator --> ContentFeatures : maps I2 signals
    PhishCoreOrchestrator --> BrandDetector : checks URL and content brand
    PhishCoreOrchestrator --> WhoisAgeChecker : parallel check
    PhishCoreOrchestrator --> TlsChecker : parallel check
    PhishCoreOrchestrator --> ScoringRules : computes I3 score
    PhishCoreOrchestrator ..> MlBaseline : optional model_proba

    WhoisAgeChecker --> DomainCache : caches whois namespace
    WhoisAgeChecker --> UrlFeatures : validate_public_host and url
    TlsChecker --> DomainCache : caches tls namespace
    TlsChecker --> UrlFeatures : validate_public_host

    EvalRunner --> PhishCoreOrchestrator : calls analyze(offline=True)
    SnapshotBuilder --> BrandDetector : calls load_brands()
    MlBaseline --> BrandDetector : calls check_brand()
    EvalCollector --> SnapshotBuilder : feeds I5 records
    SnapshotBuilder --> EvalRunner : feeds snapshots
    SnapshotBuilder --> MlBaseline : feeds dev split

    ContentScript ..> BackgroundSW : runtime.sendMessage(I2)
    BackgroundSW --> UrlFeaturesJS : local I6 preview
    BackgroundSW ..> FlaskApp : HTTP POST /api/v1/analyze
    PopupUI ..> BackgroundSW : runtime.sendMessage
```

---

## 2. UML Component & Contract Architecture Diagram

```mermaid
flowchart TB
    subgraph Browser["Browser Client (Chrome / Brave MV3 Extension)"]
        CS["content.js — DOM Signal Extractor (I2)"]
        UFJS["lib/urlFeatures.js — Local URL Preview (I6)"]
        BG["background.js — Service Worker + Session Cache"]
        POP["popup.html / popup.js — Risk Score & Replay Demo UI"]
        CS -->|"Contract I2 JSON"| BG
        BG <--> UFJS
        BG <--> POP
    end

    subgraph Server["Local Flask Backend (127.0.0.1:5000)"]
        API["backend/app.py — CORS, Rate Limiter, 64KB Cap, SSRF Guard"]
        DASH["templates/dashboard.html — Live Telemetry & Sandbox"]
        subgraph Core["backend/phishcore (Contract I4 Sole Scorer)"]
            ORCH["__init__.py — analyze() Orchestrator"]
            URLPY["features/url.py — PSL + SSRF + 8 URL Flags (I6)"]
            CONTPY["features/content.py — 4 Content Indicators"]
            BRANDPY["features/brand.py — IDNA + Homoglyph + DL Match"]
            WHOIS["features/whois_age.py — RDAP to WHOIS Fallback"]
            TLS["features/tls_check.py — Port 443 Cert Inspection"]
            CACHE["cache.py — DomainCache SQLite 24h TTL"]
            RULES["scoring/rules.py — 19 Weights + Combo + Allowlist (I3)"]
            ORCH --> URLPY
            ORCH --> CONTPY
            ORCH --> BRANDPY
            ORCH --> WHOIS
            ORCH --> TLS
            ORCH --> RULES
            WHOIS <--> CACHE
            TLS <--> CACHE
        end
        API -->|"Contract I4"| ORCH
        API <--> DASH
    end

    subgraph Data["Curated Reference Data"]
        BRANDS["data/brands.json — 30 Brands"]
        ALLOW["data/allowlist.txt — 111 Safe Domains"]
        IND["scoring/indicators.json & weights.json — 19 I3 Indicators"]
        TV["testvectors/url_features.json — 46 Shared Vectors (I6)"]
    end

    subgraph OfflineEval["Offline Evaluation & ML Pipeline"]
        COL["eval/collect.py — I5 Dedupe + 70/30 Split"]
        SNAP["eval/snapshot.py — HTML Signal Snapshot"]
        EVAL["eval/run_eval.py — Allowlist ON/OFF + ROC/CM"]
        ML["eval/ml.py — 16-Feature Logistic Regression"]
        COL --> SNAP --> EVAL
        SNAP --> ML
    end

    subgraph External["External Network Targets (Live Mode Only)"]
        RDAP["rdap.org / WHOIS"]
        HTTPS["Target Host :443 TLS"]
    end

    BG -->|"Contract I1 POST /api/v1/analyze"| API
    BRANDPY --> BRANDS
    RULES --> ALLOW
    RULES --> IND
    URLPY -.->|"pytest parity"| TV
    UFJS -.->|"node --test parity"| TV
    EVAL -->|"analyze(offline=True)"| ORCH
    WHOIS -->|"SSRF-checked"| RDAP
    TLS -->|"SSRF-checked"| HTTPS
```

---

## 3. UML Sequence Diagram — Live Page Scan & Popup Inspection

```mermaid
sequenceDiagram
    autonumber
    actor User
    participant Tab as Webpage DOM
    participant CS as extension/content.js
    participant BG as extension/background.js
    participant UF as lib/urlFeatures.js
    participant API as backend/app.py
    participant Core as phishcore.analyze()
    participant Pool as ThreadPoolExecutor(2)
    participant Cache as DomainCache (SQLite)
    participant Rules as scoring/rules.py
    participant Popup as extension/popup/popup.js

    User->>Tab: Navigates to http(s)://target
    Tab-->>BG: chrome.tabs.onUpdated (status="loading")
    BG->>BG: updateBadge(tabId, "checking") -> "..."
    Tab->>CS: document_idle executes content.js
    CS->>CS: extractContentSignals() (never reads input.value)
    CS->>BG: sendMessage(LINKSHIELD_CONTENT_SIGNALS, {url, content})
    BG->>UF: safeUrlPreview(url) -> 12 local I6 flags
    BG->>API: POST /api/v1/analyze {url, content} (4000ms AbortController)

    API->>API: _check_rate_limit(ip) [<= 120 / 60s]
    API->>API: Check MAX_CONTENT_LENGTH [<= 64 KB] & JSON types
    API->>Core: validate_public_url(url, resolve_dns=True)
    alt SSRF or Invalid URL
        API-->>BG: HTTP 400 {error: "ssrf_blocked" | "invalid_url"}
        BG->>BG: updateBadge(tabId, "error") -> "OFF"
    else Public HTTP/HTTPS URL
        API->>Core: analyze(clean_url, content, options)
        Core->>Core: url.py + content.py + brand.py
        par Parallel Live Network Checks (3.0s timeout)
            Core->>Pool: check_domain_age(registered_domain)
            Pool->>Cache: get("whois", domain)
            alt Cache Miss
                Pool->>Pool: validate_public_host -> RDAP -> WHOIS
                Pool->>Cache: set("whois", domain) [only if status=="ok"]
            end
        and
            Core->>Pool: check_tls(host, scheme)
            Pool->>Cache: get("tls", cache_key)
            alt Cache Miss
                Pool->>Pool: validate_public_host -> TCP/443 SSL probe
                Pool->>Cache: set("tls", cache_key) [only if ok/invalid]
            end
        end
        Pool-->>Core: whois_res, tls_res, unknown[]
        Core->>Rules: score_indicators(all_indicators, registered_domain, use_allowlist)
        Rules-->>Core: {score, level, reasons, combo_bonus_applied, allowlist_applied}
        Core-->>API: Contract I1 dict + thread-local meta
        API->>API: _record_scan() into _SCAN_HISTORY (maxlen 100)
        API-->>BG: HTTP 200 {score, level, reasons, unknown, model_proba, took_ms}
        BG->>BG: saveTabState() -> tabCache + chrome.storage.session
        BG->>BG: updateBadge(tabId, "ok", result)
    end

    User->>Popup: Opens Extension Popup
    Popup->>BG: sendMessage(LINKSHIELD_GET_TAB_STATE)
    BG-->>Popup: Stored tab state + urlPreview + content
    Popup->>Popup: renderState() (badge, 0-100 meter, Top 3 reasons, banners, details)
```

---

## 4. UML State Diagram — Extension Tab & Badge Lifecycle

```mermaid
stateDiagram-v2
    [*] --> NonHTTP : Tab URL not http(s)
    [*] --> Checking : chrome.tabs.onUpdated("loading")

    NonHTTP --> Checking : Navigates to http(s)
    NonHTTP : Badge = "" (#64748b)

    Checking --> Offline : Network timeout (4s) or 5xx
    Checking --> Error : HTTP 400 (SSRF or invalid payload)
    Checking --> LowVerified : 200 OK, score 0-29, unknown empty
    Checking --> LowUnknown : 200 OK, score 0-29, unknown non-empty
    Checking --> Suspicious : 200 OK, score 30-59
    Checking --> LikelyPhishing : 200 OK, score 60-100
    Checking : Badge = "..." (#64748b)

    LowVerified : Badge = "OK" (#15803d)
    LowUnknown : Badge = "?" (#0369a1)
    Suspicious : Badge = "!" (#d97706)
    LikelyPhishing : Badge = "!!" (#b91c1c)
    Offline : Badge = "OFF" (#475569)
    Error : Badge = "OFF" (#475569)

    LowVerified --> Checking : LINKSHIELD_REANALYZE
    LowUnknown --> Checking : LINKSHIELD_REANALYZE
    Suspicious --> Checking : LINKSHIELD_REANALYZE
    LikelyPhishing --> Checking : LINKSHIELD_REANALYZE
    Offline --> Checking : LINKSHIELD_REANALYZE
    Error --> Checking : LINKSHIELD_REANALYZE
```

---

## 5. UML Deployment Diagram

```mermaid
flowchart TB
    subgraph Workstation["Local Workstation (Windows / macOS / Linux)"]
        subgraph BrowserNode["«Execution Environment» Chrome / Brave / Edge MV3 Browser"]
            TabRenderer["«Artifact» content.js (document_idle)"]
            SW["«Artifact» background.js (Service Worker)"]
            PopupView["«Artifact» popup.html / popup.js"]
            SessionStore[("chrome.storage.session")]
            TabRenderer -->|"chrome.runtime.sendMessage"| SW
            SW <--> SessionStore
            PopupView <-->|"chrome.runtime.sendMessage"| SW
        end

        subgraph PythonNode["«Execution Environment» Python 3.14 + Flask (127.0.0.1:5000)"]
            FlaskProc["«Artifact» backend/app.py"]
            PhishCoreLib["«Artifact» backend/phishcore/*"]
            DataFiles[("data/brands.json, allowlist.txt, scoring/*.json")]
            SQLiteDB[("backend/phishcore/linkshield_cache.sqlite")]
            EvalCLI["«Artifact» eval/{collect,snapshot,run_eval,ml}.py"]
            EvalOut[("eval/datasets/*.jsonl, eval/results/*.{json,png}")]
            FlaskProc --> PhishCoreLib
            PhishCoreLib --> DataFiles
            PhishCoreLib <--> SQLiteDB
            EvalCLI --> PhishCoreLib
            EvalCLI <--> EvalOut
        end

        SW -->|"HTTP POST :5000 /api/v1/analyze"| FlaskProc
        BrowserNode -->|"HTTP GET :5000 /dashboard"| FlaskProc
    end

    subgraph Internet["External Network (Live Mode)"]
        RDAPNode["«External Service» rdap.org / WHOIS :43"]
        TargetTLS["«External Host» Target Website :443"]
    end

    PhishCoreLib -->|"HTTPS / WHOIS (SSRF-validated)"| RDAPNode
    PhishCoreLib -->|"TCP/443 TLS Probe (SSRF-validated)"| TargetTLS
```

---

## 6. UML Use Case Diagram (*Diagramme de cas d'utilisation*)

Rendered vector & raster diagrams with UML stick-figure actors:
- Vector SVG: [`docs/use_case_diagram.svg`](./use_case_diagram.svg)
- Rendered PNG: [`docs/use_case_diagram.png`](./use_case_diagram.png)

```plantuml
@startuml LinkShield_Use_Case
left to right direction
skinparam packageStyle rectangle

actor "Browser User" as User
actor "Analyst / Developer" as Analyst
actor "RDAP / WHOIS" as RDAP
actor "Target Host (:443)" as TLS
actor "OpenPhish Feed" as Feed

rectangle "LinkShield System" {
  usecase "UC1: Browse Page & Auto-Scan" as UC1
  usecase "UC2: Extract DOM Signals (I2)" as UC2
  usecase "UC3: Extract URL Features (I6)" as UC3
  usecase "UC4: Analyze & Score Risk (0-100)" as UC4
  usecase "UC5: Validate SSRF & Public URL" as UC5
  usecase "UC6: Detect Brand & Lookalikes" as UC6
  usecase "UC7: Check Domain Age (RDAP/WHOIS)" as UC7
  usecase "UC8: Verify TLS Certificate (:443)" as UC8
  usecase "UC9: View Risk Score & Reasons" as UC9
  usecase "UC10: Inspect Details Drawer" as UC10
  usecase "UC11: Trigger Manual Re-check" as UC11
  usecase "UC12: Run Replay Demo Mode" as UC12
  usecase "UC13: Monitor Live Dashboard" as UC13
  usecase "UC14: Test URL in Sandbox" as UC14
  usecase "UC15: Collect & Split Dataset (I5)" as UC15
  usecase "UC16: Build HTML Snapshots" as UC16
  usecase "UC17: Run Offline Evaluation" as UC17
  usecase "UC18: Train & CV ML Baseline" as UC18
}

User -- UC1
User -- UC9
User -- UC12

Analyst -- UC13
Analyst -- UC14
Analyst -- UC15
Analyst -- UC16
Analyst -- UC17
Analyst -- UC18

UC1 ..> UC2 : <<include>>
UC1 ..> UC3 : <<include>>
UC1 ..> UC4 : <<include>>
UC14 ..> UC4 : <<include>>
UC17 ..> UC4 : <<include>>
UC4 ..> UC5 : <<include>>
UC4 ..> UC6 : <<include>>
UC4 ..> UC7 : <<include>>
UC4 ..> UC8 : <<include>>

UC10 ..> UC9 : <<extend>>
UC11 ..> UC9 : <<extend>>

UC7 -- RDAP
UC8 -- TLS
UC15 -- Feed
@enduml
```
