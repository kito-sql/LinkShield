/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * Controls the LinkShield MV3 popup UI:
 *   - Queries background.js for the active tab's Contract I1 analysis state.
 *   - Renders risk level (symbol + text + color), pure-CSS conic-gradient animated
 *     0–100 score ring (--p), auto-block (>= 80) toggle, "Ignore & Proceed" unblock
 *     action, Top 3 reasons, honest "unknown" and "offline" banners, and collapsed
 *     Details drawer.
 *   - Includes 5 Replay/Demo fixtures (low, suspicious, likely_phishing, unknown, offline)
 *     for safe live demonstrations without visiting malicious websites.
 */

const BLOCK_THRESHOLD = 80;
const BLOCK_ENABLED_KEY = "blockEnabled";

const DEMO_FIXTURES = {
  low: {
    status: "ok",
    url: "https://accounts.example.org/signin",
    urlPreview: {
      scheme: "https",
      host: "accounts.example.org",
      registered_domain: "example.org",
      is_ip: false,
      has_at_symbol: false,
      has_punycode_or_mixed_script: false,
      subdomain_depth: 1,
      deep_subdomains_gt3: false,
      suspicious_keywords: true,
      url_length_gt75: false,
      suspicious_tld: false,
      http_no_https: false
    },
    content: {
      has_password_field: true,
      form_action_domains: [],
      title: "Example Account Sign In",
      brand_hits: [],
      hidden_iframes: 0,
      offdomain_link_ratio: 0.08
    },
    result: {
      score: 10,
      level: "low",
      reasons: [
        {
          id: "has_password_field",
          points: 10,
          text: "The page asks for a password (normal on real logins, risky when combined with other clues)."
        }
      ],
      unknown: [],
      model_proba: null,
      took_ms: 142
    }
  },
  suspicious: {
    status: "ok",
    url: "https://portal-verify.example-support.xyz/account/update",
    urlPreview: {
      scheme: "https",
      host: "portal-verify.example-support.xyz",
      registered_domain: "example-support.xyz",
      is_ip: false,
      has_at_symbol: false,
      has_punycode_or_mixed_script: false,
      subdomain_depth: 1,
      deep_subdomains_gt3: false,
      suspicious_keywords: true,
      url_length_gt75: false,
      suspicious_tld: true,
      http_no_https: false
    },
    content: {
      has_password_field: true,
      form_action_domains: [],
      title: "Account Security Update",
      brand_hits: [],
      hidden_iframes: 1,
      offdomain_link_ratio: 0.58
    },
    result: {
      score: 40,
      level: "suspicious",
      reasons: [
        {
          id: "domain_age_30_180d",
          points: 10,
          text: "This domain is relatively new (30 to 180 days old)."
        },
        {
          id: "has_password_field",
          points: 10,
          text: "The page asks for a password (normal on real logins, risky when combined with other clues)."
        },
        {
          id: "suspicious_keywords",
          points: 5,
          text: "The address includes common phishing keywords like login, verify, or update."
        },
        {
          id: "suspicious_tld",
          points: 5,
          text: "The domain ending appears on the project's high-abuse TLD list."
        },
        {
          id: "hidden_iframe_or_trick",
          points: 5,
          text: "The page contains hidden frames or structural tricks worth inspecting."
        },
        {
          id: "offdomain_links_gt_50pct",
          points: 5,
          text: "Most links on this page lead away to external domains."
        }
      ],
      unknown: [],
      model_proba: null,
      took_ms: 318
    }
  },
  likely_phishing: {
    status: "ok",
    url: "https://paypal.com.login-verify.tk/auth/session",
    urlPreview: {
      scheme: "https",
      host: "paypal.com.login-verify.tk",
      registered_domain: "login-verify.tk",
      is_ip: false,
      has_at_symbol: false,
      has_punycode_or_mixed_script: false,
      subdomain_depth: 2,
      deep_subdomains_gt3: false,
      suspicious_keywords: true,
      url_length_gt75: false,
      suspicious_tld: true,
      http_no_https: false
    },
    content: {
      has_password_field: true,
      form_action_domains: ["collector.evil.test"],
      title: "PayPal — Confirm Your Identity",
      brand_hits: ["paypal"],
      hidden_iframes: 1,
      offdomain_link_ratio: 0.72
    },
    result: {
      score: 100,
      level: "likely_phishing",
      reasons: [
        {
          id: "form_third_party",
          points: 25,
          text: "A form submits your entered data to a different website domain."
        },
        {
          id: "brand_mismatch_content",
          points: 25,
          text: "The page content imitates a known brand while hosted on an unrelated domain."
        },
        {
          id: "domain_age_lt_30d",
          points: 25,
          text: "This domain was registered very recently (under 30 days ago)."
        },
        {
          id: "combo_bonus",
          points: 15,
          text: "Page asks for a password on a very new domain or while imitating another brand."
        },
        {
          id: "has_password_field",
          points: 10,
          text: "The page asks for a password (normal on real logins, risky when combined with other clues)."
        }
      ],
      unknown: [],
      model_proba: null,
      took_ms: 485
    }
  },
  unknown: {
    status: "ok",
    url: "https://signin.regional-portal.example/login",
    urlPreview: {
      scheme: "https",
      host: "signin.regional-portal.example",
      registered_domain: "regional-portal.example",
      is_ip: false,
      has_at_symbol: false,
      has_punycode_or_mixed_script: false,
      subdomain_depth: 1,
      deep_subdomains_gt3: false,
      suspicious_keywords: true,
      url_length_gt75: false,
      suspicious_tld: false,
      http_no_https: false
    },
    content: {
      has_password_field: true,
      form_action_domains: [],
      title: "Portal Login",
      brand_hits: [],
      hidden_iframes: 0,
      offdomain_link_ratio: 0.1
    },
    result: {
      score: 20,
      level: "low",
      reasons: [
        {
          id: "has_password_field",
          points: 10,
          text: "The page asks for a password (normal on real logins, risky when combined with other clues)."
        },
        {
          id: "whois_unavailable_or_redacted",
          points: 5,
          text: "Domain registration age could not be verified (weak clue, marked unknown)."
        },
        {
          id: "suspicious_keywords",
          points: 5,
          text: "The address includes common phishing keywords like login, verify, or update."
        }
      ],
      unknown: ["whois", "tls"],
      model_proba: null,
      took_ms: 3012
    }
  },
  offline: {
    status: "offline",
    url: "http://192.0.2.55/login/verify",
    urlPreview: {
      scheme: "http",
      host: "192.0.2.55",
      registered_domain: "",
      is_ip: true,
      has_at_symbol: false,
      has_punycode_or_mixed_script: false,
      subdomain_depth: 0,
      deep_subdomains_gt3: false,
      suspicious_keywords: true,
      url_length_gt75: false,
      suspicious_tld: false,
      http_no_https: true
    },
    content: {
      has_password_field: true,
      form_action_domains: [],
      title: "Sign In",
      brand_hits: [],
      hidden_iframes: 0,
      offdomain_link_ratio: 0.0
    },
    result: null,
    errorMessage: "Could not reach local LinkShield server at http://127.0.0.1:5000."
  }
};

const LEVEL_META = {
  low: {
    symbol: "✓",
    label: "Low Risk",
    summary: "Few or no phishing indicators were detected on this page."
  },
  suspicious: {
    symbol: "!",
    label: "Suspicious",
    summary: "Several risk clues triggered. Verify the web address before entering credentials."
  },
  likely_phishing: {
    symbol: "✕",
    label: "Likely Phishing",
    summary: "Strong phishing signals detected. Do not enter passwords or sensitive data."
  },
  offline: {
    symbol: "⊘",
    label: "Backend Offline",
    summary: "Cannot verify risk score because the local Python backend is unavailable."
  },
  error: {
    symbol: "!",
    label: "Check Blocked",
    summary: "This URL could not be analyzed by the backend."
  },
  checking: {
    symbol: "…",
    label: "Checking",
    summary: "Analyzing URL and safe DOM signals..."
  },
  non_http: {
    symbol: "—",
    label: "Browser Page",
    summary: "LinkShield only analyzes standard http:// and https:// websites."
  }
};

const els = {
  currentHost: document.getElementById("current-host"),
  recheckBtn: document.getElementById("recheck-btn"),
  autoblockToggle: document.getElementById("autoblock-toggle"),
  demoBanner: document.getElementById("demo-banner"),
  statusCard: document.getElementById("status-card"),
  levelSymbol: document.getElementById("level-symbol"),
  levelText: document.getElementById("level-text"),
  scoreRing: document.getElementById("score-ring"),
  scoreValue: document.getElementById("score-value"),
  statusSummary: document.getElementById("status-summary"),
  blockedBanner: document.getElementById("blocked-banner"),
  blockedNote: document.getElementById("blocked-note"),
  ignoreProceedBtn: document.getElementById("ignore-proceed-btn"),
  unknownBanner: document.getElementById("unknown-banner"),
  unknownText: document.getElementById("unknown-text"),
  offlineBanner: document.getElementById("offline-banner"),
  offlineText: document.getElementById("offline-text"),
  reasonsList: document.getElementById("reasons-list"),
  detailsToggle: document.getElementById("details-toggle"),
  detailsArrow: document.getElementById("details-arrow"),
  detailsDrawer: document.getElementById("details-drawer"),
  metaGrid: document.getElementById("meta-grid"),
  urlPreviewChips: document.getElementById("url-preview-chips"),
  signalsGrid: document.getElementById("signals-grid"),
  extraReasonsWrap: document.getElementById("extra-reasons-wrap"),
  extraReasonsList: document.getElementById("extra-reasons-list")
};

let activeTabId = null;
let ringAnimFrame = null;

function clearChildren(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function addKvRow(dl, key, value) {
  const dt = document.createElement("dt");
  dt.textContent = key;
  const dd = document.createElement("dd");
  dd.textContent = value;
  dl.appendChild(dt);
  dl.appendChild(dd);
}

function formatHostDisplay(url) {
  if (!url) return "No webpage URL";
  try {
    const parsed = new URL(url);
    return parsed.hostname || url;
  } catch (_err) {
    return url;
  }
}

function animateScoreRing(targetScore) {
  if (ringAnimFrame !== null) {
    cancelAnimationFrame(ringAnimFrame);
    ringAnimFrame = null;
  }

  const clamped = Math.max(0, Math.min(100, Math.round(targetScore)));
  if (new URLSearchParams(window.location.search).has("demo")) {
    els.scoreValue.textContent = String(clamped);
    els.scoreRing.style.setProperty("--p", String(clamped));
    return;
  }
  const start = performance.now();
  const duration = 550;

  const step = (now) => {
    const t = Math.min(1, (now - start) / duration);
    const eased = 1 - Math.pow(1 - t, 3);
    const val = Math.round(clamped * eased);
    els.scoreValue.textContent = String(val);
    els.scoreRing.style.setProperty("--p", String(val));
    if (t < 1) {
      ringAnimFrame = requestAnimationFrame(step);
    } else {
      ringAnimFrame = null;
    }
  };

  ringAnimFrame = requestAnimationFrame(step);
}

function resetScoreRing() {
  if (ringAnimFrame !== null) {
    cancelAnimationFrame(ringAnimFrame);
    ringAnimFrame = null;
  }
  els.scoreValue.textContent = "--";
  els.scoreRing.style.setProperty("--p", "0");
}

function renderReasonItem(reason) {
  const li = document.createElement("li");
  li.className = "reason-item";

  const textSpan = document.createElement("span");
  textSpan.className = "reason-text";
  textSpan.textContent = reason.text || reason.id || "Risk indicator";

  const ptsSpan = document.createElement("span");
  ptsSpan.className = "reason-pts";
  const pts = typeof reason.points === "number" ? reason.points : 0;
  ptsSpan.textContent = `+${pts} pts`;

  li.appendChild(textSpan);
  li.appendChild(ptsSpan);
  return li;
}

function renderUrlPreview(preview) {
  clearChildren(els.urlPreviewChips);
  if (!preview) {
    const li = document.createElement("li");
    li.className = "chip";
    li.textContent = "No URL preview available";
    els.urlPreviewChips.appendChild(li);
    return;
  }

  const flagLabels = [
    ["is_ip", "Raw IP host"],
    ["has_at_symbol", "@ symbol trap"],
    ["has_punycode_or_mixed_script", "Punycode / mixed script"],
    ["deep_subdomains_gt3", ">3 subdomains"],
    ["suspicious_keywords", "Lure keyword in URL"],
    ["url_length_gt75", "URL > 75 chars"],
    ["suspicious_tld", "High-abuse TLD"],
    ["http_no_https", "Unencrypted HTTP"]
  ];

  let anyWarn = false;
  for (const [key, label] of flagLabels) {
    if (preview[key]) {
      anyWarn = true;
      const li = document.createElement("li");
      li.className = "chip chip-warn";
      li.textContent = label;
      els.urlPreviewChips.appendChild(li);
    }
  }

  if (!anyWarn) {
    const li = document.createElement("li");
    li.className = "chip";
    li.textContent = "No quick URL structure warnings";
    els.urlPreviewChips.appendChild(li);
  }
}

function renderSignals(content) {
  clearChildren(els.signalsGrid);
  if (!content) {
    addKvRow(els.signalsGrid, "DOM Signals", "Not extracted on this page");
    return;
  }
  addKvRow(els.signalsGrid, "Password Field", content.has_password_field ? "Yes" : "No");
  addKvRow(
    els.signalsGrid,
    "3rd-Party Forms",
    Array.isArray(content.form_action_domains) && content.form_action_domains.length > 0
      ? content.form_action_domains.join(", ")
      : "None"
  );
  addKvRow(els.signalsGrid, "Hidden Iframes", String(content.hidden_iframes ?? 0));
  addKvRow(
    els.signalsGrid,
    "Off-domain Links",
    `${Math.round((Number(content.offdomain_link_ratio) || 0) * 100)}%`
  );
  addKvRow(
    els.signalsGrid,
    "Brand Hits",
    Array.isArray(content.brand_hits) && content.brand_hits.length > 0
      ? content.brand_hits.join(", ")
      : "None"
  );
  addKvRow(els.signalsGrid, "Page Title", content.title ? content.title : "(empty)");
}

function renderBlockBanner(state, { isDemo = false } = {}) {
  const result = state?.result || null;
  const status = state?.status || "offline";
  const score = Number(result?.score) || 0;
  const meetsThreshold =
    status === "ok" && result?.level === "likely_phishing" && score >= BLOCK_THRESHOLD;

  els.blockedBanner.classList.remove("is-bypassed");
  els.ignoreProceedBtn.disabled = false;

  if (isDemo && meetsThreshold) {
    els.blockedBanner.classList.remove("hidden");
    els.blockedNote.textContent = "⛔ Demo: Auto-block overlay triggers here (score ≥ 80).";
    els.ignoreProceedBtn.classList.add("hidden");
    return;
  }

  if (!isDemo && state?.blocked === true) {
    els.blockedBanner.classList.remove("hidden");
    els.blockedNote.textContent = "⛔ Page blocked (score ≥ 80). Inputs are locked.";
    els.ignoreProceedBtn.classList.remove("hidden");
    return;
  }

  if (!isDemo && meetsThreshold && state?.bypassed === true) {
    els.blockedBanner.classList.remove("hidden");
    els.blockedBanner.classList.add("is-bypassed");
    els.blockedNote.textContent = "⚠ Blocking bypassed for this tab — proceed with caution.";
    els.ignoreProceedBtn.classList.add("hidden");
    return;
  }

  els.blockedBanner.classList.add("hidden");
  els.blockedNote.textContent = "";
  els.ignoreProceedBtn.classList.add("hidden");
}

function renderState(state, { isDemo = false } = {}) {
  els.demoBanner.classList.toggle("hidden", !isDemo);
  els.currentHost.textContent = formatHostDisplay(state?.url);

  const result = state?.result || null;
  const status = state?.status || "offline";
  const effectiveKey = status === "ok" && result?.level ? result.level : status;
  const meta = LEVEL_META[effectiveKey] || LEVEL_META.offline;

  document.body.dataset.state = effectiveKey;
  els.statusCard.className = `status-card state-${effectiveKey}`;
  els.levelSymbol.textContent = meta.symbol;
  els.levelText.textContent = meta.label;
  els.statusSummary.textContent = meta.summary;

  if (status === "ok" && result) {
    const score = Math.max(0, Math.min(100, Number(result.score) || 0));
    animateScoreRing(score);
  } else {
    resetScoreRing();
  }

  renderBlockBanner(state, { isDemo });

  // Honest unknown banner
  const unknownList = Array.isArray(result?.unknown) ? result.unknown : [];
  if (status === "ok" && unknownList.length > 0) {
    els.unknownBanner.classList.remove("hidden");
    els.unknownText.textContent = `Could not verify: ${unknownList.join(", ")}. Missing checks are never treated as safe.`;
  } else {
    els.unknownBanner.classList.add("hidden");
    els.unknownText.textContent = "";
  }

  // Honest offline / error banner
  if (status === "offline" || status === "error") {
    els.offlineBanner.classList.remove("hidden");
    els.offlineText.textContent =
      state?.errorMessage ||
      "Local Flask backend (http://127.0.0.1:5000) is not responding.";
  } else {
    els.offlineBanner.classList.add("hidden");
    els.offlineText.textContent = "";
  }

  // Top 3 reasons + extra reasons in details drawer
  clearChildren(els.reasonsList);
  clearChildren(els.extraReasonsList);

  if (status === "ok" && result) {
    const reasons = Array.isArray(result.reasons) ? [...result.reasons] : [];
    reasons.sort((a, b) => (b.points || 0) - (a.points || 0));

    if (reasons.length === 0) {
      const li = document.createElement("li");
      li.className = "reason-empty";
      li.textContent = "No phishing risk indicators triggered on this page.";
      els.reasonsList.appendChild(li);
      els.extraReasonsWrap.classList.add("hidden");
    } else {
      for (const reason of reasons.slice(0, 3)) {
        els.reasonsList.appendChild(renderReasonItem(reason));
      }
      if (reasons.length > 3) {
        els.extraReasonsWrap.classList.remove("hidden");
        for (const reason of reasons.slice(3)) {
          els.extraReasonsList.appendChild(renderReasonItem(reason));
        }
      } else {
        els.extraReasonsWrap.classList.add("hidden");
      }
    }
  } else {
    const li = document.createElement("li");
    li.className = "reason-empty";
    li.textContent =
      status === "non_http"
        ? "Scoring is skipped on internal browser pages."
        : "Score unavailable while backend is offline. Review quick local URL preview below.";
    els.reasonsList.appendChild(li);
    els.extraReasonsWrap.classList.add("hidden");
  }

  // Details metadata
  clearChildren(els.metaGrid);
  addKvRow(els.metaGrid, "Registered Domain", state?.urlPreview?.registered_domain || "—");
  addKvRow(els.metaGrid, "Backend Latency", result?.took_ms != null ? `${result.took_ms} ms` : "—");
  addKvRow(
    els.metaGrid,
    "ML Probability",
    typeof result?.model_proba === "number" ? result.model_proba.toFixed(3) : "Disabled"
  );

  renderUrlPreview(state?.urlPreview || null);
  renderSignals(state?.content || null);
}

async function initAutoBlockToggle() {
  if (typeof chrome === "undefined" || !chrome.storage?.local) {
    els.autoblockToggle.checked = true;
    return;
  }
  try {
    const stored = await chrome.storage.local.get({ [BLOCK_ENABLED_KEY]: true });
    els.autoblockToggle.checked = stored[BLOCK_ENABLED_KEY] !== false;
  } catch (_err) {
    els.autoblockToggle.checked = true;
  }
}

async function loadLiveTabState({ force = false } = {}) {
  if (typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.sendMessage) {
    renderState(DEMO_FIXTURES.offline, { isDemo: false });
    return;
  }

  if (activeTabId === null && chrome.tabs?.query) {
    try {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      activeTabId = tabs[0]?.id ?? null;
    } catch (_err) {
      activeTabId = null;
    }
  }

  const msgType = force ? "LINKSHIELD_REANALYZE" : "LINKSHIELD_GET_TAB_STATE";
  const payload = activeTabId !== null ? { type: msgType, tabId: activeTabId } : { type: msgType };
  chrome.runtime.sendMessage(payload, (response) => {
    if (chrome.runtime.lastError || !response) {
      renderState(
        {
          status: "offline",
          url: "",
          errorMessage: chrome.runtime.lastError?.message || "Extension background worker unavailable."
        },
        { isDemo: false }
      );
      return;
    }
    renderState(response, { isDemo: false });
  });
}

els.recheckBtn.addEventListener("click", () => {
  renderState({ status: "checking", url: "" }, { isDemo: false });
  void loadLiveTabState({ force: true });
});

els.autoblockToggle.addEventListener("change", async () => {
  const enabled = els.autoblockToggle.checked;
  if (typeof chrome !== "undefined" && chrome.storage?.local) {
    try {
      await chrome.storage.local.set({ [BLOCK_ENABLED_KEY]: enabled });
    } catch (_err) {
      // Ignore storage write error
    }
  }
});

els.ignoreProceedBtn.addEventListener("click", () => {
  if (typeof chrome === "undefined" || !chrome.runtime?.sendMessage) return;
  els.ignoreProceedBtn.disabled = true;
  const payload =
    activeTabId !== null ? { type: "BYPASS_BLOCK", tabId: activeTabId } : { type: "BYPASS_BLOCK" };
  chrome.runtime.sendMessage(payload, (response) => {
    if (!chrome.runtime.lastError && response?.ok && response.state) {
      renderState(response.state, { isDemo: false });
    } else {
      void loadLiveTabState();
    }
  });
});

els.detailsToggle.addEventListener("click", () => {
  const isHidden = els.detailsDrawer.classList.toggle("hidden");
  els.detailsToggle.setAttribute("aria-expanded", String(!isHidden));
  els.detailsArrow.textContent = isHidden ? "▸" : "▾";
});

if (typeof chrome !== "undefined" && chrome.storage?.onChanged) {
  chrome.storage.onChanged.addListener((changes, areaName) => {
    if (areaName === "local" && changes[BLOCK_ENABLED_KEY]) {
      els.autoblockToggle.checked = changes[BLOCK_ENABLED_KEY].newValue !== false;
    }
    if (
      areaName === "session" &&
      activeTabId !== null &&
      changes[`tab_state_${activeTabId}`]?.newValue
    ) {
      renderState(changes[`tab_state_${activeTabId}`].newValue, { isDemo: false });
    }
  });
}

const demoParam = new URLSearchParams(window.location.search).get("demo");
void initAutoBlockToggle();
if (demoParam && DEMO_FIXTURES[demoParam]) {
  renderState(DEMO_FIXTURES[demoParam], { isDemo: false });
} else {
  void loadLiveTabState();
}

/* ------------------------------------------------------------------ */
/* Tab Switcher: "Live Tab" / "Scan URL"                               */
/* ------------------------------------------------------------------ */

const tabLive = document.getElementById("tab-live");
const tabScan = document.getElementById("tab-scan");
const liveControls = document.getElementById("live-controls");
const scanControls = document.getElementById("scan-controls");
const recheckBtnEl = document.getElementById("recheck-btn");

function switchTab(tab) {
  const goScan = tab === "scan";
  tabLive.classList.toggle("active", !goScan);
  tabScan.classList.toggle("active", goScan);
  liveControls.classList.toggle("hidden", goScan);
  scanControls.classList.toggle("hidden", !goScan);
  recheckBtnEl.classList.toggle("hidden", goScan);
  if (!goScan) {
    void loadLiveTabState();
  }
}

tabLive.addEventListener("click", () => switchTab("live"));
tabScan.addEventListener("click", () => switchTab("scan"));

/* ------------------------------------------------------------------ */
/* Scan URL Form                                                        */
/* ------------------------------------------------------------------ */

const BACKEND = "http://127.0.0.1:5000";

const scanForm = document.getElementById("scan-form");
const scanUrlInput = document.getElementById("scan-url-input");
const scanSubmitBtn = document.getElementById("scan-submit-btn");

scanForm.addEventListener("submit", async (ev) => {
  ev.preventDefault();
  const rawUrl = scanUrlInput.value.trim();
  if (!rawUrl) return;

  // Show scanning state in the main score UI
  renderState({ status: "checking", url: rawUrl }, { isDemo: false });
  scanSubmitBtn.disabled = true;
  scanSubmitBtn.textContent = "…";

  try {
    const resp = await fetch(`${BACKEND}/api/v1/analyze`, {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({
        url: rawUrl,
        content: {
          has_password_field: false,
          form_action_domains: [],
          title: "",
          brand_hits: [],
          hidden_iframes: 0,
          offdomain_link_ratio: 0.0
        }
      }),
      signal: AbortSignal.timeout(8000)
    });

    if (resp.ok) {
      const result = await resp.json();
      renderState(
        {
          status: "ok",
          url: rawUrl,
          result,
          urlPreview: null,
          content: null
        },
        { isDemo: false }
      );
    } else {
      const errBody = await resp.json().catch(() => ({}));
      renderState(
        {
          status: "error",
          url: rawUrl,
          errorMessage: errBody.message || `Server returned ${resp.status}`
        },
        { isDemo: false }
      );
    }
  } catch (err) {
    renderState(
      {
        status: "offline",
        url: rawUrl,
        errorMessage:
          err.name === "TimeoutError"
            ? "Request timed out — is the backend running at http://127.0.0.1:5000?"
            : `Could not reach backend: ${err.message}`
      },
      { isDemo: false }
    );
  } finally {
    scanSubmitBtn.disabled = false;
    scanSubmitBtn.textContent = "Scan";
  }
});
