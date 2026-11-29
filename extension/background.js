/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * What this file does:
 *   MV3 background service worker for LinkShield. Coordinates tab lifecycle events,
 *   requests safe Contract I2 DOM signals from content.js (main frame), computes quick
 *   local URL hints via lib/urlFeatures.js, calls POST http://127.0.0.1:5000/api/v1/analyze
 *   with a 4-second timeout, updates the toolbar badge, enforces per-tab race guards,
 *   manages optional >=80 full-page blocking with per-tab session bypass, and answers
 *   popup queries.
 *
 * Key rule:
 *   backend/phishcore is the sole scoring authority. If the Flask backend is
 *   offline or times out, report an honest "offline" state — never green/safe.
 */

import { extractUrlFeatures } from "./lib/urlFeatures.js";

const API_ANALYZE_URL = "http://127.0.0.1:5000/api/v1/analyze";
const REQUEST_TIMEOUT_MS = 4000;
const DEDUPE_WINDOW_MS = 600;
const SPA_FALLBACK_DELAY_MS = 1500;
const BLOCK_THRESHOLD = 80;
const STORAGE_PREFIX = "tab_state_";
const BYPASS_PREFIX = "bypass_";
const BLOCK_ENABLED_KEY = "blockEnabled";

const tabCache = new Map();
const inFlightRequests = new Map();
const requestIds = new Map();
const spaFallbackTimers = new Map();

function isAnalyzableUrl(url) {
  return typeof url === "string" && (url.startsWith("http://") || url.startsWith("https://"));
}

function nextRequestId(tabId) {
  const next = (requestIds.get(tabId) || 0) + 1;
  requestIds.set(tabId, next);
  return next;
}

function clearSpaFallbackTimer(tabId) {
  const timer = spaFallbackTimers.get(tabId);
  if (timer !== undefined) {
    clearTimeout(timer);
    spaFallbackTimers.delete(tabId);
  }
}

function defaultContentSignals(title = "") {
  return {
    has_password_field: false,
    form_action_domains: [],
    title: typeof title === "string" ? title.slice(0, 300) : "",
    brand_hits: [],
    hidden_iframes: 0,
    offdomain_link_ratio: 0.0
  };
}

function safeUrlPreview(url) {
  try {
    return extractUrlFeatures(url);
  } catch (_err) {
    return null;
  }
}

async function getBlockEnabled() {
  try {
    if (chrome.storage?.local) {
      const stored = await chrome.storage.local.get({ [BLOCK_ENABLED_KEY]: true });
      return stored[BLOCK_ENABLED_KEY] !== false;
    }
  } catch (_err) {
    // Default to enabled on storage read failure
  }
  return true;
}

async function getBypassUrl(tabId) {
  try {
    if (chrome.storage?.session) {
      const key = `${BYPASS_PREFIX}${tabId}`;
      const stored = await chrome.storage.session.get(key);
      return typeof stored?.[key] === "string" ? stored[key] : null;
    }
  } catch (_err) {
    // Ignore storage read errors
  }
  return null;
}

async function setBypassUrl(tabId, url) {
  try {
    if (chrome.storage?.session && url) {
      await chrome.storage.session.set({ [`${BYPASS_PREFIX}${tabId}`]: url });
    }
  } catch (_err) {
    // Session storage best-effort
  }
}

async function saveTabState(tabId, state) {
  tabCache.set(tabId, state);
  try {
    if (chrome.storage?.session) {
      await chrome.storage.session.set({ [`${STORAGE_PREFIX}${tabId}`]: state });
    }
  } catch (_err) {
    // Session storage best-effort
  }
}

async function loadTabState(tabId) {
  if (tabCache.has(tabId)) {
    return tabCache.get(tabId);
  }
  try {
    if (chrome.storage?.session) {
      const key = `${STORAGE_PREFIX}${tabId}`;
      const stored = await chrome.storage.session.get(key);
      if (stored && stored[key]) {
        tabCache.set(tabId, stored[key]);
        return stored[key];
      }
    }
  } catch (_err) {
    // Ignore storage read errors
  }
  return null;
}

async function clearTabState(tabId) {
  tabCache.delete(tabId);
  try {
    if (chrome.storage?.session) {
      await chrome.storage.session.remove([
        `${STORAGE_PREFIX}${tabId}`,
        `${BYPASS_PREFIX}${tabId}`
      ]);
    }
  } catch (_err) {
    // Ignore
  }
}

async function updateBadge(tabId, status, result = null) {
  if (typeof tabId !== "number" || tabId < 0) return;
  let text = "";
  let color = "#64748b";

  if (status === "checking") {
    text = "...";
    color = "#64748b";
  } else if (status === "offline" || status === "error") {
    text = "OFF";
    color = "#475569";
  } else if (status === "non_http") {
    text = "";
    color = "#64748b";
  } else if (status === "ok" && result) {
    const level = result.level;
    const hasUnknown = Array.isArray(result.unknown) && result.unknown.length > 0;
    if (level === "likely_phishing") {
      text = "!!";
      color = "#b91c1c";
    } else if (level === "suspicious") {
      text = "!";
      color = "#d97706";
    } else if (level === "low") {
      text = hasUnknown ? "?" : "OK";
      color = hasUnknown ? "#0369a1" : "#15803d";
    }
  }

  try {
    await chrome.action.setBadgeText({ tabId, text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color });
  } catch (_err) {
    // Tab may have closed while request was in flight
  }
}

async function sendTabFrameMessage(tabId, payload) {
  try {
    return await chrome.tabs.sendMessage(tabId, payload, { frameId: 0 });
  } catch (_err) {
    return null;
  }
}

async function fetchBackendAnalysis(url, content) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), REQUEST_TIMEOUT_MS);

  try {
    const response = await fetch(API_ANALYZE_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ url, content }),
      signal: controller.signal
    });

    if (!response.ok) {
      let errMsg = `Backend returned HTTP ${response.status}`;
      try {
        const errJson = await response.json();
        if (errJson && errJson.message) {
          errMsg = errJson.message;
        }
      } catch (_ignore) {
        // Keep status message
      }
      const err = new Error(errMsg);
      err.statusCode = response.status;
      throw err;
    }

    return await response.json();
  } finally {
    clearTimeout(timer);
  }
}

async function requestContentSignalsFromTab(tabId, fallbackTitle = "") {
  const response = await sendTabFrameMessage(tabId, { type: "COLLECT_SIGNALS" });
  if (response && response.ok && response.content) {
    return {
      url: response.url || null,
      content: response.content
    };
  }
  return {
    url: null,
    content: defaultContentSignals(fallbackTitle)
  };
}

async function analyzeTab(tabId, url, content, { force = false } = {}) {
  clearSpaFallbackTimer(tabId);

  if (!isAnalyzableUrl(url)) {
    nextRequestId(tabId);
    const nonHttpState = {
      status: "non_http",
      url: url || "",
      timestamp: Date.now(),
      urlPreview: null,
      content: null,
      result: null,
      errorMessage: "LinkShield only inspects http:// and https:// webpages.",
      shouldBlock: false,
      blocked: false,
      bypassed: false
    };
    await saveTabState(tabId, nonHttpState);
    await updateBadge(tabId, "non_http");
    return nonHttpState;
  }

  const existing = await loadTabState(tabId);
  if (
    !force &&
    existing &&
    existing.url === url &&
    existing.status === "ok" &&
    Date.now() - existing.timestamp < DEDUPE_WINDOW_MS
  ) {
    return existing;
  }

  const requestKey = `${tabId}:${url}`;
  if (!force && inFlightRequests.has(requestKey)) {
    return inFlightRequests.get(requestKey);
  }

  const requestId = nextRequestId(tabId);
  const normalizedContent = content || defaultContentSignals();
  const urlPreview = safeUrlPreview(url);

  await updateBadge(tabId, "checking");
  const pendingState = {
    status: "checking",
    url,
    timestamp: Date.now(),
    waiting_for_page: false,
    urlPreview,
    content: normalizedContent,
    result: existing && existing.url === url ? existing.result : null,
    errorMessage: null,
    shouldBlock: false,
    blocked: false,
    bypassed: false
  };
  await saveTabState(tabId, pendingState);

  const runPromise = (async () => {
    try {
      const result = await fetchBackendAnalysis(url, normalizedContent);
      // Race guard: discard stale responses if the tab navigated or started a newer check
      if (requestIds.get(tabId) !== requestId) {
        return await loadTabState(tabId);
      }

      const score = Number(result?.score) || 0;
      const shouldBlock = result?.level === "likely_phishing" && score >= BLOCK_THRESHOLD;
      const [blockEnabled, bypassUrl] = await Promise.all([
        getBlockEnabled(),
        getBypassUrl(tabId)
      ]);
      const bypassed = Boolean(shouldBlock && bypassUrl === url);
      const blocked = Boolean(shouldBlock && blockEnabled && !bypassed);

      const okState = {
        status: "ok",
        url,
        timestamp: Date.now(),
        waiting_for_page: false,
        urlPreview,
        content: normalizedContent,
        result,
        errorMessage: null,
        shouldBlock,
        blocked,
        bypassed
      };
      await saveTabState(tabId, okState);
      await updateBadge(tabId, "ok", result);

      if (blocked) {
        void sendTabFrameMessage(tabId, { type: "BLOCK_PAGE", result });
      } else if (shouldBlock) {
        void sendTabFrameMessage(tabId, { type: "UNBLOCK_PAGE" });
      }

      return okState;
    } catch (err) {
      if (requestIds.get(tabId) !== requestId) {
        return await loadTabState(tabId);
      }

      const isValidationError = typeof err?.statusCode === "number" && err.statusCode === 400;
      const status = isValidationError ? "error" : "offline";
      const errorMessage =
        err?.name === "AbortError"
          ? "Local LinkShield backend timed out (> 4s)."
          : err?.message || "Local LinkShield backend is unreachable.";

      const offlineState = {
        status,
        url,
        timestamp: Date.now(),
        waiting_for_page: false,
        urlPreview,
        content: normalizedContent,
        result: null,
        errorMessage,
        shouldBlock: false,
        blocked: false,
        bypassed: false
      };
      await saveTabState(tabId, offlineState);
      await updateBadge(tabId, status);
      return offlineState;
    } finally {
      inFlightRequests.delete(requestKey);
    }
  })();

  inFlightRequests.set(requestKey, runPromise);
  return runPromise;
}

function scheduleSpaFallback(tabId, expectedUrl, fallbackTitle = "") {
  clearSpaFallbackTimer(tabId);
  if (!isAnalyzableUrl(expectedUrl)) return;

  const timer = setTimeout(async () => {
    spaFallbackTimers.delete(tabId);
    if (inFlightRequests.has(`${tabId}:${expectedUrl}`)) return;

    const current = await loadTabState(tabId);
    if (
      !current ||
      current.url !== expectedUrl ||
      current.status !== "checking" ||
      !current.waiting_for_page
    ) {
      return;
    }

    const extracted = await requestContentSignalsFromTab(tabId, fallbackTitle);
    const activeTab = await chrome.tabs.get(tabId).catch(() => null);
    const liveUrl = extracted.url || activeTab?.url || expectedUrl;
    if (liveUrl !== expectedUrl && activeTab?.url && activeTab.url !== expectedUrl) {
      return;
    }
    await analyzeTab(tabId, liveUrl, extracted.content);
  }, SPA_FALLBACK_DELAY_MS);

  spaFallbackTimers.set(tabId, timer);
}

async function bypassBlock(tabId) {
  let state = await loadTabState(tabId);
  let targetUrl = state?.url || "";
  if (!targetUrl) {
    const tab = await chrome.tabs.get(tabId).catch(() => null);
    targetUrl = tab?.url || "";
  }
  if (!targetUrl) return null;

  await setBypassUrl(tabId, targetUrl);
  if (state && state.url === targetUrl) {
    state = {
      ...state,
      blocked: false,
      bypassed: true
    };
    await saveTabState(tabId, state);
  }
  await sendTabFrameMessage(tabId, { type: "UNBLOCK_PAGE" });
  return state;
}

async function syncBlockToggleAcrossTabs(blockEnabled) {
  const checkedTabIds = new Set();

  for (const [tabId, cached] of tabCache.entries()) {
    checkedTabIds.add(tabId);
    await applyBlockToggleToTab(tabId, cached, blockEnabled);
  }

  try {
    const activeTabs = await chrome.tabs.query({ active: true });
    for (const tab of activeTabs) {
      if (typeof tab?.id !== "number" || checkedTabIds.has(tab.id)) continue;
      const state = await loadTabState(tab.id);
      if (state) {
        await applyBlockToggleToTab(tab.id, state, blockEnabled);
      }
    }
  } catch (_err) {
    // Ignore tab query errors
  }
}

async function applyBlockToggleToTab(tabId, state, blockEnabled) {
  if (!state || state.status !== "ok" || !state.shouldBlock || !state.result) return;
  const bypassUrl = await getBypassUrl(tabId);
  const bypassed = bypassUrl === state.url || state.bypassed === true;
  const nextBlocked = Boolean(blockEnabled && !bypassed);

  if (state.blocked === nextBlocked && state.bypassed === bypassed) {
    return;
  }

  const updated = {
    ...state,
    blocked: nextBlocked,
    bypassed
  };
  await saveTabState(tabId, updated);

  if (nextBlocked) {
    await sendTabFrameMessage(tabId, { type: "BLOCK_PAGE", result: state.result });
  } else {
    await sendTabFrameMessage(tabId, { type: "UNBLOCK_PAGE" });
  }
}

chrome.storage.onChanged.addListener((changes, areaName) => {
  if (areaName === "local" && changes[BLOCK_ENABLED_KEY]) {
    const enabled = changes[BLOCK_ENABLED_KEY].newValue !== false;
    void syncBlockToggleAcrossTabs(enabled);
  }
});

chrome.tabs.onUpdated.addListener(async (tabId, changeInfo, tab) => {
  if (changeInfo.url) {
    nextRequestId(tabId);
    clearSpaFallbackTimer(tabId);

    if (!isAnalyzableUrl(changeInfo.url)) {
      await analyzeTab(tabId, changeInfo.url, null);
      return;
    }

    const pendingNavState = {
      status: "checking",
      url: changeInfo.url,
      timestamp: Date.now(),
      waiting_for_page: true,
      urlPreview: safeUrlPreview(changeInfo.url),
      content: null,
      result: null,
      errorMessage: null,
      shouldBlock: false,
      blocked: false,
      bypassed: false
    };
    await saveTabState(tabId, pendingNavState);
    await updateBadge(tabId, "checking");
    scheduleSpaFallback(tabId, changeInfo.url, tab?.title || "");
    return;
  }

  if (changeInfo.status === "loading" && tab?.url) {
    nextRequestId(tabId);
    if (isAnalyzableUrl(tab.url)) {
      const pendingLoadState = {
        status: "checking",
        url: tab.url,
        timestamp: Date.now(),
        waiting_for_page: true,
        urlPreview: safeUrlPreview(tab.url),
        content: null,
        result: null,
        errorMessage: null,
        shouldBlock: false,
        blocked: false,
        bypassed: false
      };
      await saveTabState(tabId, pendingLoadState);
      await updateBadge(tabId, "checking");
    } else {
      await updateBadge(tabId, "non_http");
    }
    return;
  }

  if (changeInfo.status === "complete" && tab?.url) {
    if (!isAnalyzableUrl(tab.url)) {
      await analyzeTab(tabId, tab.url, null);
      return;
    }

    const cached = await loadTabState(tabId);
    if (cached && cached.url === tab.url && cached.status === "ok" && Date.now() - cached.timestamp < 1500) {
      return;
    }
    if (inFlightRequests.has(`${tabId}:${tab.url}`)) {
      return;
    }

    if (!cached || cached.url !== tab.url) {
      await saveTabState(tabId, {
        status: "checking",
        url: tab.url,
        timestamp: Date.now(),
        waiting_for_page: true,
        urlPreview: safeUrlPreview(tab.url),
        content: null,
        result: null,
        errorMessage: null,
        shouldBlock: false,
        blocked: false,
        bypassed: false
      });
      await updateBadge(tabId, "checking");
    }

    // 1.5s SPA / late-script fallback: if content.js has not pushed signals yet, pull them from frame 0
    scheduleSpaFallback(tabId, tab.url, tab.title || "");
  }
});

chrome.tabs.onRemoved.addListener((tabId) => {
  requestIds.delete(tabId);
  clearSpaFallbackTimer(tabId);
  void clearTabState(tabId);
});

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  if (!message || typeof message.type !== "string") {
    return false;
  }

  if (message.type === "LINKSHIELD_CONTENT_SIGNALS" || message.type === "PAGE_SIGNALS") {
    const isMainFrame = typeof sender?.frameId !== "number" || sender.frameId === 0;
    const tabId = sender?.tab?.id;
    const url = message.url || sender?.tab?.url;
    if (isMainFrame && typeof tabId === "number" && url) {
      void analyzeTab(tabId, url, message.content, { force: true });
    }
    sendResponse({ ok: true });
    return false;
  }

  if (message.type === "BYPASS_BLOCK") {
    (async () => {
      let tabId = typeof sender?.tab?.id === "number" ? sender.tab.id : message.tabId;
      if (typeof tabId !== "number") {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        tabId = tabs[0]?.id;
      }
      if (typeof tabId !== "number") {
        sendResponse({ ok: false, errorMessage: "No active tab found." });
        return;
      }
      const updatedState = await bypassBlock(tabId);
      sendResponse({ ok: true, state: updatedState });
    })();
    return true;
  }

  if (message.type === "LINKSHIELD_GET_TAB_STATE") {
    (async () => {
      let tabId = message.tabId;
      let tab = null;
      if (typeof tabId !== "number") {
        const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
        tab = tabs[0] || null;
        tabId = tab?.id;
      } else {
        try {
          tab = await chrome.tabs.get(tabId);
        } catch (_err) {
          tab = null;
        }
      }

      if (typeof tabId !== "number") {
        sendResponse({ status: "error", errorMessage: "No active tab found." });
        return;
      }

      const cached = await loadTabState(tabId);
      const currentUrl = tab?.url || cached?.url || "";

      if (cached && (!currentUrl || cached.url === currentUrl) && cached.status !== "checking") {
        sendResponse(cached);
        return;
      }

      if (!isAnalyzableUrl(currentUrl)) {
        const nonHttp = await analyzeTab(tabId, currentUrl, null);
        sendResponse(nonHttp);
        return;
      }

      const extracted = await requestContentSignalsFromTab(tabId, tab?.title || "");
      const fresh = await analyzeTab(tabId, extracted.url || currentUrl, extracted.content);
      sendResponse(fresh);
    })();
    return true;
  }

  if (message.type === "LINKSHIELD_REANALYZE") {
    (async () => {
      const tabs = await chrome.tabs.query({ active: true, currentWindow: true });
      const tab = typeof message.tabId === "number"
        ? await chrome.tabs.get(message.tabId).catch(() => null)
        : tabs[0] || null;
      if (!tab || typeof tab.id !== "number") {
        sendResponse({ status: "error", errorMessage: "No active tab found." });
        return;
      }
      if (!isAnalyzableUrl(tab.url || "")) {
        const nonHttp = await analyzeTab(tab.id, tab.url || "", null, { force: true });
        sendResponse(nonHttp);
        return;
      }
      const extracted = await requestContentSignalsFromTab(tab.id, tab.title || "");
      const fresh = await analyzeTab(tab.id, extracted.url || tab.url, extracted.content, {
        force: true
      });
      sendResponse(fresh);
    })();
    return true;
  }

  return false;
});
