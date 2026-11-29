/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * What this file does:
 *   Displays a full-screen high-contrast warning overlay inside a closed Shadow DOM
 *   (<linkshield-block>) and disables interactive form controls when phishcore returns
 *   score >= 80 (likely_phishing). A MutationObserver inspects newly addedNodes so
 *   dynamically injected inputs are also locked without rescanning the full document.
 *   The user can go back to safety or explicitly bypass for the current tab session.
 *
 * Security invariants:
 *   - All dynamic data (score, reasons) is written exclusively via textContent.
 *   - Original element.disabled states are preserved and restored on UNBLOCK_PAGE.
 */

(() => {
  "use strict";
  if (globalThis.__linkshieldBlockLoaded) return;
  globalThis.__linkshieldBlockLoaded = true;

  const FIELDS_SELECTOR = "input, textarea, select, button";
  const originalDisabled = new WeakMap();
  const lockedElements = new Set();

  let host = null;
  let observer = null;

  function reasonText(reason) {
    if (typeof reason === "string") return reason;
    return reason?.text || reason?.message || reason?.id || "";
  }

  function disableField(el) {
    if (!(el instanceof Element)) return;
    if (host && (el === host || host.contains(el))) return;
    if (!el.matches(FIELDS_SELECTOR)) return;
    if (!originalDisabled.has(el)) {
      originalDisabled.set(el, Boolean(el.disabled));
    }
    lockedElements.add(el);
    el.disabled = true;
  }

  function disableAddedNode(node) {
    if (!(node instanceof Element)) return;
    if (host && (node === host || host.contains(node))) return;
    disableField(node);
    if (typeof node.querySelectorAll === "function") {
      const descendants = node.querySelectorAll(FIELDS_SELECTOR);
      for (const el of descendants) {
        disableField(el);
      }
    }
  }

  function lockPage() {
    const initialFields = document.querySelectorAll(FIELDS_SELECTOR);
    for (const el of initialFields) {
      disableField(el);
    }

    if (observer) {
      observer.disconnect();
    }
    observer = new MutationObserver((mutations) => {
      for (const mutation of mutations) {
        if (mutation.type !== "childList" || !mutation.addedNodes) continue;
        for (const added of mutation.addedNodes) {
          disableAddedNode(added);
        }
      }
    });

    const root = document.documentElement || document.body;
    if (root) {
      observer.observe(root, { childList: true, subtree: true });
    }
  }

  function unlockPage() {
    if (observer) {
      observer.disconnect();
      observer = null;
    }
    for (const el of lockedElements) {
      try {
        const wasDisabled = originalDisabled.get(el);
        if (typeof wasDisabled === "boolean") {
          el.disabled = wasDisabled;
        }
        originalDisabled.delete(el);
      } catch (_err) {
        // Ignore elements detached or inaccessible
      }
    }
    lockedElements.clear();
  }

  function showBlockPage(result) {
    if (host) return;

    lockPage();

    host = document.createElement("linkshield-block");
    host.style.cssText =
      "all: initial !important; position: fixed !important; inset: 0 !important;" +
      "z-index: 2147483647 !important; display: block !important;";

    const shadow = host.attachShadow({ mode: "closed" });
    shadow.innerHTML = `
      <style>
        .screen {
          position: fixed;
          inset: 0;
          background: #991b1b;
          color: #ffffff;
          font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
          font-size: 16px;
          line-height: 1.5;
          display: flex;
          align-items: center;
          justify-content: center;
          padding: 24px;
          overflow: auto;
        }
        .box {
          max-width: 660px;
          width: 100%;
          background: rgba(15, 23, 42, 0.25);
          border: 1px solid rgba(255, 255, 255, 0.2);
          border-radius: 14px;
          padding: 28px;
          box-shadow: 0 20px 45px rgba(0, 0, 0, 0.45);
        }
        .icon {
          font-size: 48px;
          line-height: 1;
        }
        h1 {
          font-size: 28px;
          font-weight: 800;
          margin: 10px 0 12px;
          line-height: 1.2;
        }
        .score {
          display: inline-block;
          background: #ffffff;
          color: #991b1b;
          font-weight: 800;
          border-radius: 999px;
          padding: 4px 14px;
          margin-bottom: 14px;
          font-size: 14px;
        }
        p {
          margin: 0 0 14px;
        }
        ul {
          margin: 0;
          background: rgba(0, 0, 0, 0.24);
          border-radius: 10px;
          padding: 14px 18px 14px 34px;
        }
        li + li {
          margin-top: 6px;
        }
        .btns {
          display: flex;
          gap: 12px;
          flex-wrap: wrap;
          margin-top: 20px;
        }
        button {
          border: 0;
          border-radius: 8px;
          padding: 12px 20px;
          font: inherit;
          cursor: pointer;
        }
        .back {
          background: #ffffff;
          color: #991b1b;
          font-weight: 700;
        }
        .back:hover {
          background: #f1f5f9;
        }
        .go {
          background: transparent;
          color: #fecaca;
          text-decoration: underline;
        }
        .go:hover {
          color: #ffffff;
        }
      </style>
      <div class="screen" role="alertdialog" aria-modal="true" aria-labelledby="ls-title">
        <div class="box">
          <div class="icon" aria-hidden="true">⛔</div>
          <h1 id="ls-title">Site Blocked: Likely Phishing</h1>
          <div class="score"></div>
          <p>
            This page shows strong phishing indicators and may be attempting to steal your credentials.
            <strong>Do not enter any passwords, payment details, or personal information.</strong>
          </p>
          <ul class="reasons"></ul>
          <div class="btns">
            <button type="button" class="back">← Go Back to Safety</button>
            <button type="button" class="go">Continue Anyway (Not Recommended)</button>
          </div>
        </div>
      </div>
    `;

    const scoreNum = Math.max(0, Math.min(100, Math.round(Number(result?.score) || 0)));
    shadow.querySelector(".score").textContent = `Risk Score: ${scoreNum}/100`;

    const list = shadow.querySelector(".reasons");
    const reasons = Array.isArray(result?.reasons) ? result.reasons : [];
    const sorted = [...reasons].sort((a, b) => (b?.points || 0) - (a?.points || 0));
    const texts = sorted.map(reasonText).filter(Boolean).slice(0, 5);

    if (texts.length === 0) {
      const li = document.createElement("li");
      li.textContent = "High-confidence phishing score detected by LinkShield.";
      list.appendChild(li);
    } else {
      for (const text of texts) {
        const li = document.createElement("li");
        li.textContent = text;
        list.appendChild(li);
      }
    }

    const backBtn = shadow.querySelector(".back");
    const goBtn = shadow.querySelector(".go");

    backBtn.addEventListener("click", () => {
      if (history.length > 1) {
        history.back();
      } else {
        location.replace("about:blank");
      }
    });

    goBtn.addEventListener("click", () => {
      hideBlockPage();
      if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.sendMessage) {
        chrome.runtime.sendMessage({ type: "BYPASS_BLOCK" }).catch(() => {});
      }
    });

    const mountTarget = document.documentElement || document.body;
    if (mountTarget) {
      mountTarget.appendChild(host);
      backBtn.focus();
    }
  }

  function hideBlockPage() {
    if (!host) return;
    host.remove();
    host = null;
    unlockPage();
  }

  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((msg) => {
      if (!msg || typeof msg.type !== "string") return;
      if (msg.type === "BLOCK_PAGE" && msg.result) {
        showBlockPage(msg.result);
      } else if (msg.type === "UNBLOCK_PAGE") {
        hideBlockPage();
      }
    });
  }
})();
