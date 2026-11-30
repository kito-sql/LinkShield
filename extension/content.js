/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * What this file does:
 *   Inspects safe structural DOM clues on the active webpage and emits a
 *   Contract I2 JSON payload to extension/background.js.
 *
 * Privacy invariants:
 *   - NEVER reads input.value, typed passwords, payment fields, or keystrokes.
 *   - NEVER transmits raw page HTML, body text, cookies, or browsing history.
 */

(() => {
  "use strict";
  if (globalThis.__linkshieldContentLoaded) return;
  globalThis.__linkshieldContentLoaded = true;

  const MULTI_PART_SUFFIXES = new Set([
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk",
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp",
    "co.kr", "or.kr", "co.nz", "org.nz", "co.za",
    "com.br", "org.br", "com.cn", "net.cn", "org.cn", "gov.cn",
    "com.tw", "com.hk", "com.sg", "com.mx", "com.ar", "com.tr",
    "co.in", "org.in", "gov.in", "ac.in", "co.id",
    "gouv.fr", "asso.fr", "nom.fr", "co.il", "org.il",
    "com.pl", "com.ua", "com.ru"
  ]);

  const BRAND_PATTERNS = [
    { id: "examplebank", regex: /\bexample\s*bank\b/i },
    { id: "paypal", regex: /\bpaypal\b/i },
    { id: "microsoft", regex: /\bmicrosoft\b/i },
    { id: "outlook", regex: /\boutlook\b/i },
    { id: "office 365", regex: /\boffice\s*365\b|\boffice365\b/i },
    { id: "google", regex: /\bgoogle\b/i },
    { id: "gmail", regex: /\bgmail\b/i },
    { id: "apple", regex: /\bapple(?:\s+id|\s+account)?\b/i },
    { id: "icloud", regex: /\bicloud\b/i },
    { id: "amazon", regex: /\bamazon\b/i },
    { id: "netflix", regex: /\bnetflix\b/i },
    { id: "facebook", regex: /\bfacebook\b/i },
    { id: "instagram", regex: /\binstagram\b/i },
    { id: "linkedin", regex: /\blinkedin\b/i },
    { id: "chase", regex: /\bchase(?:\s+bank)?\b/i },
    { id: "bankofamerica", regex: /\bbank\s+of\s+america\b/i },
    { id: "wellsfargo", regex: /\bwells\s+fargo\b/i },
    { id: "citibank", regex: /\bcitibank\b/i },
    { id: "hsbc", regex: /\bhsbc\b/i },
    { id: "barclays", regex: /\bbarclays?\b|\bbarclaycard\b/i },
    { id: "bnpparibas", regex: /\bbnp\s*paribas\b/i },
    { id: "societegenerale", regex: /\bsoci[eé]t[eé]\s*g[eé]n[eé]rale\b/i },
    { id: "creditagricole", regex: /\bcr[eé]dit\s*agricole\b/i },
    { id: "stripe", regex: /\bstripe\b/i },
    { id: "meta", regex: /\bmeta\b/i },
    { id: "laposte", regex: /\bla\s*poste\b|\blaposte\b|\bcolissimo\b/i },
    { id: "okta", regex: /\bokta\b/i },
    { id: "github", regex: /\bgithub\b/i },
    { id: "dropbox", regex: /\bdropbox\b/i },
    { id: "adobe", regex: /\badobe\b/i },
    { id: "docusign", regex: /\bdocusign\b/i },
    { id: "fedex", regex: /\bfedex\b/i },
    { id: "dhl", regex: /\bdhl\b/i },
    { id: "usps", regex: /\busps\b/i },
    { id: "coinbase", regex: /\bcoinbase\b/i },
    { id: "binance", regex: /\bbinance\b/i },
    { id: "steam", regex: /\bsteam\b/i },
    { id: "discord", regex: /\bdiscord\b/i },
    { id: "zoom", regex: /\bzoom\b/i }
  ];

  function isIpHost(host) {
    if (!host) return false;
    if (/^\d{1,3}(?:\.\d{1,3}){3}$/.test(host)) return true;
    if (host.includes(":")) return true;
    return false;
  }

  function getBaseDomain(hostname) {
    const clean = (hostname || "").toLowerCase().replace(/^\[|\]$/g, "").replace(/\.$/, "");
    if (!clean) return "";
    if (isIpHost(clean)) return clean;
    const parts = clean.split(".").filter(Boolean);
    if (parts.length <= 2) return clean;
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (MULTI_PART_SUFFIXES.has(lastTwo) && parts.length >= 3) {
      return `${parts[parts.length - 3]}.${lastTwo}`;
    }
    return lastTwo;
  }

  function detectPasswordField() {
    try {
      const inputs = document.querySelectorAll("input");
      for (const el of inputs) {
        const typeAttr = (el.getAttribute("type") || "").trim().toLowerCase();
        const acAttr = (el.getAttribute("autocomplete") || "").trim().toLowerCase();
        if (
          typeAttr === "password" ||
          acAttr === "current-password" ||
          acAttr === "new-password"
        ) {
          return true;
        }
      }
    } catch (_err) {
      return false;
    }
    return false;
  }

  function extractFormActionDomains(pageHost, pageBaseDomain) {
    const domains = [];
    const seen = new Set();
    try {
      const forms = document.querySelectorAll("form");
      for (const form of forms) {
        // Always use getAttribute to avoid DOM clobbering by <input name="action">
        const rawAction = (form.getAttribute("action") || "").trim();
        if (
          !rawAction ||
          rawAction.startsWith("#") ||
          /^(?:javascript|mailto|tel|data):/i.test(rawAction)
        ) {
          continue;
        }
        let resolved;
        try {
          resolved = new URL(rawAction, window.location.href);
        } catch (_err) {
          continue;
        }
        if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
          continue;
        }
        const targetHost = (resolved.hostname || "").toLowerCase().replace(/\.$/, "");
        if (!targetHost || targetHost === pageHost) {
          continue;
        }
        const targetBase = getBaseDomain(targetHost);
        if (pageBaseDomain && targetBase === pageBaseDomain) {
          continue;
        }
        if (!seen.has(targetHost)) {
          seen.add(targetHost);
          domains.push(targetHost);
        }
      }
    } catch (_err) {
      return [];
    }
    return domains;
  }

  function extractTitle() {
    try {
      return (document.title || "").trim().slice(0, 300);
    } catch (_err) {
      return "";
    }
  }

  function extractBrandHits(title) {
    const hits = [];
    const seen = new Set();
    try {
      const pieces = [title];
      const ogSiteName = document.querySelector('meta[property="og:site_name"]')?.getAttribute("content");
      if (ogSiteName) pieces.push(ogSiteName.trim().slice(0, 160));
      const appName = document.querySelector('meta[name="application-name"]')?.getAttribute("content");
      if (appName) pieces.push(appName.trim().slice(0, 160));

      const headings = document.querySelectorAll("header h1, [role='banner'] h1");
      for (let i = 0; i < headings.length && i < 2; i++) {
        const txt = (headings[i].textContent || "").trim();
        if (txt) pieces.push(txt.slice(0, 160));
      }
      const logos = document.querySelectorAll("header img[alt], [role='banner'] img[alt], form img[alt]");
      for (let i = 0; i < logos.length && i < 10; i++) {
        const alt = (logos[i].getAttribute("alt") || "").trim();
        if (alt) pieces.push(alt.slice(0, 100));
      }

      const corpus = pieces.filter(Boolean).join(" ");
      for (const brand of BRAND_PATTERNS) {
        if (brand.regex.test(corpus) && !seen.has(brand.id)) {
          seen.add(brand.id);
          hits.push(brand.id);
        }
      }
    } catch (_err) {
      return [];
    }
    return hits;
  }

  function countHiddenIframes() {
    let count = 0;
    try {
      const iframes = document.querySelectorAll("iframe");
      for (const frame of iframes) {
        if (frame.hasAttribute("hidden")) {
          count += 1;
          continue;
        }
        const widthAttr = (frame.getAttribute("width") || "").trim().replace(/px$/i, "");
        const heightAttr = (frame.getAttribute("height") || "").trim().replace(/px$/i, "");
        if (
          (/^\d+$/.test(widthAttr) && Number(widthAttr) <= 2) ||
          (/^\d+$/.test(heightAttr) && Number(heightAttr) <= 2)
        ) {
          count += 1;
          continue;
        }
        let hiddenByStyle = false;
        try {
          const style = window.getComputedStyle(frame);
          const opacity = parseFloat(style.opacity);
          if (
            style.display === "none" ||
            style.visibility === "hidden" ||
            (!Number.isNaN(opacity) && opacity === 0)
          ) {
            hiddenByStyle = true;
          } else {
            const rect = frame.getBoundingClientRect();
            if (rect.width <= 2 || rect.height <= 2) {
              hiddenByStyle = true;
            }
          }
        } catch (_err) {
          hiddenByStyle = false;
        }
        if (hiddenByStyle) {
          count += 1;
        }
      }
    } catch (_err) {
      return 0;
    }
    return count;
  }

  function computeOffdomainLinkRatio(pageBaseDomain) {
    let total = 0;
    let offdomain = 0;
    try {
      const links = document.querySelectorAll("a[href]");
      for (const link of links) {
        const rawHref = (link.getAttribute("href") || "").trim();
        if (
          !rawHref ||
          rawHref.startsWith("#") ||
          /^(?:javascript|mailto|tel|data):/i.test(rawHref)
        ) {
          continue;
        }
        let resolved;
        try {
          resolved = new URL(rawHref, window.location.href);
        } catch (_err) {
          continue;
        }
        if (resolved.protocol !== "http:" && resolved.protocol !== "https:") {
          continue;
        }
        const linkHost = (resolved.hostname || "").toLowerCase().replace(/\.$/, "");
        if (!linkHost) continue;
        total += 1;
        const linkBase = getBaseDomain(linkHost);
        if (pageBaseDomain && linkBase && linkBase !== pageBaseDomain) {
          offdomain += 1;
        }
      }
    } catch (_err) {
      return 0.0;
    }
    if (total === 0) return 0.0;
    const ratio = offdomain / total;
    return Math.max(0.0, Math.min(1.0, Number(ratio.toFixed(4))));
  }

  function extractContentSignals() {
    const pageHost = (window.location.hostname || "").toLowerCase().replace(/\.$/, "");
    const pageBaseDomain = getBaseDomain(pageHost);
    const title = extractTitle();

    return {
      has_password_field: detectPasswordField(),
      form_action_domains: extractFormActionDomains(pageHost, pageBaseDomain),
      title,
      brand_hits: extractBrandHits(title),
      hidden_iframes: countHiddenIframes(),
      offdomain_link_ratio: computeOffdomainLinkRatio(pageBaseDomain)
    };
  }

  function sendInitialSignals() {
    if (typeof chrome === "undefined" || !chrome.runtime || !chrome.runtime.sendMessage) {
      return;
    }
    try {
      const content = extractContentSignals();
      chrome.runtime.sendMessage(
        {
          type: "LINKSHIELD_CONTENT_SIGNALS",
          url: window.location.href,
          content
        },
        () => {
          // Ignore unchecked runtime.lastError if service worker is inactive
          void chrome.runtime.lastError;
        }
      );
    } catch (_err) {
      // Never break host page execution
    }
  }

  if (typeof chrome !== "undefined" && chrome.runtime && chrome.runtime.onMessage) {
    chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
      if (
        message &&
        (message.type === "LINKSHIELD_GET_SIGNALS" || message.type === "COLLECT_SIGNALS")
      ) {
        sendResponse({
          ok: true,
          url: window.location.href,
          content: extractContentSignals()
        });
      }
    });
  }

  sendInitialSignals();
})();
