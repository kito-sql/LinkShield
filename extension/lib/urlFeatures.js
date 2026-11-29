/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * What this file does:
 *   Mirrors Student B's URL structural checks (Contract I6) in pure zero-dependency
 *   JavaScript for quick local preview in extension/background.js and parity testing
 *   via `node --test tests/test_url_js.mjs`.
 *
 * Important rule:
 *   NEVER implement a separate risk score here. backend/phishcore is the sole
 *   scoring authority.
 */

const MULTI_PART_PUBLIC_SUFFIXES = new Set([
  "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "net.uk", "sch.uk", "ltd.uk", "plc.uk",
  "com.au", "net.au", "org.au", "edu.au", "gov.au", "asn.au", "id.au",
  "co.jp", "ne.jp", "or.jp", "ac.jp", "ad.jp", "ed.jp", "go.jp", "gr.jp", "lg.jp",
  "co.kr", "ne.kr", "or.kr", "re.kr", "pe.kr", "go.kr", "mil.kr", "ac.kr",
  "co.nz", "net.nz", "org.nz", "ac.nz", "govt.nz", "geek.nz", "gen.nz",
  "co.za", "org.za", "net.za", "gov.za", "ac.za",
  "com.br", "org.br", "net.br", "gov.br", "edu.br", "mil.br",
  "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
  "com.tw", "org.tw", "net.tw", "edu.tw", "gov.tw",
  "com.hk", "org.hk", "net.hk", "edu.hk", "gov.hk",
  "com.sg", "org.sg", "net.sg", "edu.sg", "gov.sg",
  "com.mx", "org.mx", "net.mx", "edu.mx", "gob.mx",
  "com.ar", "org.ar", "net.ar", "edu.ar", "gob.ar",
  "com.tr", "org.tr", "net.tr", "edu.tr", "gov.tr", "biz.tr", "info.tr",
  "co.in", "org.in", "net.in", "gov.in", "ac.in", "edu.in", "res.in",
  "co.id", "or.id", "web.id", "ac.id", "go.id", "sch.id",
  "gouv.fr", "asso.fr", "nom.fr", "tm.fr", "com.fr",
  "co.il", "org.il", "net.il", "ac.il", "gov.il", "muni.il",
  "com.pl", "org.pl", "net.pl", "gov.pl", "edu.pl",
  "com.ua", "org.ua", "net.ua", "gov.ua", "edu.ua",
  "com.ru", "org.ru", "net.ru", "edu.ru", "gov.ru",
  "com.es", "org.es", "nom.es", "edu.es", "gob.es",
  "co.th", "or.th", "in.th", "ac.th", "go.th",
  "com.my", "org.my", "net.my", "edu.my", "gov.my",
  "com.ph", "org.ph", "net.ph", "edu.ph", "gov.ph",
  "com.vn", "org.vn", "net.vn", "edu.vn", "gov.vn",
  "co.ke", "or.ke", "ac.ke", "go.ke",
  "com.ng", "org.ng", "edu.ng", "gov.ng",
  "com.eg", "org.eg", "edu.eg", "gov.eg"
]);

export const SUSPICIOUS_TLDS = new Set([
  "tk", "ml", "ga", "cf", "gq",
  "xyz", "top", "club", "work", "click", "link", "info", "biz",
  "online", "site", "website", "space", "icu", "vip", "cyou",
  "buzz", "rest", "cam", "cfd", "sbs", "zip", "mov"
]);

export const SUSPICIOUS_KEYWORDS = new Set([
  "login", "signin", "verify", "verification", "update", "secure",
  "security", "account", "confirm", "banking", "password", "passwd",
  "auth", "authenticate", "webscr", "suspend", "suspended", "recover",
  "unlock", "billing", "invoice", "wallet"
]);

const SCRIPT_MATCHERS = [
  ["LATIN", /\p{Script=Latin}/u],
  ["CYRILLIC", /\p{Script=Cyrillic}/u],
  ["GREEK", /\p{Script=Greek}/u],
  ["ARMENIAN", /\p{Script=Armenian}/u],
  ["HEBREW", /\p{Script=Hebrew}/u],
  ["ARABIC", /\p{Script=Arabic}/u],
  ["DEVANAGARI", /\p{Script=Devanagari}/u],
  ["HAN", /\p{Script=Han}/u],
  ["HIRAGANA", /\p{Script=Hiragana}/u],
  ["KATAKANA", /\p{Script=Katakana}/u],
  ["HANGUL", /\p{Script=Hangul}/u],
  ["THAI", /\p{Script=Thai}/u],
  ["GEORGIAN", /\p{Script=Georgian}/u]
];

function parseIpv4Part(part) {
  if (/^0[xX][0-9a-fA-F]+$/.test(part)) {
    return Number.parseInt(part, 16);
  }
  if (/^0[0-7]+$/.test(part)) {
    return Number.parseInt(part, 8);
  }
  if (/^(0|[1-9]\d*)$/.test(part)) {
    return Number.parseInt(part, 10);
  }
  return NaN;
}

export function isIpv4(host) {
  if (typeof host !== "string" || !host) return false;
  const clean = host.toLowerCase().replace(/\.$/, "");
  if (!clean) return false;
  const parts = clean.split(".");
  if (parts.length < 1 || parts.length > 4) return false;

  const values = parts.map(parseIpv4Part);
  if (values.some((v) => !Number.isFinite(v) || v < 0)) return false;

  for (let i = 0; i < values.length - 1; i++) {
    if (values[i] > 255) return false;
  }
  const maxLast = 256 ** (5 - values.length) - 1;
  return values[values.length - 1] <= maxLast;
}

function isIpv6(host) {
  if (!host.includes(":")) return false;
  try {
    const u = new URL(`http://[${host}]/`);
    return u.hostname.startsWith("[");
  } catch (_err) {
    return false;
  }
}

function charScript(ch) {
  if (!/\p{Letter}/u.test(ch)) return null;
  for (const [name, regex] of SCRIPT_MATCHERS) {
    if (regex.test(ch)) return name;
  }
  return "OTHER";
}

function hasPunycodeOrMixedScript(rawHost) {
  if (!rawHost) return false;
  for (const label of rawHost.split(".")) {
    if (!label) continue;
    if (label.toLowerCase().startsWith("xn--")) {
      return true;
    }
    const scripts = new Set();
    for (const ch of label) {
      const script = charScript(ch);
      if (script !== null) {
        scripts.add(script);
      }
    }
    if (scripts.size > 1) {
      return true;
    }
  }
  return false;
}

function splitRegisteredDomain(host, isIp) {
  if (!host) {
    return { registeredDomain: "", subdomainDepth: 0, suffix: "" };
  }
  if (isIp) {
    return { registeredDomain: host, subdomainDepth: 0, suffix: "" };
  }
  const clean = host.toLowerCase().replace(/\.$/, "");
  const parts = clean.split(".").filter(Boolean);
  if (parts.length < 2) {
    return { registeredDomain: clean, subdomainDepth: 0, suffix: "" };
  }

  let suffixLen = 1;
  if (parts.length >= 3) {
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    if (MULTI_PART_PUBLIC_SUFFIXES.has(lastTwo)) {
      suffixLen = 2;
    }
  }

  const suffix = parts.slice(parts.length - suffixLen).join(".");
  const regIndex = parts.length - suffixLen - 1;
  if (regIndex < 0) {
    return { registeredDomain: clean, subdomainDepth: 0, suffix };
  }

  const registeredDomain = parts.slice(regIndex).join(".");
  const subdomainDepth = regIndex;
  return { registeredDomain, subdomainDepth, suffix };
}

export function extractUrlFeatures(rawUrl) {
  const input = typeof rawUrl === "string" ? rawUrl.trim() : "";
  if (!input) {
    throw new Error("URL must be a non-empty string.");
  }

  // Extract raw authority before URL normalization so we detect '@' and raw mixed-script characters
  const schemeMatch = input.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):\/\/(.*)$/);
  const rawScheme = schemeMatch ? schemeMatch[1].toLowerCase() : "";
  const afterScheme = schemeMatch ? schemeMatch[2] : input;
  const rawAuthority = afterScheme.split(/[/?#]/, 1)[0];
  const hasAtSymbol = rawAuthority.includes("@");
  const rawHostPort = hasAtSymbol
    ? rawAuthority.slice(rawAuthority.lastIndexOf("@") + 1)
    : rawAuthority;
  let rawHost = rawHostPort;
  if (rawHost.startsWith("[") && rawHost.includes("]")) {
    rawHost = rawHost.slice(1, rawHost.indexOf("]"));
  } else if (rawHost.split(":").length === 2) {
    rawHost = rawHost.split(":", 1)[0];
  }
  rawHost = rawHost.toLowerCase().replace(/\.$/, "");

  const parsed = new URL(input);
  const scheme = (parsed.protocol || rawScheme).replace(/:$/, "").toLowerCase();
  let host = (parsed.hostname || "").toLowerCase().replace(/\.$/, "");
  if (host.startsWith("[") && host.endsWith("]")) {
    host = host.slice(1, -1);
  }

  const isIp = isIpv4(host) || isIpv6(host);
  const { registeredDomain, subdomainDepth, suffix } = splitRegisteredDomain(host, isIp);
  const punycodeOrMixed = hasPunycodeOrMixedScript(rawHost || host);
  const deepSubdomainsGt3 = subdomainDepth > 3;

  const pathQuery = parsed.search
    ? `${parsed.pathname || ""}${parsed.search}`
    : (parsed.pathname || "");
  const tokenSource = `${host} ${pathQuery}`.toLowerCase();
  const tokens = tokenSource.split(/[^a-z0-9]+/).filter(Boolean);
  const suspiciousKeywords = tokens.some((tok) => SUSPICIOUS_KEYWORDS.has(tok));

  const urlLengthGt75 = input.length > 75;
  const lastLabel = suffix ? suffix.split(".").pop() : "";
  const suspiciousTld =
    !isIp && Boolean(suffix) && (SUSPICIOUS_TLDS.has(suffix) || SUSPICIOUS_TLDS.has(lastLabel));
  const httpNoHttps = scheme === "http";

  return {
    scheme,
    host,
    registered_domain: registeredDomain,
    is_ip: isIp,
    has_at_symbol: hasAtSymbol,
    has_punycode_or_mixed_script: punycodeOrMixed,
    subdomain_depth: subdomainDepth,
    deep_subdomains_gt3: deepSubdomainsGt3,
    suspicious_keywords: suspiciousKeywords,
    url_length_gt75: urlLengthGt75,
    suspicious_tld: suspiciousTld,
    http_no_https: httpNoHttps
  };
}
