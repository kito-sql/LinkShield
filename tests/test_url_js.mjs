/*
 * Owner: Student A (Browser Extension & Page Signals)
 *
 * Parity test runner verifying extension/lib/urlFeatures.js matches every
 * shared Contract I6 vector in testvectors/url_features.json.
 * Run with: node --test tests/test_url_js.mjs
 */

import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

import { extractUrlFeatures, isIpv4 } from "../extension/lib/urlFeatures.js";

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const vectorsPath = path.resolve(__dirname, "..", "testvectors", "url_features.json");

const raw = JSON.parse(fs.readFileSync(vectorsPath, "utf-8"));
const vectors = Array.isArray(raw) ? raw : raw.vectors || [];

test("testvectors/url_features.json contains vectors", () => {
  assert.ok(vectors.length > 0, "Expected at least one test vector in url_features.json");
});

for (const vec of vectors) {
  test(`I6 vector [${vec.id}]: ${vec.description}`, () => {
    const actual = extractUrlFeatures(vec.url);
    for (const [field, expectedVal] of Object.entries(vec.expected)) {
      assert.deepStrictEqual(
        actual[field],
        expectedVal,
        `Mismatch for vector "${vec.id}" field "${field}" on URL "${vec.url}"`
      );
    }
  });
}

test("Decimal IPv4 literal (2130706433) resolves to 127.0.0.1 and is_ip=true", () => {
  const actual = extractUrlFeatures("http://2130706433/login");
  assert.equal(actual.is_ip, true);
  assert.equal(actual.host, "127.0.0.1");
  assert.equal(actual.registered_domain, "127.0.0.1");
  assert.equal(actual.suspicious_keywords, true);
  assert.equal(actual.http_no_https, true);
  assert.equal(actual.suspicious_tld, false);
});

test("Hexadecimal IPv4 literal (0x7f000001) resolves to 127.0.0.1 and is_ip=true", () => {
  const actual = extractUrlFeatures("http://0x7f000001/login");
  assert.equal(actual.is_ip, true);
  assert.equal(actual.host, "127.0.0.1");
  assert.equal(actual.registered_domain, "127.0.0.1");
  assert.equal(actual.suspicious_keywords, true);
  assert.equal(actual.http_no_https, true);
});

test("Octal IPv4 literal (0177.0.0.1) resolves to 127.0.0.1 and is_ip=true", () => {
  const actual = extractUrlFeatures("http://0177.0.0.1/login");
  assert.equal(actual.is_ip, true);
  assert.equal(actual.host, "127.0.0.1");
  assert.equal(actual.registered_domain, "127.0.0.1");
  assert.equal(actual.suspicious_keywords, true);
  assert.equal(actual.http_no_https, true);
});

test("Public decimal/hex/octal IPv4 literals (198.51.100.1) set is_ip=true", () => {
  for (const url of [
    "https://3325256705/portal",
    "https://0xc6336401/portal",
    "https://0306.0063.0144.0001/portal"
  ]) {
    const actual = extractUrlFeatures(url);
    assert.equal(actual.is_ip, true, `Expected is_ip=true for ${url}`);
    assert.equal(actual.host, "198.51.100.1", `Expected canonical host for ${url}`);
    assert.equal(actual.registered_domain, "198.51.100.1");
    assert.equal(actual.http_no_https, false);
  }
});

test("Numeric-label domain (2130706433.com) is not treated as IPv4", () => {
  const actual = extractUrlFeatures("https://2130706433.com/home");
  assert.equal(actual.is_ip, false);
  assert.equal(actual.host, "2130706433.com");
  assert.equal(actual.registered_domain, "2130706433.com");
});

test("Out-of-range >32-bit IPv4 literal (4294967296) is rejected as invalid", () => {
  assert.throws(() => extractUrlFeatures("http://4294967296/login"));
  assert.equal(isIpv4("4294967296"), false);
  assert.equal(isIpv4("088.0.0.1"), false);
  assert.equal(isIpv4("2130706433"), true);
  assert.equal(isIpv4("0x7f000001"), true);
  assert.equal(isIpv4("0177.0.0.1"), true);
});
