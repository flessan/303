const test = require("node:test");
const assert = require("node:assert/strict");
const { extractUrls, parseSeed, rootDomain, domainFromValue, analyzeSeeds } = require("../discovery-core.js");

test("extracts chat URLs", () => {
  assert.deepEqual(extractUrls("Thio: https://one.example/path?x=1.\nNext https://two.example/a)."), ["https://one.example/path?x=1", "https://two.example/a"]);
});
test("accepts long seed URLs", () => {
  assert.equal(parseSeed("https://example.com/?ttclid=" + "a".repeat(500)).valid, true);
});
test("rejects local, IP, credential and explicit-port targets", () => {
  assert.equal(parseSeed("http://localhost").valid, false);
  assert.equal(parseSeed("http://127.0.0.1").valid, false);
  assert.equal(parseSeed("https://user:pass@example.com").valid, false);
  assert.equal(parseSeed("https://example.com:8443").valid, false);
});
test("respects tenant hosting boundaries and multi-label suffixes", () => {
  assert.equal(rootDomain("tenant-a.pages.dev"), "tenant-a.pages.dev");
  assert.equal(rootDomain("shop.example.co.id"), "example.co.id");
  assert.equal(rootDomain("sub.example.com"), "example.com");
});
test("unwraps encoded URLs and bare domains", () => {
  assert.equal(domainFromValue("https%3A%2F%2Flanding.example.net%2Foffer").host, "landing.example.net");
  assert.equal(domainFromValue("b7r.swiftjosnode.com").host, "b7r.swiftjosnode.com");
});
test("does not treat arbitrary tracking-token fragments as domains", () => {
  assert.equal(domainFromValue("opaque-click-token,com.worlddance.drama,video"), null);
});

test("finds redirect and referral domains", () => {
  const seeds = [
    parseSeed("https://ad.example.org/?redirect=https%3A%2F%2Flanding.example.net%2Fpromo&from=source.example"),
    parseSeed("https://campaign.example.com/?utm_campaign=summer")
  ];
  const byDomain = new Map(analyzeSeeds(seeds).findings.map((item) => [item.domain, item]));
  assert.equal(byDomain.get("landing.example.net").signals[0].type, "redirect");
  assert.equal(byDomain.get("source.example").signals[0].type, "referral");
});
test("correlates shared campaign IDs but ignores click IDs", () => {
  const seeds = [
    parseSeed("https://first.example/?utm_campaign=shared&ttclid=click-one"),
    parseSeed("https://second.example/?utm_campaign=shared&ttclid=click-two")
  ];
  const findings = analyzeSeeds(seeds).findings;
  assert.ok(findings.find((item) => item.domain === "second.example").signals.some((signal) => signal.type === "shared-campaign"));
  assert.equal(findings.some((item) => item.domain === "click-one"), false);
});

test("preserves a full redirect target URL for lead export", () => {
  const seed = parseSeed("https://tracker.example/?redirect=https%3A%2F%2Flanding.example.net%2Foffer%3Fcampaign%3Done");
  const finding = analyzeSeeds([seed]).findings.find((item) => item.domain === "landing.example.net");
  assert.equal(finding.url, "https://landing.example.net/offer?campaign=one");
});

test("rejects non-http schemes, credentials, ports and whitespace in embedded values", () => {
  assert.equal(domainFromValue("ftp://landing.example.net"), null);
  assert.equal(domainFromValue("https://user:secret@landing.example.net"), null);
  assert.equal(domainFromValue("https://landing.example.net:8443"), null);
  assert.equal(domainFromValue("landing.example.net extra"), null);
});
