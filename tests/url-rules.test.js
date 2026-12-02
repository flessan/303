const test = require("node:test");
const assert = require("node:assert/strict");
const { parseCandidate } = require("../url-rules.js");

test("adds HTTPS to a bare domain", () => {
  const result = parseCandidate("example.id");
  assert.equal(result.valid, true);
  assert.equal(result.submissionUrl, "https://example.id");
  assert.equal(result.normalized, "example.id");
});

test("normalizes scheme, www, host case, query, fragment, and trailing slash", () => {
  const first = parseCandidate("https://www.Example.COM/path/Case/?utm_source=feed#top");
  const second = parseCandidate("http://example.com/path/Case");
  assert.equal(first.valid, true);
  assert.equal(first.normalized, "example.com/path/Case");
  assert.equal(first.normalized, second.normalized);
  assert.equal(first.submissionUrl, "https://www.Example.COM/path/Case/?utm_source=feed#top");
});

test("keeps path case significant", () => {
  const lower = parseCandidate("example.com/report");
  const upper = parseCandidate("example.com/Report");
  assert.equal(lower.valid, true);
  assert.equal(upper.valid, true);
  assert.notEqual(lower.normalized, upper.normalized);
});

test("rejects non-HTTP schemes, credentials, and explicit ports", () => {
  assert.equal(parseCandidate("ftp://example.com").valid, false);
  assert.equal(parseCandidate("https://user:secret@example.com").valid, false);
  assert.equal(parseCandidate("https://example.com:443").valid, false);
  assert.equal(parseCandidate("https://example.com:8443/path").valid, false);
});

test("rejects IP addresses and localhost", () => {
  assert.equal(parseCandidate("https://127.0.0.1").valid, false);
  assert.equal(parseCandidate("https://999.999.999.999").valid, false);
  assert.equal(parseCandidate("http://[::1]").valid, false);
  assert.equal(parseCandidate("http://localhost").valid, false);
  assert.equal(parseCandidate("https://test.localhost").valid, false);
});

test("rejects whitespace and URLs longer than the competition limit", () => {
  assert.equal(parseCandidate("https://example.com/has space").valid, false);
  assert.equal(parseCandidate("https://example.com/" + "x".repeat(300)).valid, false);
});

test("preserves the participant URL while normalizing only its duplicate key", () => {
  const result = parseCandidate("HTTP://WWW.Example.ID/");
  assert.equal(result.valid, true);
  assert.equal(result.submissionUrl, "HTTP://WWW.Example.ID/");
  assert.equal(result.normalized, "example.id");
});

test("preserves query and fragment in the submitted URL but excludes them from the duplicate key", () => {
  const result = parseCandidate("https://example.id/path?campaign=one#section");
  assert.equal(result.valid, true);
  assert.equal(result.submissionUrl, "https://example.id/path?campaign=one#section");
  assert.equal(result.normalized, "example.id/path");
});
