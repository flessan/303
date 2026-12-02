(() => {
  "use strict";

  const MAX_URL_LENGTH = 300;

  function isIpAddress(hostname) {
    // Reject IPv4-looking literals (including malformed dotted decimal forms)
    // and any colon-containing host, which covers IPv6 literals.
    return /^(?:\d{1,3}\.){3}\d{1,3}$/.test(hostname) || hostname.includes(":");
  }

  function parseCandidate(input) {
    const original = String(input || "").trim();
    if (!original) return { valid: false, reason: "Empty line" };
    if (original.length > MAX_URL_LENGTH) return { valid: false, reason: "Longer than 300 characters" };
    if (/\s/.test(original)) return { valid: false, reason: "Whitespace inside URL" };

    let value = original;
    if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(value)) value = "https://" + value;
    if (!/^https?:\/\//i.test(value)) return { valid: false, reason: "Only HTTP or HTTPS is accepted" };

    const authorityMatch = value.match(/^https?:\/\/([^/?#]*)/i);
    if (!authorityMatch || !authorityMatch[1]) return { valid: false, reason: "Missing hostname" };
    const authority = authorityMatch[1];
    if (authority.includes("@")) return { valid: false, reason: "Usernames and passwords are not allowed" };
    if (authority.includes(":")) return { valid: false, reason: "Explicit ports and IP address literals are not allowed" };

    let url;
    try { url = new URL(value); }
    catch (error) { return { valid: false, reason: "Invalid URL format" }; }

    if (url.protocol !== "http:" && url.protocol !== "https:") return { valid: false, reason: "Only HTTP or HTTPS is accepted" };
    if (url.username || url.password) return { valid: false, reason: "Usernames and passwords are not allowed" };
    if (url.port) return { valid: false, reason: "Ports are not allowed" };

    const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
    if (!hostname || hostname === "localhost" || hostname.endsWith(".localhost") ||
        hostname.endsWith(".local") || hostname.endsWith(".internal")) {
      return { valid: false, reason: "Localhost or local hostnames are not allowed" };
    }
    if (isIpAddress(hostname) || /^\[.*\]$/.test(hostname)) {
      return { valid: false, reason: "IP addresses are not allowed" };
    }
    if (!hostname.includes(".") || hostname.length > 253 || hostname.split(".").some((part) =>
      !part || part.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(part)
    )) {
      return { valid: false, reason: "Hostname does not look like a public domain" };
    }

    const normalizedHost = hostname.replace(/^www\./i, "");
    let path = url.pathname || "";
    if (path === "/") path = "";
    else path = path.replace(/\/+$/, "");

    const normalized = normalizedHost + path;
    // Keep the participant's actual link intact for submission; only the
    // comparison key is normalized according to the competition rules.
    const submissionUrl = value;
    if (submissionUrl.length > MAX_URL_LENGTH) {
      return { valid: false, reason: "Submission URL exceeds 300 characters after adding its scheme" };
    }

    return { valid: true, original, submissionUrl, normalized, hostname: normalizedHost };
  }

  const api = { MAX_URL_LENGTH, parseCandidate };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (typeof globalThis !== "undefined") globalThis.FieldkitUrl = api;
})();
