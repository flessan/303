(() => {
  "use strict";
  const URL_PATTERN = /https?:\/\/[^\s<>"']+/gi;
  const TRAILING_PUNCTUATION = /[.,;:!?)}\]]+$/;
  const REDIRECT_KEYS = new Set(["url","u","target","dest","destination","redirect","redirect_url","redirect_uri","next","continue","link","out","to","return","return_to"]);
  const REFERRAL_KEYS = new Set(["from","source","origin","ref","referrer","publisher","utm_source","traffic_source"]);
  const CAMPAIGN_KEYS = new Set(["utm_campaign","utm_id","campaign","campaign_id","aff_id","affiliate_id"]);
  const CLICK_KEYS = new Set(["ttclid","fbclid","gclid","gaid","click_id","clickid","opera_click_id","uuid"]);
  const SHARED_HOSTING_SUFFIXES = ["pages.dev","workers.dev","github.io","vercel.app","netlify.app","web.app","firebaseapp.com","blogspot.com","wordpress.com","cloudfront.net","herokuapp.com","azurewebsites.net","onrender.com","fly.dev","glitch.me","repl.co","surge.sh","wixsite.com","weebly.com","myshopify.com"];
  const MULTI_LABEL_SUFFIXES = ["co.id","web.id","or.id","ac.id","go.id","sch.id","com.au","net.au","org.au","co.uk","org.uk","ac.uk","com.br","net.br","org.br","co.jp","ne.jp","com.sg","com.my","com.ph","co.nz","co.za","com.tr","com.mx"];
  function cleanUrlCandidate(value) { return String(value || "").trim().replace(TRAILING_PUNCTUATION, ""); }
  function extractUrls(text) {
    const matches = String(text || "").match(URL_PATTERN) || [];
    const urls = matches.map(cleanUrlCandidate).filter(Boolean);
    if (urls.length) return [...new Set(urls)];
    return [...new Set(String(text || "").split(/\r?\n/).map((line) => line.trim()).filter((line) => line && !/\s/.test(line) && /^(?:[a-z0-9-]+\.)+[a-z]{2,}(?:[/:?#].*)?$/i.test(line)).map((line) => "https://" + line))];
  }
  function isPublicDomain(host) {
    const value = String(host || "").toLowerCase().replace(/^\*\./, "").replace(/\.$/, "");
    if (!value || value.length > 253 || value.includes(":") || value === "localhost" || value.endsWith(".localhost") || value.endsWith(".local") || value.endsWith(".internal")) return false;
    if (/^(?:\d{1,3}\.){3}\d{1,3}$/.test(value)) return false;
    const labels = value.split(".");
    return labels.length >= 2 && labels.every((label) => label.length > 0 && label.length <= 63 && /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(label));
  }
  function parseSeed(raw) {
    const original = cleanUrlCandidate(raw);
    if (!original) return { valid: false, reason: "URL kosong" };
    if (/\s/.test(original)) return { valid: false, reason: "Ada spasi di dalam URL" };
    const input = /^[a-z][a-z0-9+.-]*:\/\//i.test(original) ? original : "https://" + original;
    let url;
    try { url = new URL(input); } catch (error) { return { valid: false, reason: "Format URL tidak valid" }; }
    if (!["http:","https:"].includes(url.protocol)) return { valid: false, reason: "Hanya HTTP/HTTPS yang didukung" };
    if (url.username || url.password) return { valid: false, reason: "URL dengan kredensial ditolak" };
    if (url.port) return { valid: false, reason: "URL dengan port eksplisit ditolak" };
    const host = url.hostname.toLowerCase().replace(/\.$/, "");
    if (!isPublicDomain(host)) return { valid: false, reason: "Hostname bukan domain publik yang valid" };
    return { valid: true, original, url: url.href, host, root: rootDomain(host), params: [...url.searchParams.entries()] };
  }
  function rootDomain(host) {
    const value = String(host || "").toLowerCase().replace(/^\*\./, "");
    if (SHARED_HOSTING_SUFFIXES.some((suffix) => value === suffix || value.endsWith("." + suffix))) return value;
    const labels = value.split(".");
    if (labels.length <= 2) return value;
    const lastTwo = labels.slice(-2).join(".");
    const lastThree = labels.slice(-3).join(".");
    return MULTI_LABEL_SUFFIXES.includes(lastTwo) ? lastThree : lastTwo;
  }
  function decodeRepeated(value) {
    let current = String(value || "");
    for (let i = 0; i < 3; i += 1) {
      try { const decoded = decodeURIComponent(current.replace(/\+/g, "%20")); if (decoded === current) break; current = decoded; }
      catch (error) { break; }
    }
    return current;
  }
  function domainFromValue(value) {
    const decoded = decodeRepeated(value).trim().replace(/^['"]|['"]$/g, "");
    if (!decoded || /\s/.test(decoded) || decoded.includes(",")) return null;
    const candidate = decoded;
    const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(candidate);
    if (hasScheme && !/^https?:\/\//i.test(candidate)) return null;
    let parsed;
    try {
      parsed = new URL(hasScheme ? candidate : "https://" + candidate);
    } catch (error) {
      return null;
    }
    if (!["http:", "https:"].includes(parsed.protocol) || parsed.username || parsed.password || parsed.port) return null;
    const host = parsed.hostname.toLowerCase().replace(/\.$/, "");
    if (!isPublicDomain(host)) return null;
    return {
      host,
      url: hasScheme ? parsed.href : "https://" + candidate,
      decoded
    };
  }
  function analyzeSeeds(seeds) {
    const findings = new Map(), sharedCampaigns = new Map(), patterns = [];
    function addFinding(domain, signal) {
      if (!domain || domain === signal.seed) return;
      if (!findings.has(domain)) findings.set(domain, { id: domain, domain, url: signal.targetUrl || "https://" + domain, confidence: 0, signals: [], sources: [], seedDomains: [] });
      const item = findings.get(domain);
      if (signal.targetUrl && item.url === "https://" + domain) item.url = signal.targetUrl;
      if (!item.signals.some((entry) => entry.type === signal.type && entry.seed === signal.seed && entry.detail === signal.detail)) item.signals.push(signal);
      item.confidence = Math.max(item.confidence, signal.score || 0);
      if (signal.seed && !item.seedDomains.includes(signal.seed)) item.seedDomains.push(signal.seed);
      if (signal.source && !item.sources.includes(signal.source)) item.sources.push(signal.source);
    }
    for (const seed of seeds) {
      const url = new URL(seed.url), path = url.pathname.toLowerCase();
      if (/roibest|install|download|lp-all|landing|click|track/.test(path)) patterns.push({ seed: seed.host, label: "Pola landing / install / tracking", detail: url.pathname });
      for (const [rawKey, rawValue] of seed.params) {
        const key = rawKey.toLowerCase();
        if (!rawValue) continue;
        const candidate = domainFromValue(rawValue);
        if (candidate && candidate.host !== seed.host) {
          if (REDIRECT_KEYS.has(key)) addFinding(candidate.host, { type: "redirect", label: "URL tujuan / redirect", detail: "Parameter " + rawKey + " menunjuk ke domain lain.", seed: seed.host, score: 88, source: seed.url, targetUrl: candidate.url });
          else if (REFERRAL_KEYS.has(key)) addFinding(candidate.host, { type: "referral", label: "Jejak referral / sumber trafik", detail: "Parameter " + rawKey + " berisi hostname eksternal. Ini belum membuktikan afiliasi.", seed: seed.host, score: 62, source: seed.url, targetUrl: candidate.url });
          else addFinding(candidate.host, { type: "embedded", label: "Domain tertanam di parameter", detail: "Parameter " + rawKey + " memuat hostname lain.", seed: seed.host, score: 52, source: seed.url, targetUrl: candidate.url });
        }
        if (CAMPAIGN_KEYS.has(key) && !CLICK_KEYS.has(key)) {
          const value = decodeRepeated(rawValue).trim().toLowerCase();
          if (value.length >= 3 && value.length <= 120) {
            const fingerprint = key + ":" + value;
            if (!sharedCampaigns.has(fingerprint)) sharedCampaigns.set(fingerprint, []);
            sharedCampaigns.get(fingerprint).push(seed.host);
          }
        }
      }
    }
    for (const [fingerprint, domains] of sharedCampaigns.entries()) {
      const unique = [...new Set(domains)];
      if (unique.length < 2) continue;
      const key = fingerprint.split(":")[0];
      for (const source of unique) for (const candidate of unique) if (source !== candidate) addFinding(candidate, { type: "shared-campaign", label: "Parameter campaign sama", detail: "Beberapa seed memakai nilai " + key + " yang sama. Korelasi ini perlu diverifikasi.", seed: source, score: 58, source: "Korelasi lokal antar seed", targetUrl: "https://" + candidate });
    }
    return { findings: [...findings.values()].map((item) => ({ ...item, signals: item.signals.sort((a,b) => b.score - a.score) })).sort((a,b) => b.confidence - a.confidence || a.domain.localeCompare(b.domain)), patterns };
  }
  const api = { extractUrls, parseSeed, rootDomain, isPublicDomain, domainFromValue, analyzeSeeds };
  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (typeof globalThis !== "undefined") globalThis.FieldkitDiscovery = api;
})();
