(function () {
  "use strict";

  const STORAGE_KEY = "303-signal-hunt-v1";
  const MAX_SEEDS = 8;
  const MAX_CT_LOOKUPS = 8;
  const $ = (selector) => document.querySelector(selector);
  const state = {
    seeds: [], findings: [], patterns: [], dns: [], leads: [],
    busy: false, toastTimer: null
  };
  const els = {
    seedInput: $("#seed-input"),
    seedCount: $("#seed-count"),
    feedback: $("#seed-feedback"),
    discoverBtn: $("#discover-btn"),
    findings: $("#finding-list"),
    pivots: $("#pivot-links"),
    discoveryLog: $("#discovery-log"),
    leadList: $("#lead-list")
  };

  function escapeHtml(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (char) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[char]);
  }

  function makeId() {
    return window.crypto && window.crypto.randomUUID
      ? window.crypto.randomUUID()
      : "lead-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 8);
  }

  function toast(message, error) {
    const node = $("#toast");
    node.textContent = message;
    node.classList.toggle("error", Boolean(error));
    node.classList.add("show");
    window.clearTimeout(state.toastTimer);
    state.toastTimer = window.setTimeout(() => node.classList.remove("show"), 2900);
  }

  function saveState() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({ version: 1, leads: state.leads }));
      return true;
    } catch (error) {
      toast("Storage browser penuh. Export backup dulu.", true);
      return false;
    }
  }

  function getDomain(value) {
    try { return new URL(value).hostname.toLowerCase(); }
    catch (error) { return ""; }
  }

  function loadState() {
    try {
      const saved = JSON.parse(localStorage.getItem(STORAGE_KEY) || "null");
      if (saved && saved.version === 1 && Array.isArray(saved.leads)) {
        state.leads = saved.leads;
      } else {
        const legacy = JSON.parse(localStorage.getItem("303-fieldkit-v1") || "[]");
        if (Array.isArray(legacy)) {
          state.leads = legacy.filter((item) => item && (item.submissionUrl || item.url)).map((item) => ({
            id: item.id || makeId(),
            url: item.submissionUrl || item.url,
            domain: getDomain(item.submissionUrl || item.url),
            addedAt: item.createdAt || new Date().toISOString(),
            source: "Migrated from 303 Fieldkit",
            evidence: item.evidence || "",
            status: item.status === "excluded" ? "excluded" : "saved"
          })).filter((item) => item.domain);
          saveState();
        }
      }
    } catch (error) {
      state.leads = [];
    }
  }

  function parseInput() {
    const rawUrls = window.FieldkitDiscovery.extractUrls(els.seedInput.value);
    const parsed = rawUrls.map((item) => window.FieldkitDiscovery.parseSeed(item));
    const invalid = parsed.filter((item) => !item.valid);
    const seeds = parsed.filter((item) => item.valid);
    const seen = new Set();
    const unique = seeds.filter((item) => {
      if (seen.has(item.url)) return false;
      seen.add(item.url);
      return true;
    });
    return {
      seeds: unique.slice(0, MAX_SEEDS),
      invalid,
      duplicates: seeds.length - unique.length,
      overflow: Math.max(0, unique.length - MAX_SEEDS)
    };
  }

  function isSaved(domain) {
    return state.leads.some((lead) => lead.domain === domain && lead.status !== "removed");
  }

  function addFinding(domain, signal) {
    if (!window.FieldkitDiscovery.isPublicDomain(domain)) return;
    if (!domain || domain === signal.seed) return;

    let item = state.findings.find((entry) => entry.domain === domain);
    if (!item) {
      item = {
        id: domain,
        domain,
        url: "https://" + domain,
        score: 0,
        signals: [],
        sources: [],
        seedDomains: []
      };
      state.findings.push(item);
    }

    const duplicate = item.signals.some((entry) =>
      entry.type === signal.type && entry.seed === signal.seed && entry.detail === signal.detail
    );
    if (!duplicate) item.signals.push(signal);
    item.score = Math.max(item.score, signal.score || 0);
    if (signal.seed && !item.seedDomains.includes(signal.seed)) item.seedDomains.push(signal.seed);
    if (signal.source && !item.sources.includes(signal.source)) item.sources.push(signal.source);
  }

  function mergeLocalAnalysis() {
    const result = window.FieldkitDiscovery.analyzeSeeds(state.seeds);
    state.findings = result.findings.map((item) => ({
      id: item.id,
      domain: item.domain,
      url: item.url,
      score: item.confidence,
      signals: item.signals,
      sources: item.sources,
      seedDomains: item.seedDomains
    }));
    state.patterns = result.patterns;
  }

  function isSubdomainOf(host, root) {
    return host === root || host.endsWith("." + root);
  }

  function parseCertificateNames(entry) {
    const names = Array.isArray(entry.dns_names)
      ? entry.dns_names
      : String(entry.name_value || "").split(/[\n,]/);
    return [...new Set(names.map((name) =>
      name.trim().toLowerCase().replace(/^\*\./, "").replace(/\.$/, "")
    ).filter(Boolean))];
  }

  function sleep(ms) {
    return new Promise((resolve) => window.setTimeout(resolve, ms));
  }

  async function fetchWithTimeout(url, timeoutMs) {
    const controller = new AbortController();
    const timer = window.setTimeout(() => controller.abort(), timeoutMs);
    try {
      const response = await fetch(url, {
        method: "GET",
        mode: "cors",
        credentials: "omit",
        cache: "no-store",
        signal: controller.signal,
        headers: { "Accept": "application/json" }
      });
      if (!response.ok) throw new Error("HTTP " + response.status);
      return await response.json();
    } finally {
      window.clearTimeout(timer);
    }
  }

  async function lookupCertificateTransparency(domain) {
    const query = new URL("https://crt.sh/");
    query.searchParams.set("q", "%." + domain);
    query.searchParams.set("output", "json");
    query.searchParams.set("exclude", "expired");
    query.searchParams.set("deduplicate", "Y");

    const entries = await fetchWithTimeout(query.toString(), 18000);
    if (!Array.isArray(entries)) throw new Error("Format jawaban CT tidak dikenali");

    const root = window.FieldkitDiscovery.rootDomain(domain);
    const certificates = new Map();
    for (const entry of entries.slice(0, 250)) {
      const certificateId = String(entry.id || entry.serial_number || "");
      if (!certificates.has(certificateId)) certificates.set(certificateId, entry);
    }

    let added = 0;
    for (const entry of certificates.values()) {
      for (const host of parseCertificateNames(entry)) {
        if (!window.FieldkitDiscovery.isPublicDomain(host) || host === root || !isSubdomainOf(host, root)) continue;
        addFinding(host, {
          type: "certificate",
          label: "Certificate Transparency",
          detail: "Hostname tercatat pada sertifikat publik untuk " + root + ". Ini bukan bukti satu operator.",
          seed: domain,
          score: 43,
          source: "https://crt.sh/?q=" + encodeURIComponent(host)
        });
        added += 1;
      }
    }
    return { domain, entries: certificates.size, added };
  }

  async function lookupDns(domain, type) {
    const url = new URL("https://dns.google/resolve");
    url.searchParams.set("name", domain);
    url.searchParams.set("type", type);
    url.searchParams.set("cd", "1");
    const data = await fetchWithTimeout(url.toString(), 9000);
    const answers = Array.isArray(data.Answer) ? data.Answer : [];
    return {
      domain,
      type,
      status: data.Status,
      values: [...new Set(answers.map((answer) => String(answer.data || "").replace(/\.$/, "")))].slice(0, 12)
    };
  }

  async function runDnsLookups() {
    const roots = [...new Set(state.seeds.map((seed) => seed.root))].slice(0, 8);
    const records = [];

    for (const root of roots) {
      const results = await Promise.allSettled([
        lookupDns(root, "A"),
        lookupDns(root, "AAAA"),
        lookupDns(root, "NS"),
        lookupDns(root, "CNAME")
      ]);
      for (const result of results) {
        if (result.status === "fulfilled" && result.value.values.length) records.push(result.value);
      }
    }

    state.dns = records;
    const index = new Map();
    for (const record of records) {
      for (const value of record.values) {
        const key = record.type + ":" + value.toLowerCase();
        if (!index.has(key)) index.set(key, []);
        index.get(key).push(record.domain);
      }
    }

    for (const [key, domains] of index.entries()) {
      const unique = [...new Set(domains)];
      if (unique.length < 2) continue;
      const separator = key.indexOf(":");
      const type = key.slice(0, separator);
      const value = key.slice(separator + 1);
      for (const source of unique) {
        for (const candidate of unique) {
          if (source === candidate) continue;
          addFinding(candidate, {
            type: "dns-shared",
            label: "DNS bersama (" + type + ")",
            detail: source + " dan " + candidate + " memakai record " + value + ". CDN/shared hosting bisa menyebabkan sinyal ini.",
            seed: source,
            score: 18,
            source: "https://dns.google/resolve?name=" + encodeURIComponent(candidate) + "&type=" + type
          });
        }
      }
    }
  }

  function scoreLabel(score) {
    return "Sinyal " + score + "/100";
  }

  function renderFindings() {
    const total = state.findings.length;
    const direct = state.findings.filter((item) =>
      item.signals.some((signal) => ["redirect", "referral", "embedded", "shared-campaign"].includes(signal.type))
    ).length;
    const infra = state.findings.filter((item) =>
      item.signals.some((signal) => ["certificate", "dns-shared"].includes(signal.type))
    ).length;

    $("#stat-seeds").textContent = state.seeds.length;
    $("#stat-findings").textContent = total;
    $("#stat-links").textContent = direct;
    $("#stat-infra").textContent = infra;
    const patternBox = $("#pattern-notes");
    if (patternBox) {
      patternBox.innerHTML = state.patterns.length
        ? '<div class="pattern-title">POLA URL YANG TERLIHAT</div>' + state.patterns.map((item) =>
            '<span class="pattern-chip"><strong>' + escapeHtml(item.seed) + '</strong> · ' + escapeHtml(item.detail) + '</span>'
          ).join("")
        : "";
    }
    $("#result-subtitle").textContent = state.seeds.length + " seed dianalisis · " + total + " domain kandidat. Korelasi bukan bukti kepemilikan.";
    $("#export-findings").disabled = !total;
    $("#save-all").disabled = !state.findings.some((item) => !isSaved(item.domain));

    if (!total) {
      els.findings.innerHTML = '<div class="empty-results"><span class="empty-glyph">303</span><strong>Belum ada domain terkait.</strong><p>Coba seed lain atau gunakan pivot tools untuk pencarian manual.</p></div>';
    } else {
      els.findings.innerHTML = state.findings.slice().sort((a, b) => b.score - a.score).map((item) => {
        const top = item.signals.slice().sort((a, b) => b.score - a.score)[0];
        const chips = [...new Set(item.signals.map((signal) => signal.label))].slice(0, 3);
        const sourceLabel = item.seedDomains.length ? "Terkait dengan " + item.seedDomains.join(", ") : "Public intelligence";
        const saved = isSaved(item.domain);
        const scoreClass = item.score >= 75 ? "high" : item.score < 35 ? "low" : "";
        return '<article class="finding-card">' +
          '<div class="finding-head"><div class="finding-domain">' + escapeHtml(item.domain) + '</div><span class="confidence ' + scoreClass + '">' + scoreLabel(item.score) + '</span></div>' +
          '<div class="finding-signals">' + chips.map((chip) => '<span class="signal-chip">' + escapeHtml(chip) + '</span>').join("") + '</div>' +
          '<p class="finding-detail">' + escapeHtml(top ? top.detail : "Kandidat keterkaitan dari sumber publik.") + '</p>' +
          '<div class="finding-footer"><span class="finding-source">' + escapeHtml(sourceLabel) + '</span><span class="finding-actions">' +
          '<a class="mini-button" href="' + escapeHtml("https://urlscan.io/search/#domain:" + encodeURIComponent(item.domain)) + '" target="_blank" rel="noreferrer">urlscan ↗</a>' +
          '<button class="mini-button ' + (saved ? "saved" : "") + '" data-save-domain="' + escapeHtml(item.domain) + '" type="button">' + (saved ? "Tersimpan ✓" : "Simpan lead +") + '</button>' +
          '</span></div></article>';
      }).join("");
    }
    renderPivots();
  }

  function renderPivots() {
    const domains = [...new Set([
      ...state.seeds.map((item) => item.host),
      ...state.findings.map((item) => item.domain)
    ])].slice(0, 6);

    if (!domains.length) {
      els.pivots.innerHTML = '<span class="muted-empty">Link pivot muncul setelah discovery.</span>';
      return;
    }

    els.pivots.innerHTML = domains.map((domain) => {
      const links = [
        ["Certificate logs", "https://crt.sh/?q=" + encodeURIComponent("%." + domain)],
        ["urlscan search", "https://urlscan.io/search/#domain:" + encodeURIComponent(domain)],
        ["OTX", "https://otx.alienvault.com/indicator/domain/" + encodeURIComponent(domain) + "/general"],
        ["Search web", "https://www.google.com/search?q=" + encodeURIComponent('"' + domain + '"')]
      ];
      return '<div class="pivot-domain"><strong>' + escapeHtml(domain) + '</strong>' +
        links.map((link) => '<a class="pivot-link" href="' + escapeHtml(link[1]) + '" target="_blank" rel="noreferrer">' + escapeHtml(link[0]) + '<span>↗</span></a>').join("") +
        '</div>';
    }).join("");
  }

  function saveLead(domain) {
    const item = state.findings.find((entry) => entry.domain === domain);
    if (!item || isSaved(domain)) return;
    state.leads.unshift({
      id: makeId(),
      domain,
      url: "https://" + domain,
      source: item.signals.map((signal) => signal.label).join("; "),
      evidence: item.signals.map((signal) => signal.detail).join(" | "),
      addedAt: new Date().toISOString(),
      status: "saved"
    });
    saveState();
    renderLeadQueue();
    renderFindings();
    toast(domain + " masuk ke lead queue.");
  }

  function saveAll() {
    let count = 0;
    for (const item of state.findings) {
      if (isSaved(item.domain)) continue;
      state.leads.unshift({
        id: makeId(),
        domain: item.domain,
        url: "https://" + item.domain,
        source: item.signals.map((signal) => signal.label).join("; "),
        evidence: item.signals.map((signal) => signal.detail).join(" | "),
        addedAt: new Date().toISOString(),
        status: "saved"
      });
      count += 1;
    }
    saveState();
    renderLeadQueue();
    renderFindings();
    toast(count + " lead disimpan.");
  }

  async function startDiscovery() {
    if (state.busy) return;
    const parsed = parseInput();
    if (!parsed.seeds.length) {
      els.feedback.textContent = parsed.invalid.length ? parsed.invalid[0].reason : "Tempel minimal satu URL dulu.";
      return;
    }

    state.seeds = parsed.seeds;
    state.findings = [];
    state.patterns = [];
    state.dns = [];
    mergeLocalAnalysis();
    state.busy = true;
    els.discoverBtn.disabled = true;
    els.discoverBtn.textContent = "Sedang menelusuri…";

    const statusParts = [state.seeds.length + " seed dibaca secara lokal"];
    if (parsed.duplicates) statusParts.push(parsed.duplicates + " duplikat dilewati");
    if (parsed.invalid.length) statusParts.push(parsed.invalid.length + " URL tidak valid");
    if (parsed.overflow) statusParts.push("dibatasi " + MAX_SEEDS + " seed per run");
    els.feedback.textContent = statusParts.join(" · ") + (parsed.invalid.length ? " · " + parsed.invalid[0].reason : "");
    renderFindings();
    els.discoveryLog.textContent = "Membaca parameter URL secara lokal…";

    const issues = [];
    const roots = [...new Set(state.seeds.map((seed) => seed.root))].slice(0, MAX_CT_LOOKUPS);
    for (let index = 0; index < roots.length; index += 1) {
      const root = roots[index];
      els.discoveryLog.textContent = "Certificate Transparency " + (index + 1) + "/" + roots.length + " · " + root;
      try {
        const result = await lookupCertificateTransparency(root);
        statusParts.push("CT " + root + ": " + result.added + " hostname");
      } catch (error) {
        issues.push("CT " + root + " tidak tersedia (" + (error.name === "AbortError" ? "timeout" : error.message) + ")");
      }
      renderFindings();
      if (index < roots.length - 1) await sleep(1100);
    }

    try {
      els.discoveryLog.textContent = "Mengecek DNS publik…";
      await runDnsLookups();
      renderFindings();
      if (state.dns.length) statusParts.push(state.dns.length + " hasil DNS");
    } catch (error) {
      issues.push("DNS lookup gagal (" + error.message + ")");
    }

    state.busy = false;
    els.discoverBtn.disabled = false;
    els.discoverBtn.innerHTML = 'Cari keterkaitan <span>↗</span>';
    renderFindings();
    renderLeadQueue();

    const finalParts = [state.findings.length + " domain kandidat", ...statusParts.slice(1)];
    if (issues.length) finalParts.push(...issues);
    els.discoveryLog.textContent = finalParts.join(" · ") + ". Korelasi bukan bukti kepemilikan.";
    toast("Discovery selesai: " + state.findings.length + " kandidat ditemukan.");
  }

  function renderLeadQueue() {
    $("#lead-count").textContent = state.leads.length;
    $("#queue-count").textContent = state.leads.length + " lead";

    if (!state.leads.length) {
      els.leadList.innerHTML = '<div class="empty-results"><span class="empty-glyph">303</span><strong>Belum ada lead tersimpan.</strong><p>Simpan domain dari hasil discovery untuk masuk ke sini.</p></div>';
      return;
    }

    els.leadList.innerHTML = state.leads.slice().sort((a, b) =>
      new Date(b.addedAt || 0) - new Date(a.addedAt || 0)
    ).map((lead) => {
      const valid = window.FieldkitUrl.parseCandidate(lead.url).valid;
      return '<article class="lead-card"><div class="lead-main"><div class="lead-url">' + escapeHtml(lead.url) + '</div>' +
        '<div class="lead-meta"><span class="lead-tag">' + escapeHtml(lead.source || "Disimpan manual") + '</span>' +
        '<span class="lead-tag ' + (valid ? "valid" : "invalid") + '">' + (valid ? "Format submit OK" : "Perlu format ulang") + '</span></div></div>' +
        '<button class="lead-remove" data-remove-lead="' + escapeHtml(lead.id) + '" type="button">Hapus</button></article>';
    }).join("");
  }

  function download(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const anchor = document.createElement("a");
    anchor.href = url;
    anchor.download = filename;
    document.body.appendChild(anchor);
    anchor.click();
    anchor.remove();
    URL.revokeObjectURL(url);
  }

  function exportFindings() {
    const payload = {
      app: "303 Signal Hunt",
      exportedAt: new Date().toISOString(),
      seeds: state.seeds.map((seed) => seed.url),
      findings: state.findings
    };
    download("303-discovery-results.json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
  }

  function exportBackup() {
    const payload = {
      app: "303 Signal Hunt",
      version: 1,
      exportedAt: new Date().toISOString(),
      leads: state.leads
    };
    download("303-signal-hunt-backup.json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
  }

  function exportBatch() {
    const valid = state.leads.filter((lead) =>
      lead.status !== "removed" && window.FieldkitUrl.parseCandidate(lead.url).valid
    );
    if (!valid.length) {
      toast("Belum ada URL yang lolos validasi submit.", true);
      return;
    }
    const batch = valid.slice(0, 20);
    download("303-submission-batch.txt", batch.map((item) => item.url).join("\n") + "\n", "text/plain;charset=utf-8");
    toast("Export " + batch.length + " URL. Cek duplikat di form IMPHNEN sebelum submit.");
  }

  function exportLeadsJson() {
    download("303-leads.json", JSON.stringify(state.leads, null, 2), "application/json;charset=utf-8");
  }

  function setView(view) {
    document.querySelectorAll(".view").forEach((node) =>
      node.classList.toggle("active", node.id === "view-" + view)
    );
    document.querySelectorAll(".nav-item").forEach((node) =>
      node.classList.toggle("active", node.dataset.view === view)
    );
    $("#view-label").textContent = view === "leads" ? "Lead queue" : view === "guide" ? "Cara kerja" : "Discovery";
    if (window.location.hash !== "#" + view) history.replaceState(null, "", "#" + view);
    if (view === "leads") renderLeadQueue();
  }

  els.seedInput.addEventListener("input", () => {
    const count = window.FieldkitDiscovery.extractUrls(els.seedInput.value).length;
    els.seedCount.textContent = count + " LINK";
  });
  els.discoverBtn.addEventListener("click", startDiscovery);
  $("#save-all").addEventListener("click", saveAll);
  $("#export-findings").addEventListener("click", exportFindings);
  $("#backup-btn").addEventListener("click", exportBackup);
  $("#export-json").addEventListener("click", exportLeadsJson);
  $("#export-batch").addEventListener("click", exportBatch);

  document.addEventListener("click", (event) => {
    const saveButton = event.target.closest("[data-save-domain]");
    if (saveButton) {
      saveLead(saveButton.dataset.saveDomain);
      return;
    }
    const removeButton = event.target.closest("[data-remove-lead]");
    if (removeButton) {
      state.leads = state.leads.filter((lead) => lead.id !== removeButton.dataset.removeLead);
      saveState();
      renderLeadQueue();
      renderFindings();
      toast("Lead dihapus dari daftar lokal.");
    }
  });

  document.querySelectorAll("[data-view]").forEach((button) =>
    button.addEventListener("click", () => setView(button.dataset.view))
  );
  window.addEventListener("hashchange", () => {
    const view = window.location.hash.slice(1);
    if (["discover", "leads", "guide"].includes(view)) setView(view);
  });

  loadState();
  renderLeadQueue();
  renderFindings();

  const initial = window.location.hash.slice(1);
  if (["discover", "leads", "guide"].includes(initial)) setView(initial);

  if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
    window.addEventListener("load", () => navigator.serviceWorker.register("./sw.js").catch(() => {}));
  }
})();
