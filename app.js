(() => {
  "use strict";

  const STORAGE_KEY = "303-signal-hunt-v2";
  const LEGACY_STORAGE_KEY = "303-signal-hunt-v1";
  const MAX_SEEDS = 8;
  const MAX_CT_LOOKUPS = 8;
  const MAX_DNS_ROOTS = 8;
  const MAX_VISIBLE_FINDINGS = 60;
  const MAX_BULK = 20;
  const $ = (selector) => document.querySelector(selector);

  const state = {
    seeds: [],
    findings: [],
    patterns: [],
    dns: [],
    leads: [],
    busy: false,
    cancelRequested: false,
    abortControllers: new Set(),
    selectedDomain: null,
    resultTab: "graph",
    toastTimer: null,
    traversal: window.FieldkitTraversal.createState()
  };

  const els = {
    seedInput: $("#seed-input"),
    seedCount: $("#seed-count"),
    feedback: $("#seed-feedback"),
    discoverBtn: $("#discover-btn"),
    findings: $("#finding-list"),
    pivots: $("#pivot-links"),
    discoveryLog: $("#discovery-log"),
    leadList: $("#lead-list"),
    graph: $("#relationship-graph"),
    graphDetail: $("#graph-detail"),
    toast: $("#toast")
  };

  function escapeHtml(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (char) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[char]);
  }

  function makeId() {
    return window.crypto && window.crypto.randomUUID
      ? window.crypto.randomUUID()
      : "lead-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 9);
  }

  function toast(message, error) {
    els.toast.textContent = message;
    els.toast.classList.toggle("error", Boolean(error));
    els.toast.classList.add("show");
    window.clearTimeout(state.toastTimer);
    state.toastTimer = window.setTimeout(() => els.toast.classList.remove("show"), 3000);
  }

  function setStatus(message, busy) {
    els.discoveryLog.innerHTML =
      '<span class="status-dot' + (busy ? " busy" : "") + '"></span> ' + escapeHtml(message);
  }

  function saveState() {
    try {
      localStorage.setItem(STORAGE_KEY, JSON.stringify({
        version: 2,
        savedAt: new Date().toISOString(),
        leads: state.leads
      }));
      return true;
    } catch (error) {
      toast("Penyimpanan browser penuh. Download backup dulu.", true);
      return false;
    }
  }

  function getDomain(value) {
    try { return new URL(value).hostname.toLowerCase(); }
    catch (error) { return ""; }
  }

  function normalizeLead(raw) {
    if (!raw || typeof raw !== "object") return null;
    const candidateUrl = String(raw.url || raw.submissionUrl || "").trim();
    const parsed = window.FieldkitUrl.parseCandidate(candidateUrl);
    if (!parsed.valid) return null;
    return {
      id: String(raw.id || makeId()),
      url: candidateUrl,
      domain: getDomain(candidateUrl),
      source: String(raw.source || "Disimpan manual").slice(0, 500),
      evidence: String(raw.evidence || raw.notes || "").slice(0, 3000),
      notes: String(raw.notes || "").slice(0, 1500),
      status: ["saved", "reviewed", "submitted", "excluded"].includes(raw.status) ? raw.status : "saved",
      addedAt: raw.addedAt || raw.createdAt || new Date().toISOString(),
      updatedAt: raw.updatedAt || null
    };
  }

  function loadState() {
    try {
      const current = JSON.parse(localStorage.getItem(STORAGE_KEY) || "null");
      if (current && current.version === 2 && Array.isArray(current.leads)) {
        state.leads = current.leads.map(normalizeLead).filter(Boolean);
        return;
      }

      const legacy = JSON.parse(localStorage.getItem(LEGACY_STORAGE_KEY) || "[]");
      if (Array.isArray(legacy)) {
        state.leads = legacy.map((item) => normalizeLead({
          ...item,
          url: item.submissionUrl || item.url,
          source: item.source || "Migrasi dari 303 Fieldkit",
          notes: item.notes || item.evidence || "",
          status: item.status === "excluded" ? "excluded" : "saved"
        })).filter(Boolean);
        saveState();
      }
    } catch (error) {
      state.leads = [];
      toast("Data tersimpan tidak bisa dibaca. Workspace dimulai kosong.", true);
    }
  }

  function parseInput() {
    const rawUrls = window.FieldkitDiscovery.extractUrls(els.seedInput.value);
    const parsed = rawUrls.map((item) => window.FieldkitDiscovery.parseSeed(item));
    const invalid = parsed.filter((item) => !item.valid);
    const valid = parsed.filter((item) => item.valid);
    const seen = new Set();
    const unique = valid.filter((item) => {
      const key = item.url;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    });
    return {
      seeds: unique.slice(0, MAX_SEEDS),
      invalid,
      duplicates: valid.length - unique.length,
      overflow: Math.max(0, unique.length - MAX_SEEDS),
      extracted: rawUrls.length
    };
  }

  function isSaved(domain) {
    return state.leads.some((lead) => lead.domain === domain);
  }

  function addFinding(domain, signal, targetUrl) {
    if (!window.FieldkitDiscovery.isPublicDomain(domain)) return;
    if (!domain || domain === signal.seed) return;

    let item = state.findings.find((entry) => entry.domain === domain);
    if (!item) {
      item = {
        id: domain,
        domain,
        url: targetUrl || "https://" + domain,
        score: 0,
        signals: [],
        sources: [],
        seedDomains: []
      };
      state.findings.push(item);
    } else if (targetUrl && item.url === "https://" + domain) {
      item.url = targetUrl;
    }

    const duplicate = item.signals.some((entry) =>
      entry.type === signal.type &&
      entry.seed === signal.seed &&
      entry.detail === signal.detail
    );
    if (!duplicate) item.signals.push(signal);
    item.score = Math.max(item.score, signal.score || 0);
    const signalDepth = Number.isFinite(Number(signal.depth)) ? Math.max(1, Number(signal.depth)) : 1;
    item.depth = item.depth ? Math.min(item.depth, signalDepth) : signalDepth;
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
      depth: 1,
      signals: item.signals.map((signal) => ({ ...signal, depth: signal.depth || 1 })),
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

  async function fetchJson(url, timeoutMs) {
    const controller = new AbortController();
    state.abortControllers.add(controller);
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
      state.abortControllers.delete(controller);
    }
  }

  async function lookupCertificateTransparency(domain, parentDepth) {
    const query = new URL("https://crt.sh/");
    query.searchParams.set("q", "%." + domain);
    query.searchParams.set("output", "json");
    query.searchParams.set("exclude", "expired");
    query.searchParams.set("deduplicate", "Y");

    const entries = await fetchJson(query.toString(), 18000);
    if (!Array.isArray(entries)) throw new Error("Format jawaban CT tidak dikenali");

    const scope = domain.toLowerCase();
    const certificates = new Map();

    for (const entry of entries.slice(0, 300)) {
      const certificateId = String(entry.id || entry.serial_number || "");
      if (certificateId && !certificates.has(certificateId)) certificates.set(certificateId, entry);
    }

    let added = 0;
    for (const entry of certificates.values()) {
      for (const host of parseCertificateNames(entry)) {
        if (!window.FieldkitDiscovery.isPublicDomain(host) || host === scope || !isSubdomainOf(host, scope)) continue;
        addFinding(host, {
          type: "certificate",
          label: "Certificate Transparency",
          detail: "Hostname tercatat pada sertifikat publik di bawah " + scope + ". Ini bukan bukti operator yang sama.",
          seed: domain,
          depth: Number(parentDepth || 0) + 1,
          score: 42,
          source: "https://crt.sh/?q=" + encodeURIComponent(host)
        });
        added += 1;
      }
    }
    return { domain, certificates: certificates.size, added };
  }

  async function lookupDns(domain, type) {
    const url = new URL("https://dns.google/resolve");
    url.searchParams.set("name", domain);
    url.searchParams.set("type", type);
    url.searchParams.set("cd", "1");
    // Prevent Google Public DNS from forwarding approximate client subnet information.
    url.searchParams.set("edns_client_subnet", "0.0.0.0/0");

    const data = await fetchJson(url.toString(), 9000);
    const answers = Array.isArray(data.Answer) ? data.Answer : [];
    return {
      domain,
      type,
      status: data.Status,
      values: [...new Set(answers.map((answer) => String(answer.data || "").replace(/\.$/, "")))].slice(0, 12)
    };
  }

  function knownDomainDepth(domain) {
    if (state.seeds.some((seed) => seed.host === domain || seed.root === domain)) return 0;
    const tracked = window.FieldkitTraversal.get(state.traversal, domain);
    if (tracked) return Number(tracked.depth) || 0;
    const finding = state.findings.find((item) => item.domain === domain);
    return finding ? Number(finding.depth) || 1 : 0;
  }

  async function runDnsLookups(domains) {
    const roots = [...new Set(domains)].filter((domain) => window.FieldkitDiscovery.isPublicDomain(domain)).slice(0, MAX_DNS_ROOTS);
    const currentDomains = new Set(roots);
    const records = [];

    for (let index = 0; index < roots.length; index += 1) {
      if (state.cancelRequested) break;
      const root = roots[index];
      setStatus("DNS lookup " + (index + 1) + "/" + roots.length + " · " + root, true);
      const results = await Promise.allSettled([
        lookupDns(root, "A"),
        lookupDns(root, "AAAA"),
        lookupDns(root, "NS"),
        lookupDns(root, "CNAME")
      ]);
      const fulfilled = results.filter((result) => result.status === "fulfilled").length;
      if (!fulfilled && !state.cancelRequested) {
        const failure = results.find((result) => result.status === "rejected");
        throw new Error(failure && failure.reason ? failure.reason.message : "Semua lookup DNS gagal");
      }
      for (const result of results) {
        if (result.status === "fulfilled" && result.value.values.length) records.push(result.value);
      }
    }

    const mergedRecords = new Map();
    for (const record of [...state.dns, ...records]) {
      const key = record.domain + "|" + record.type;
      if (!mergedRecords.has(key)) mergedRecords.set(key, { ...record, values: [] });
      const merged = mergedRecords.get(key);
      merged.values = [...new Set([...merged.values, ...record.values])];
    }
    state.dns = [...mergedRecords.values()];

    const index = new Map();
    for (const record of state.dns) {
      for (const value of record.values) {
        const key = record.type + ":" + value.toLowerCase();
        if (!index.has(key)) index.set(key, []);
        index.get(key).push(record.domain);
      }
    }

    for (const [key, domainsForRecord] of index.entries()) {
      const unique = [...new Set(domainsForRecord)];
      const candidates = unique.filter((domain) => currentDomains.has(domain));
      if (unique.length < 2 || !candidates.length) continue;
      const separator = key.indexOf(":");
      const type = key.slice(0, separator);
      const value = key.slice(separator + 1);
      for (const candidate of candidates) {
        for (const source of unique) {
          if (source === candidate) continue;
          addFinding(candidate, {
            type: "dns-shared",
            label: "DNS bersama (" + type + ")",
            detail: source + " dan " + candidate + " memakai record " + value + ". CDN/shared hosting bisa menyebabkan sinyal ini.",
            seed: source,
            depth: knownDomainDepth(source) + 1,
            score: type === "NS" ? 12 : 16,
            source: "https://dns.google/resolve?name=" + encodeURIComponent(candidate) + "&type=" + type
          });
        }
      }
    }
  }

  function scoreLabel(score) {
    if (score >= 75) return "Sinyal kuat · " + score;
    if (score >= 40) return "Perlu cek · " + score;
    return "Sinyal lemah · " + score;
  }

  function scoreClass(score) {
    return score >= 75 ? "strong" : score < 35 ? "weak" : "";
  }

  function findingFilterMatch(item, filter) {
    const types = item.signals.map((signal) => signal.type);
    if (filter === "strong") return item.score >= 75;
    if (filter === "direct") return types.some((type) => ["redirect", "referral", "embedded", "shared-campaign"].includes(type));
    if (filter === "certificate") return types.includes("certificate");
    if (filter === "dns") return types.includes("dns-shared");
    return true;
  }

  function filteredFindings() {
    const query = ($("#finding-search")?.value || "").trim().toLowerCase();
    const filter = $("#finding-filter")?.value || "all";
    return state.findings.filter((item) => {
      const haystack = [
        item.domain,
        item.url,
        item.seedDomains.join(" "),
        item.signals.map((signal) => signal.label + " " + signal.detail).join(" ")
      ].join(" ").toLowerCase();
      return (!query || haystack.includes(query)) && findingFilterMatch(item, filter);
    }).sort((a, b) => b.score - a.score || a.domain.localeCompare(b.domain));
  }

  function renderPatterns() {
    const box = $("#pattern-notes");
    if (!state.patterns.length) {
      box.innerHTML = "";
      return;
    }
    box.innerHTML = '<span class="pattern-title">POLA URL TERLIHAT</span>' + state.patterns.map((item) =>
      '<span class="pattern-chip"><strong>' + escapeHtml(item.seed) + '</strong> · ' + escapeHtml(item.detail) + '</span>'
    ).join("");
  }

  function renderFindingList() {
    const matches = filteredFindings();
    if (!matches.length) {
      els.findings.innerHTML = '<div class="graph-empty"><strong>Tidak ada hasil yang cocok.</strong><p>Coba hapus filter atau jalankan discovery dari seed lain.</p></div>';
      return;
    }

    els.findings.innerHTML = matches.map((item) => {
      const top = item.signals.slice().sort((a, b) => b.score - a.score)[0];
      const chips = [...new Set(item.signals.map((signal) => signal.label))].slice(0, 4);
      const sources = [...new Set(item.signals.map((signal) => signal.source).filter((source) => /^https?:\/\//i.test(source || "")))].slice(0, 2);
      const sourceLabel = item.seedDomains.length ? "Jejak dari: " + item.seedDomains.join(", ") : "Public lookup";
      const saved = isSaved(item.domain);
      return '<article class="finding-card">' +
        '<div class="finding-head"><div class="finding-domain">' + escapeHtml(item.domain) + '</div><span class="depth-chip">L' + (item.depth || 1) + '</span><span class="signal-score ' + scoreClass(item.score) + '">' + escapeHtml(scoreLabel(item.score)) + '</span></div>' +
        '<div class="finding-signals">' + chips.map((chip) => '<span class="signal-chip">' + escapeHtml(chip) + '</span>').join("") + '</div>' +
        '<p class="finding-detail">' + escapeHtml(top ? top.detail : "Kandidat dari sumber publik.") + '</p>' +
        '<div class="finding-footer"><span class="finding-source">' + escapeHtml(sourceLabel) + '</span><span class="finding-actions">' +
        pivotButtonMarkup(item) +
        '<button class="mini-button" data-expand-domain="' + escapeHtml(item.domain) + '" type="button">Jadikan seed ↗</button>' +
        sources.map((source) => '<a class="mini-button" href="' + escapeHtml(source) + '" target="_blank" rel="noreferrer">Sumber ↗</a>').join("") +
        '<button class="mini-button ' + (saved ? "saved" : "") + '" data-save-domain="' + escapeHtml(item.domain) + '" type="button">' + (saved ? "Tersimpan ✓" : "Simpan +") + '</button>' +
        '</span></div></article>';
    }).join("");
  }

  function renderGraph() {
    if (!state.seeds.length) {
      els.graph.innerHTML = '<div class="graph-empty"><span class="empty-orbit">303</span><strong>Belum ada peta relasi.</strong><p>Masukkan seed URL lalu mulai discovery.</p></div>';
      els.graphDetail.innerHTML = '<span class="detail-placeholder">Pilih node di peta untuk melihat petunjuknya.</span>';
      return;
    }

    const sourceMap = new Map();
    state.seeds.forEach((seed, index) => {
      if (!sourceMap.has(seed.host)) sourceMap.set(seed.host, { domain: seed.host, label: "SEED " + (index + 1), kind: "seed" });
      if (!sourceMap.has(seed.root)) sourceMap.set(seed.root, { domain: seed.root, label: "ROOT", kind: "root" });
    });
    state.traversal.investigated.forEach((pivot) => {
      if (pivot.status === "cancelled") return;
      sourceMap.set(pivot.domain, {
        domain: pivot.domain,
        label: "PIVOT L" + pivot.depth,
        kind: "pivot"
      });
    });

    const sources = [...sourceMap.values()];
    const findings = state.findings.slice().sort((a, b) => b.score - a.score).slice(0, MAX_VISIBLE_FINDINGS);
    const rowCount = Math.max(sources.length, findings.length, 2);
    const width = 1000;
    const height = Math.max(310, rowCount * 63 + 88);
    const sourceX = 50;
    const sourceWidth = 310;
    const candidateX = 620;
    const candidateWidth = 320;
    const sourceY = new Map();
    const candidateY = new Map();
    sources.forEach((source, index) => sourceY.set(source.domain, (height / (sources.length + 1)) * (index + 1)));
    findings.forEach((item, index) => candidateY.set(item.domain, (height / (findings.length + 1)) * (index + 1)));

    const edges = [];
    for (const item of findings) {
      const parents = [...new Set(item.seedDomains || [])];
      for (const source of parents) {
        if (!sourceY.has(source)) continue;
        const y1 = sourceY.get(source);
        const y2 = candidateY.get(item.domain);
        const weak = item.score < 40 || item.signals.every((signal) => signal.type === "dns-shared");
        edges.push('<path class="graph-edge' + (weak ? " edge-weak" : "") + '" d="M ' + (sourceX + sourceWidth) + " " + y1 + " C 475 " + y1 + ", 525 " + y2 + ", " + candidateX + " " + y2 + '"><title>' + escapeHtml(source + " → " + item.domain) + '</title></path>');
      }
    }

    const sourceNodes = sources.map((source) => {
      const y = sourceY.get(source.domain);
      const selected = state.selectedDomain === source.domain ? " selected" : "";
      const label = source.domain.length > 36 ? source.domain.slice(0, 33) + "…" : source.domain;
      const nodeClass = source.kind === "pivot" ? "pivot-node" : "seed-node";
      return '<g class="graph-node ' + nodeClass + selected + '" data-graph-domain="' + escapeHtml(source.domain) + '" tabindex="0" role="button" aria-label="' + escapeHtml(source.label + " " + source.domain) + '">' +
        '<rect x="' + sourceX + '" y="' + (y - 18) + '" width="' + sourceWidth + '" height="36" rx="10"></rect>' +
        '<circle cx="' + (sourceX + 16) + '" cy="' + y + '" r="4" fill="' + (source.kind === "pivot" ? "#e0b52d" : "#2875ed") + '"></circle>' +
        '<text x="' + (sourceX + 29) + '" y="' + (y + 4) + '">' + escapeHtml(label) + '</text>' +
        '<text class="node-label" x="' + (sourceX + sourceWidth - 12) + '" y="' + (y + 4) + '" text-anchor="end">' + escapeHtml(source.label) + '</text>' +
        '<title>' + escapeHtml(source.domain) + '</title></g>';
    }).join("");

    const candidateNodes = findings.map((item) => {
      const y = candidateY.get(item.domain);
      const selected = state.selectedDomain === item.domain ? " selected" : "";
      const label = item.domain.length > 35 ? item.domain.slice(0, 32) + "…" : item.domain;
      return '<g class="graph-node candidate-node' + selected + '" data-graph-domain="' + escapeHtml(item.domain) + '" tabindex="0" role="button" aria-label="Kandidat ' + escapeHtml(item.domain) + '">' +
        '<rect x="' + candidateX + '" y="' + (y - 18) + '" width="' + candidateWidth + '" height="36" rx="10"></rect>' +
        '<circle cx="' + (candidateX + 16) + '" cy="' + y + '" r="4" fill="#e0b52d"></circle>' +
        '<text x="' + (candidateX + 29) + '" y="' + (y + 4) + '">' + escapeHtml(label) + '</text>' +
        '<text class="node-label" x="' + (candidateX + candidateWidth - 12) + '" y="' + (y + 4) + '" text-anchor="end">L' + (item.depth || 1) + " · " + item.score + '</text>' +
        '<title>' + escapeHtml(item.domain + " · " + scoreLabel(item.score)) + '</title></g>';
    }).join("");

    const emptyGraphNote = findings.length === 0 ? '<text x="500" y="155" text-anchor="middle" fill="#8197b1" font-size="12" font-weight="700">Belum ada kandidat yang bisa dihubungkan</text><text x="500" y="177" text-anchor="middle" fill="#9aacc0" font-size="10">Coba tambah seed lain atau aktifkan lookup publik.</text>' : "";
    const truncationNote = state.findings.length > MAX_VISIBLE_FINDINGS
      ? '<text x="500" y="' + (height - 18) + '" text-anchor="middle" fill="#8398b0" font-size="10">Peta menampilkan ' + MAX_VISIBLE_FINDINGS + " dari " + state.findings.length + ' kandidat teratas.</text>'
      : "";

    els.graph.innerHTML =
      '<svg viewBox="0 0 ' + width + " " + height + '" role="img" aria-label="Peta hubungan multi-lapisan antara seed, pivot, dan domain kandidat">' +
      '<text x="' + sourceX + '" y="24" fill="#7e96b2" font-size="10" font-weight="800">SEED / PIVOT</text>' +
      '<text x="' + candidateX + '" y="24" fill="#7e96b2" font-size="10" font-weight="800">DOMAIN KANDIDAT</text>' +
      edges.join("") + sourceNodes + candidateNodes + emptyGraphNote + truncationNote + '</svg>';

    renderGraphDetail();
  }

  function renderGraphDetail() {
    const selected = state.findings.find((item) => item.domain === state.selectedDomain);
    const selectedSeed = state.seeds.find((item) => item.host === state.selectedDomain || item.root === state.selectedDomain);
    if (!selected && !selectedSeed) {
      els.graphDetail.innerHTML = '<span class="detail-placeholder">Klik node di peta untuk lihat sumber dan petunjuknya.</span>';
      return;
    }

    if (selectedSeed) {
      els.graphDetail.innerHTML = '<div class="graph-detail-content"><strong>' + escapeHtml(selectedSeed.host) + '</strong><div class="graph-detail-actions"><button class="mini-button" data-expand-domain="' + escapeHtml(selectedSeed.host) + '" type="button">Pakai sebagai seed</button></div><p>Seed URL yang kamu masukkan: ' + escapeHtml(selectedSeed.url) + '</p></div>';
      return;
    }

    const top = selected.signals.slice().sort((a, b) => b.score - a.score)[0];
    els.graphDetail.innerHTML = '<div class="graph-detail-content"><strong>' + escapeHtml(selected.domain) + '</strong><div class="graph-detail-actions">' +
      pivotButtonMarkup(selected) +
      '<button class="mini-button" data-expand-domain="' + escapeHtml(selected.domain) + '" type="button">Jadikan seed ↗</button>' +
      '<button class="mini-button ' + (isSaved(selected.domain) ? "saved" : "") + '" data-save-domain="' + escapeHtml(selected.domain) + '" type="button">' + (isSaved(selected.domain) ? "Tersimpan ✓" : "Simpan lead +") + '</button>' +
      '</div><p>' + escapeHtml(top ? top.detail : "Kandidat dari sumber publik.") + '</p></div>';
  }

  function renderPivots() {
    const domains = [...new Set([
      ...state.seeds.map((item) => item.host),
      ...state.findings.map((item) => item.domain)
    ])].slice(0, 5);

    if (!domains.length) {
      els.pivots.innerHTML = '<span class="muted-empty">Pivot akan muncul setelah pencarian.</span>';
      return;
    }

    els.pivots.innerHTML = domains.map((domain) => {
      const links = [
        ["Certificate logs", "https://crt.sh/?q=" + encodeURIComponent("%." + domain)],
        ["urlscan.io", "https://urlscan.io/search/#domain:" + encodeURIComponent(domain)],
        ["AlienVault OTX", "https://otx.alienvault.com/indicator/domain/" + encodeURIComponent(domain) + "/general"],
        ["Google Search", "https://www.google.com/search?q=" + encodeURIComponent('"' + domain + '"')]
      ];
      return '<div class="pivot-domain"><strong>' + escapeHtml(domain) + '</strong>' +
        links.map((link) => '<a class="pivot-link" href="' + escapeHtml(link[1]) + '" target="_blank" rel="noopener noreferrer">' + escapeHtml(link[0]) + '<span>↗</span></a>').join("") +
        '</div>';
    }).join("");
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
    $("#result-count").textContent = total + " kandidat";
    $("#result-subtitle").textContent = state.seeds.length
      ? state.seeds.length + " seed dianalisis · " + total + " domain kandidat. Korelasi bukan bukti kepemilikan."
      : "Hasil pencarian bakal muncul di sini. Petunjuk, bukan vonis.";
    $("#export-findings").disabled = !total;
    $("#save-all").disabled = !state.findings.some((item) => !isSaved(item.domain));

    renderPatterns();
    renderGraph();
    renderFindingList();
    renderPivots();
    updatePivotControls();
  }

  function pivotButtonMarkup(item) {
    const status = window.FieldkitTraversal.status(state.traversal, item.domain);
    const available = window.FieldkitTraversal.canQueue(state.traversal, item);
    let label = "Tambah pivot +";
    if (status === "queued") label = "Dalam antrean";
    else if (status === "running") label = "Sedang ditelusuri";
    else if (status === "done") label = "Sudah ditelusuri";
    else if (status === "partial") label = "Lookup sebagian";
    else if (!available.ok && available.reason === "max-depth") label = "Batas lapisan";
    else if (!available.ok && available.reason === "total-limit") label = "Batas sesi";
    else if (!available.ok && available.reason === "batch-limit") label = "Antrean penuh";
    if (state.busy && !status) label = "Lookup aktif";
    const disabled = state.busy || !available.ok ? " disabled" : "";
    return '<button class="mini-button pivot-action" data-queue-pivot="' + escapeHtml(item.domain) + '" type="button"' + disabled + '>' + escapeHtml(label) + '</button>';
  }

  function updatePivotControls() {
    const button = $("#run-pivots");
    const hint = $("#pivot-summary");
    if (!button || !hint) return;
    const stats = window.FieldkitTraversal.stats(state.traversal);
    button.textContent = "Investigasi pivot (" + stats.queued + ")";
    button.disabled = state.busy || stats.queued === 0;
    hint.textContent = stats.investigated + "/" + stats.maxTotal + " pivot diproses · " +
      stats.queued + " dalam antrean · maksimal " + stats.maxDepth + " lapisan. Pilih kandidat di daftar untuk memperluas peta tanpa menghapus hasil sebelumnya.";
  }

  function queuePivot(domain) {
    if (state.busy) return;
    const item = state.findings.find((finding) => finding.domain === domain);
    if (!item) return;
    const result = window.FieldkitTraversal.enqueue(state.traversal, item);
    if (!result.ok) {
      const messages = {
        "max-depth": "Kandidat ini sudah berada di batas lapisan ketiga.",
        queued: "Kandidat ini sudah ada di antrean.",
        investigated: "Kandidat ini sudah ditelusuri.",
        "batch-limit": "Maksimal 5 pivot dalam satu batch.",
        "total-limit": "Batas 15 pivot untuk sesi ini sudah tercapai.",
        invalid: "Kandidat tidak valid."
      };
      toast(messages[result.reason] || "Pivot tidak bisa ditambahkan.", true);
      return;
    }
    renderFindings();
    toast(domain + " masuk antrean pivot.");
  }

  function saveLead(domain) {
    const item = state.findings.find((entry) => entry.domain === domain);
    if (!item || isSaved(domain)) {
      if (isSaved(domain)) toast("Lead ini sudah ada di queue.");
      return;
    }

    const lead = normalizeLead({
      id: makeId(),
      url: item.url || "https://" + domain,
      domain,
      source: item.signals.map((signal) => signal.label).join("; "),
      evidence: item.signals.map((signal) => signal.detail).join(" | "),
      notes: "",
      addedAt: new Date().toISOString(),
      status: "saved"
    });
    if (!lead) {
      toast("Domain ini tidak lolos validasi URL.", true);
      return;
    }

    state.leads.unshift(lead);
    saveState();
    renderLeadQueue();
    renderFindings();
    toast(domain + " masuk ke lead queue.");
  }

  function saveAll() {
    let count = 0;
    for (const item of state.findings) {
      if (isSaved(item.domain)) continue;
      const lead = normalizeLead({
        id: makeId(),
        url: item.url || "https://" + item.domain,
        domain: item.domain,
        source: item.signals.map((signal) => signal.label).join("; "),
        evidence: item.signals.map((signal) => signal.detail).join(" | "),
        notes: "",
        addedAt: new Date().toISOString(),
        status: "saved"
      });
      if (!lead) continue;
      state.leads.unshift(lead);
      count += 1;
    }
    saveState();
    renderLeadQueue();
    renderFindings();
    toast(count + " lead disimpan.");
  }

  function expandDomain(domain) {
    const current = els.seedInput.value.trim();
    const alreadyIncluded = window.FieldkitDiscovery.extractUrls(current).some((raw) => {
      const parsed = window.FieldkitDiscovery.parseSeed(raw);
      return parsed.valid && parsed.host === domain;
    });
    if (alreadyIncluded) {
      toast(domain + " sudah ada di daftar seed.");
      return;
    }
    const parsed = window.FieldkitDiscovery.parseSeed("https://" + domain);
    if (!parsed.valid) {
      toast("Domain tidak valid untuk dijadikan seed.", true);
      return;
    }
    const existing = window.FieldkitDiscovery.extractUrls(current);
    if (existing.length >= MAX_SEEDS) {
      toast("Seed list sudah penuh. Maksimal 8 per run.", true);
      return;
    }
    els.seedInput.value = (current ? current + "\n" : "") + parsed.url;
    els.seedCount.textContent = window.FieldkitDiscovery.extractUrls(els.seedInput.value).length;
    setView("discover");
    els.seedInput.focus();
    toast(domain + " ditambahkan ke seed list. Jalankan discovery lagi untuk expand.");
  }

  async function startDiscovery() {
    if (state.busy) {
      state.cancelRequested = true;
      for (const controller of state.abortControllers) controller.abort();
      els.discoverBtn.textContent = "Menghentikan…";
      setStatus("Menghentikan lookup aktif…", true);
      return;
    }

    const parsed = parseInput();
    if (!parsed.seeds.length) {
      els.feedback.textContent = parsed.invalid.length
        ? parsed.invalid[0].reason
        : "Tempel minimal satu URL dulu.";
      els.feedback.classList.add("error");
      return;
    }

    state.seeds = parsed.seeds;
    state.findings = [];
    state.patterns = [];
    state.dns = [];
    state.selectedDomain = null;
    state.traversal = window.FieldkitTraversal.createState();
    state.cancelRequested = false;
    mergeLocalAnalysis();

    state.busy = true;
    els.discoverBtn.disabled = false;
    els.discoverBtn.innerHTML = "Stop lookup <span class='button-arrow'>×</span>";

    const messages = [state.seeds.length + " seed dibaca lokal"];
    if (parsed.duplicates) messages.push(parsed.duplicates + " duplikat dilewati");
    if (parsed.invalid.length) messages.push(parsed.invalid.length + " URL tidak valid");
    if (parsed.overflow) messages.push("dibatasi 8 seed per run");
    els.feedback.classList.remove("error");
    els.feedback.textContent = messages.join(" · ") + (parsed.invalid.length ? " · " + parsed.invalid[0].reason : "");
    renderFindings();
    setStatus("Membaca parameter URL secara lokal…", true);

    const issues = [];
    const useCT = $("#lookup-ct").checked;
    const useDNS = $("#lookup-dns").checked;

    if (useCT) {
      const roots = [...new Set(state.seeds.map((seed) => seed.root))].slice(0, MAX_CT_LOOKUPS);
      for (let index = 0; index < roots.length; index += 1) {
        if (state.cancelRequested) break;
        const root = roots[index];
        setStatus("Certificate Transparency " + (index + 1) + "/" + roots.length + " · " + root, true);
        try {
          const result = await lookupCertificateTransparency(root, 0);
          messages.push("CT " + root + ": " + result.added + " hostname");
        } catch (error) {
          const reason = error.name === "AbortError" ? "dibatalkan / timeout" : error.message;
          issues.push("CT " + root + ": " + reason);
        }
        renderFindings();
        if (index < roots.length - 1 && !state.cancelRequested) await sleep(1100);
      }
    }

    if (useDNS && !state.cancelRequested) {
      try {
        const roots = [...new Set(state.seeds.map((seed) => seed.root))].slice(0, MAX_DNS_ROOTS);
        await runDnsLookups(roots);
        renderFindings();
        if (state.dns.length) messages.push(state.dns.length + " record DNS");
      } catch (error) {
        issues.push("DNS: " + error.message);
      }
    }

    const cancelled = state.cancelRequested;
    state.busy = false;
    state.cancelRequested = false;

    els.discoverBtn.disabled = false;
    els.discoverBtn.innerHTML = '<span class="button-spark">✦</span> Mulai berburu <span class="button-arrow">↗</span>';
    renderFindings();
    renderLeadQueue();

    const finalParts = [
      cancelled ? "Lookup dihentikan" : "Discovery selesai",
      state.findings.length + " domain kandidat",
      ...messages.slice(1)
    ];
    if (issues.length) finalParts.push(...issues.slice(0, 4));
    finalParts.push("Korelasi bukan bukti kepemilikan.");
    setStatus(finalParts.join(" · "), false);
    toast((cancelled ? "Lookup dihentikan" : "Discovery selesai") + ": " + state.findings.length + " kandidat.");
  }

  async function runPivotQueue() {
    if (state.busy) return;
    const useCT = $("#lookup-ct").checked;
    const useDNS = $("#lookup-dns").checked;
    if (!useCT && !useDNS) {
      toast("Aktifkan minimal satu sumber lookup untuk menjalankan pivot.", true);
      return;
    }

    const batch = window.FieldkitTraversal.takeBatch(state.traversal);
    if (!batch.length) {
      updatePivotControls();
      return;
    }

    state.busy = true;
    state.cancelRequested = false;
    els.discoverBtn.disabled = false;
    els.discoverBtn.innerHTML = "Stop lookup <span class='button-arrow'>×</span>";
    updatePivotControls();

    const issues = [];
    let completed = 0;

    for (let index = 0; index < batch.length; index += 1) {
      const pivot = batch[index];
      if (state.cancelRequested) {
        window.FieldkitTraversal.restore(state.traversal, batch.slice(index));
        break;
      }

      window.FieldkitTraversal.mark(state.traversal, pivot, "running");
      renderFindings();
      let successes = 0;
      let failures = 0;

      if (useCT && !state.cancelRequested) {
        setStatus("Pivot " + (index + 1) + "/" + batch.length + " · Certificate Transparency · " + pivot.domain, true);
        try {
          const result = await lookupCertificateTransparency(pivot.domain, pivot.depth);
          successes += 1;
          setStatus("CT menemukan " + result.added + " hostname di bawah " + pivot.domain, true);
        } catch (error) {
          if (!state.cancelRequested) {
            failures += 1;
            issues.push("CT " + pivot.domain + ": " + (error.name === "AbortError" ? "timeout" : error.message));
          }
        }
      }

      if (useDNS && !state.cancelRequested) {
        try {
          await runDnsLookups([pivot.domain]);
          successes += 1;
        } catch (error) {
          if (!state.cancelRequested) {
            failures += 1;
            issues.push("DNS " + pivot.domain + ": " + error.message);
          }
        }
      }

      if (state.cancelRequested) {
        window.FieldkitTraversal.mark(state.traversal, pivot, "cancelled");
        window.FieldkitTraversal.restore(state.traversal, batch.slice(index));
        break;
      }

      window.FieldkitTraversal.mark(state.traversal, pivot, failures && successes ? "partial" : failures ? "partial" : "done");
      completed += 1;
      renderFindings();
      if (index < batch.length - 1 && !state.cancelRequested) await sleep(650);
    }

    const cancelled = state.cancelRequested;
    state.busy = false;
    state.cancelRequested = false;
    els.discoverBtn.disabled = false;
    els.discoverBtn.innerHTML = '<span class="button-spark">✦</span> Mulai berburu <span class="button-arrow">↗</span>';
    renderFindings();

    const stats = window.FieldkitTraversal.stats(state.traversal);
    const parts = [
      cancelled ? "Pivot dihentikan" : "Pivot selesai",
      completed + " domain diproses",
      stats.queued + " masih dalam antrean",
      state.findings.length + " kandidat total"
    ];
    if (issues.length) parts.push(...issues.slice(0, 3));
    parts.push("Korelasi bukan bukti kepemilikan.");
    setStatus(parts.join(" · "), false);
    toast((cancelled ? "Pivot dihentikan" : "Investigasi lanjutan selesai") + ": " + completed + " domain diproses.");
  }

  function statusLabel(status) {
    const labels = {
      saved: "Belum direview",
      reviewed: "Sudah direview",
      submitted: "Sudah disubmit",
      excluded: "Dikecualikan"
    };
    return labels[status] || labels.saved;
  }

  function renderLeadQueue() {
    $("#lead-count").textContent = state.leads.length;
    $("#queue-count").textContent = state.leads.length + " lead";

    const query = ($("#lead-search")?.value || "").trim().toLowerCase();
    const filter = $("#lead-filter")?.value || "all";
    const leads = state.leads.slice().sort((a, b) => new Date(b.addedAt || 0) - new Date(a.addedAt || 0))
      .filter((lead) => {
        const matchesFilter = filter === "all" || lead.status === filter;
        const haystack = [lead.url, lead.domain, lead.source, lead.evidence, lead.notes].join(" ").toLowerCase();
        return matchesFilter && (!query || haystack.includes(query));
      });

    if (!leads.length) {
      els.leadList.innerHTML = '<div class="graph-empty"><span class="empty-orbit">303</span><strong>' +
        (state.leads.length ? "Nggak ada lead yang cocok." : "Belum ada lead tersimpan.") +
        '</strong><p>' + (state.leads.length ? "Coba hapus filter atau kata kunci." : "Simpan domain dari hasil discovery untuk masuk ke sini.") + '</p></div>';
      return;
    }

    els.leadList.innerHTML = leads.map((lead) => {
      const tagClass = lead.status === "reviewed" ? "reviewed" : lead.status === "submitted" ? "submitted" : lead.status === "excluded" ? "excluded" : "";
      const parsed = window.FieldkitUrl.parseCandidate(lead.url);
      return '<article class="lead-card"><div class="lead-main">' +
        '<div class="lead-url">' + escapeHtml(lead.url) + '</div>' +
        '<div class="lead-meta"><span class="lead-tag ' + tagClass + '">' + escapeHtml(statusLabel(lead.status)) + '</span>' +
        '<span class="lead-tag">' + (parsed.valid ? "Format URL OK" : "Perlu format ulang") + '</span>' +
        (lead.source ? '<span class="lead-tag">' + escapeHtml(lead.source.slice(0, 90)) + '</span>' : "") +
        '</div></div><div class="lead-card-actions"><button class="lead-edit" data-edit-lead="' + escapeHtml(lead.id) + '" type="button">Review / Edit</button></div></article>';
    }).join("");
  }

  function openLeadDialog(id) {
    const lead = state.leads.find((item) => item.id === id);
    if (!lead) return;
    $("#dialog-lead-id").value = lead.id;
    $("#dialog-domain").textContent = lead.url;
    $("#dialog-url").value = lead.url;
    $("#dialog-source").textContent = lead.source || "Sumber belum dicatat.";
    $("#dialog-status").value = lead.status;
    $("#dialog-notes").value = lead.notes || "";
    $("#delete-lead-record").disabled = false;
    $("#lead-dialog").showModal();
  }

  function saveLeadRecord() {
    const id = $("#dialog-lead-id").value;
    const lead = state.leads.find((item) => item.id === id);
    if (!lead) return;
    const nextUrl = $("#dialog-url").value.trim();
    const parsedUrl = window.FieldkitUrl.parseCandidate(nextUrl);
    if (!parsedUrl.valid) {
      toast("URL belum valid untuk submission: " + parsedUrl.reason, true);
      $("#dialog-url").focus();
      return;
    }
    lead.url = nextUrl;
    lead.domain = getDomain(nextUrl);
    lead.status = $("#dialog-status").value;
    lead.notes = $("#dialog-notes").value.trim().slice(0, 1500);
    lead.updatedAt = new Date().toISOString();
    saveState();
    $("#lead-dialog").close();
    renderLeadQueue();
    renderFindings();
    toast("Perubahan lead disimpan.");
  }

  function deleteLeadRecord() {
    const id = $("#dialog-lead-id").value;
    const lead = state.leads.find((item) => item.id === id);
    if (!lead) return;
    if (!window.confirm("Hapus lead ini dari browser?")) return;
    state.leads = state.leads.filter((item) => item.id !== id);
    saveState();
    $("#lead-dialog").close();
    renderLeadQueue();
    renderFindings();
    toast("Lead dihapus dari workspace.");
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
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
  }

  function exportFindings() {
    const payload = {
      app: "303 Signal Hunt",
      exportedAt: new Date().toISOString(),
      seeds: state.seeds.map((seed) => seed.url),
      findings: state.findings,
      dns: state.dns,
      traversal: state.traversal
    };
    download("303-discovery-results.json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
  }

  function exportBackup() {
    const payload = {
      app: "303 Signal Hunt",
      version: 2,
      exportedAt: new Date().toISOString(),
      leads: state.leads
    };
    download("303-signal-hunt-backup.json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
    toast("Backup JSON berhasil dibuat.");
  }

  function exportLeadsJson() {
    download("303-leads.json", JSON.stringify(state.leads, null, 2), "application/json;charset=utf-8");
  }

  function exportCsv() {
    const header = ["url", "domain", "status", "source", "evidence", "notes", "added_at", "updated_at"];
    const rows = [header, ...state.leads.map((lead) => [
      lead.url, lead.domain, lead.status, lead.source, lead.evidence, lead.notes, lead.addedAt, lead.updatedAt || ""
    ])];
    const csv = rows.map((row) => row.map((cell) =>
      '"' + String(cell == null ? "" : cell).replace(/"/g, '""') + '"'
    ).join(",")).join("\r\n");
    download("303-leads.csv", "\uFEFF" + csv, "text/csv;charset=utf-8");
  }

  function exportBatch() {
    const valid = state.leads.filter((lead) =>
      !["excluded", "submitted"].includes(lead.status) &&
      window.FieldkitUrl.parseCandidate(lead.url).valid
    );
    if (!valid.length) {
      toast("Belum ada URL yang siap diekspor.", true);
      return;
    }
    const batch = valid.slice(0, MAX_BULK);
    download(
      "303-submission-batch.txt",
      batch.map((lead) => lead.url).join("\n") + "\n",
      "text/plain;charset=utf-8"
    );
    toast("Export " + batch.length + " URL. Cek duplikat di form IMPHNEN sebelum submit.");
  }

  async function restoreBackup(file) {
    if (!file) return;
    try {
      const payload = JSON.parse(await file.text());
      const rawLeads = Array.isArray(payload) ? payload : (payload.leads || payload.records);
      if (!Array.isArray(rawLeads)) throw new Error("Format backup tidak dikenali.");
      const incoming = rawLeads.map(normalizeLead).filter(Boolean);
      if (!incoming.length && rawLeads.length) throw new Error("Tidak ada lead valid di dalam backup.");
      const merged = new Map(state.leads.map((lead) => [lead.domain, lead]));
      for (const lead of incoming) if (!merged.has(lead.domain)) merged.set(lead.domain, lead);
      state.leads = [...merged.values()];
      saveState();
      renderLeadQueue();
      renderFindings();
      toast(incoming.length + " lead berhasil diimpor.");
    } catch (error) {
      toast(error.message || "File backup tidak bisa dibaca.", true);
    } finally {
      $("#restore-file").value = "";
    }
  }

  function setResultTab(tab) {
    state.resultTab = tab;
    document.querySelectorAll("[data-result-tab]").forEach((button) => {
      const active = button.dataset.resultTab === tab;
      button.classList.toggle("active", active);
      button.setAttribute("aria-selected", String(active));
    });
    $("#graph-panel").hidden = tab !== "graph";
    $("#list-panel").hidden = tab !== "list";
  }

  function setView(view) {
    document.querySelectorAll(".view").forEach((node) =>
      node.classList.toggle("active", node.id === "view-" + view)
    );
    document.querySelectorAll(".nav-item").forEach((node) =>
      node.classList.toggle("active", node.dataset.view === view)
    );
    $("#view-label").textContent = view === "leads" ? "Lead queue" : view === "guide" ? "Field guide" : "Discovery";
    if (window.location.hash !== "#" + view) history.replaceState(null, "", "#" + view);
    if (view === "leads") renderLeadQueue();
  }

  function handleGraphSelection(domain) {
    state.selectedDomain = domain;
    renderGraph();
  }

  els.seedInput.addEventListener("input", () => {
    const count = window.FieldkitDiscovery.extractUrls(els.seedInput.value).length;
    els.seedCount.textContent = count;
    els.feedback.classList.remove("error");
  });

  $("#discover-btn").addEventListener("click", startDiscovery);
  $("#demo-btn").addEventListener("click", () => {
    els.seedInput.value = [
      "https://promo-one.example.com/?from=traffic-source.example.net&utm_campaign=summer-wave",
      "https://promo-two.example.net/?redirect=https%3A%2F%2Flanding.example.org%2Foffer&utm_campaign=summer-wave"
    ].join("\n");
    els.seedCount.textContent = window.FieldkitDiscovery.extractUrls(els.seedInput.value).length;
    els.feedback.textContent = "Contoh dummy dimuat. Domain .example tidak merujuk situs sungguhan.";
    els.feedback.classList.remove("error");
  });
  $("#clear-btn").addEventListener("click", () => {
    els.seedInput.value = "";
    els.seedCount.textContent = "0";
    els.feedback.textContent = "Input dibersihkan.";
    els.feedback.classList.remove("error");
    els.seedInput.focus();
  });

  $("#save-all").addEventListener("click", saveAll);
  $("#run-pivots").addEventListener("click", runPivotQueue);
  $("#export-findings").addEventListener("click", exportFindings);
  $("#backup-btn").addEventListener("click", exportBackup);
  $("#restore-btn").addEventListener("click", () => $("#restore-file").click());
  $("#restore-file").addEventListener("change", (event) => restoreBackup(event.target.files?.[0]));
  $("#export-json").addEventListener("click", exportLeadsJson);
  $("#export-csv").addEventListener("click", exportCsv);
  $("#export-batch").addEventListener("click", exportBatch);
  $("#lead-search").addEventListener("input", renderLeadQueue);
  $("#lead-filter").addEventListener("change", renderLeadQueue);
  $("#finding-search").addEventListener("input", renderFindingList);
  $("#finding-filter").addEventListener("change", renderFindingList);
  $("#save-lead-record").addEventListener("click", saveLeadRecord);
  $("#delete-lead-record").addEventListener("click", deleteLeadRecord);

  document.querySelectorAll("[data-result-tab]").forEach((button) =>
    button.addEventListener("click", () => setResultTab(button.dataset.resultTab))
  );
  document.querySelectorAll("[data-view]").forEach((button) =>
    button.addEventListener("click", () => setView(button.dataset.view))
  );

  document.addEventListener("click", (event) => {
    const pivotButton = event.target.closest("[data-queue-pivot]");
    if (pivotButton) {
      queuePivot(pivotButton.dataset.queuePivot);
      return;
    }
    const saveButton = event.target.closest("[data-save-domain]");
    if (saveButton) {
      saveLead(saveButton.dataset.saveDomain);
      return;
    }
    const expandButton = event.target.closest("[data-expand-domain]");
    if (expandButton) {
      expandDomain(expandButton.dataset.expandDomain);
      return;
    }
    const editButton = event.target.closest("[data-edit-lead]");
    if (editButton) openLeadDialog(editButton.dataset.editLead);
    const graphNode = event.target.closest("[data-graph-domain]");
    if (graphNode) handleGraphSelection(graphNode.dataset.graphDomain);
  });

  els.graph.addEventListener("keydown", (event) => {
    if ((event.key === "Enter" || event.key === " ") && event.target.matches("[data-graph-domain]")) {
      event.preventDefault();
      handleGraphSelection(event.target.dataset.graphDomain);
    }
  });

  window.addEventListener("hashchange", () => {
    const view = window.location.hash.slice(1);
    if (["discover", "leads", "guide"].includes(view)) setView(view);
  });

  loadState();
  renderLeadQueue();
  renderFindings();
  setResultTab("graph");

  const initial = window.location.hash.slice(1);
  if (["discover", "leads", "guide"].includes(initial)) setView(initial);

  if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
    window.addEventListener("load", () => navigator.serviceWorker.register("./sw.js").catch(() => {}));
  }
})();
