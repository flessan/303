(() => {
  "use strict";
  const STORAGE_KEY = "303-fieldkit-v1";
  const MAX_URL_LENGTH = 300;
  const MAX_BULK = 20;
  const $ = (selector) => document.querySelector(selector);
  const state = { records: [], toastTimer: null };
  const els = {
    leadInput: $("#lead-input"), addLeads: $("#add-leads"), intakeFeedback: $("#intake-feedback"),
    lineCount: $("#line-count"), stats: { total: $("#stat-total"), ready: $("#stat-ready"), review: $("#stat-review"), excluded: $("#stat-excluded") },
    recentList: $("#recent-list"), queueList: $("#queue-list"), queueSearch: $("#queue-search"),
    queueFilter: $("#queue-filter"), toast: $("#toast"), dialog: $("#candidate-dialog")
  };

  function makeId() {
    if (window.crypto && typeof window.crypto.randomUUID === "function") return window.crypto.randomUUID();
    return "r-" + Date.now().toString(36) + "-" + Math.random().toString(36).slice(2, 10);
  }
  function escapeHtml(value) {
    return String(value == null ? "" : value).replace(/[&<>"']/g, (char) => ({
      "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;"
    })[char]);
  }
  function loadState() {
    try {
      const raw = localStorage.getItem(STORAGE_KEY);
      const parsed = raw ? JSON.parse(raw) : [];
      state.records = Array.isArray(parsed) ? parsed.filter((item) => item && typeof item.url === "string" && typeof item.normalized === "string") : [];
    } catch (error) {
      state.records = [];
      showToast("Saved data could not be read. Start with an empty workspace.", true);
    }
  }
  function persist() {
    try { localStorage.setItem(STORAGE_KEY, JSON.stringify(state.records)); return true; }
    catch (error) { showToast("Browser storage is full. Export a backup and remove older records.", true); return false; }
  }
  function showToast(message, isError) {
    els.toast.textContent = message;
    els.toast.classList.toggle("error", Boolean(isError));
    els.toast.classList.add("show");
    window.clearTimeout(state.toastTimer);
    state.toastTimer = window.setTimeout(() => els.toast.classList.remove("show"), 3000);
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
    try { url = new URL(value); } catch (error) { return { valid: false, reason: "Invalid URL format" }; }
    if (url.protocol !== "http:" && url.protocol !== "https:") return { valid: false, reason: "Only HTTP or HTTPS is accepted" };
    if (url.username || url.password) return { valid: false, reason: "Usernames and passwords are not allowed" };
    if (url.port) return { valid: false, reason: "Ports are not allowed" };

    const hostname = url.hostname.toLowerCase().replace(/\.$/, "");
    if (!hostname || hostname === "localhost" || hostname.endsWith(".localhost") || hostname.endsWith(".local") || hostname.endsWith(".internal")) {
      return { valid: false, reason: "Localhost or local hostnames are not allowed" };
    }
    if (hostname.includes(":") || /^\[.*\]$/.test(hostname) || isIPv4(hostname)) return { valid: false, reason: "IP addresses are not allowed" };
    if (!hostname.includes(".") || hostname.length > 253 || hostname.split(".").some((part) =>
      !part || part.length > 63 || !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/i.test(part)
    )) return { valid: false, reason: "Hostname does not look like a public domain" };

    const normalizedHost = hostname.replace(/^www\./i, "");
    let path = url.pathname || "";
    if (path === "/") path = "";
    else path = path.replace(/\/+$/, "");
    const normalized = normalizedHost + path;
    const submissionUrl = "https://" + normalizedHost + path;
    if (submissionUrl.length > MAX_URL_LENGTH) return { valid: false, reason: "Normalized submission URL exceeds 300 characters" };
    return { valid: true, original, submissionUrl, normalized, hostname: normalizedHost };
  }
  function isIPv4(hostname) {
    if (!/^\d{1,3}(\.\d{1,3}){3}$/.test(hostname)) return false;
    return hostname.split(".").every((part) => Number(part) >= 0 && Number(part) <= 255);
  }
  function isReady(record) {
    return record.status !== "excluded" && record.status !== "submitted" &&
      record.assessment === "indicated" && Boolean(record.source && record.source.trim()) &&
      Boolean(record.evidence && record.evidence.trim());
  }
  function isNeedsReview(record) {
    return record.status !== "excluded" && record.status !== "submitted" && !isReady(record);
  }
  function dateLabel(value) {
    const date = new Date(value);
    if (Number.isNaN(date.getTime())) return "Date unknown";
    return new Intl.DateTimeFormat(undefined, { day: "numeric", month: "short", year: "numeric" }).format(date);
  }
  function statusInfo(record) {
    if (record.status === "excluded") return { label: "Excluded", className: "pill-excluded" };
    if (record.status === "submitted") return { label: "Marked submitted", className: "pill-submitted" };
    if (isReady(record)) return { label: "Ready to export", className: "pill-ready" };
    if (record.assessment === "indicated") return { label: "Evidence incomplete", className: "pill-review" };
    if (record.assessment === "insufficient") return { label: "Insufficient evidence", className: "pill-review" };
    if (record.assessment === "benign") return { label: "No indication", className: "pill-review" };
    return { label: "Needs review", className: "pill-review" };
  }

  function render() {
    const ready = state.records.filter(isReady).length;
    els.stats.total.textContent = state.records.length;
    els.stats.ready.textContent = ready;
    els.stats.review.textContent = state.records.filter(isNeedsReview).length;
    els.stats.excluded.textContent = state.records.filter((record) => record.status === "excluded").length;
    $("#nav-count").textContent = state.records.length;
    renderRecent();
    renderQueue();
    $("#queue-summary-count").textContent = state.records.length + " candidates · " + ready + " ready · " +
      state.records.filter((record) => record.status === "submitted").length + " submitted";
  }
  function renderRecent() {
    const records = state.records.slice().sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)).slice(0, 4);
    if (!records.length) {
      els.recentList.innerHTML = '<div class="empty-state"><span class="empty-mark">303</span><strong>Your field notes start here.</strong><p>Paste a public lead above to build your review queue.</p></div>';
      return;
    }
    els.recentList.innerHTML = records.map((record) => {
      const status = statusInfo(record);
      return '<button class="recent-item" type="button" data-record-id="' + escapeHtml(record.id) + '">' +
        '<span class="item-main"><span class="item-url">' + escapeHtml(record.submissionUrl || record.url) + '</span>' +
        '<span class="item-meta"><span>' + escapeHtml(record.category || "Uncategorized") + '</span><span>·</span><span>' + dateLabel(record.createdAt) + '</span></span></span>' +
        '<span class="pill ' + status.className + '">' + status.label + '</span></button>';
    }).join("");
  }
  function renderQueue() {
    const query = (els.queueSearch.value || "").trim().toLowerCase();
    const filter = els.queueFilter.value;
    let records = state.records.slice().sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
    if (query) records = records.filter((record) => [record.url, record.submissionUrl, record.normalized, record.source, record.evidence, record.category].join(" ").toLowerCase().includes(query));
    if (filter === "ready") records = records.filter(isReady);
    if (filter === "review") records = records.filter(isNeedsReview);
    if (filter === "submitted") records = records.filter((record) => record.status === "submitted");
    if (filter === "excluded") records = records.filter((record) => record.status === "excluded");
    if (!records.length) {
      const hasAny = state.records.length > 0;
      els.queueList.innerHTML = '<div class="empty-state"><span class="empty-mark">303</span><strong>' + (hasAny ? "No matching candidates." : "No candidates in the queue.") + '</strong><p>' + (hasAny ? "Try another search or filter." : "Add a few public leads from the overview to begin.") + '</p></div>';
      return;
    }
    els.queueList.innerHTML = records.map((record) => {
      const status = statusInfo(record);
      return '<button class="queue-item" type="button" data-record-id="' + escapeHtml(record.id) + '">' +
        '<span class="item-main"><span class="item-url">' + escapeHtml(record.submissionUrl || record.url) + '</span>' +
        '<span class="item-meta"><span>' + escapeHtml(record.category || "Uncategorized") + '</span><span>·</span><span>' + dateLabel(record.createdAt) + '</span>' +
        (record.source ? '<span>·</span><span>Source added</span>' : '') + '</span></span>' +
        '<span class="item-right"><span class="pill ' + status.className + '">' + status.label + '</span><span class="chevron" aria-hidden="true">›</span></span></button>';
    }).join("");
  }

  function setIntakeFeedback(message, isError) {
    els.intakeFeedback.textContent = message;
    els.intakeFeedback.classList.toggle("error", Boolean(isError));
  }
  function addLeads() {
    const lines = els.leadInput.value.split(/\r?\n/).map((line) => line.replace(/^\s*(?:[-*•]|\d+[.)])\s*/, "").trim()).filter(Boolean);
    if (!lines.length) { setIntakeFeedback("Paste at least one URL or domain first.", true); return; }
    let added = 0, duplicates = 0;
    const invalid = [];
    const existing = new Set(state.records.map((record) => record.normalized));
    lines.forEach((line, index) => {
      const parsed = parseCandidate(line);
      if (!parsed.valid) { invalid.push("Line " + (index + 1) + ": " + parsed.reason); return; }
      if (existing.has(parsed.normalized)) { duplicates += 1; return; }
      state.records.unshift({
        id: makeId(), url: parsed.original, submissionUrl: parsed.submissionUrl, normalized: parsed.normalized,
        hostname: parsed.hostname, category: "Uncategorized", assessment: "unreviewed",
        source: "", evidence: "", status: "candidate", createdAt: new Date().toISOString(),
        reviewedAt: null, submittedAt: null
      });
      existing.add(parsed.normalized);
      added += 1;
    });
    persist(); render();
    if (added) els.leadInput.value = "";
    const parts = [];
    if (added) parts.push(added + " added");
    if (duplicates) parts.push(duplicates + " duplicate(s) skipped");
    if (invalid.length) parts.push(invalid.length + " invalid");
    const invalidDetails = invalid.slice(0, 3).join(" | ");
    setIntakeFeedback(parts.join(" · ") + (invalidDetails ? " — " + invalidDetails : "") + (invalid.length > 3 ? " | +" + (invalid.length - 3) + " more" : "") + (lines.length > MAX_BULK ? " · exports will be split into groups of 20" : ""), invalid.length > 0 && added === 0);
    if (added) showToast(added + " candidate" + (added === 1 ? "" : "s") + " added to the workspace.");
    if (invalid.length) console.info("303 Fieldkit rejected input:", invalid);
  }

  function openRecord(id) {
    const record = state.records.find((item) => item.id === id);
    if (!record) return;
    $("#record-id").value = record.id;
    $("#record-url").textContent = record.submissionUrl || record.url;
    $("#record-normalized").textContent = record.normalized;
    $("#record-category").value = record.category || "Uncategorized";
    $("#record-assessment").value = record.assessment || "unreviewed";
    $("#record-source").value = record.source || "";
    $("#record-evidence").value = record.evidence || "";
    $("#mark-submitted").disabled = record.status === "submitted";
    $("#mark-submitted").textContent = record.status === "submitted" ? "Already marked as submitted" : "Mark as manually submitted";
    $("#exclude-record").textContent = record.status === "excluded" ? "Restore candidate" : "Exclude candidate";
    $("#record-ready-note").textContent = isReady(record)
      ? "Ready: reviewed with a source reference and evidence. Export still requires a final human check."
      : "To become export-ready: record a public source, observations, and select “Suspicious indicators observed”.";
    els.dialog.showModal();
  }
  function saveRecord() {
    const record = state.records.find((item) => item.id === $("#record-id").value);
    if (!record) return;
    const source = $("#record-source").value.trim();
    if (source) {
      try {
        const parsedSource = new URL(source);
        if (parsedSource.protocol !== "http:" && parsedSource.protocol !== "https:") throw new Error("scheme");
      } catch (error) { showToast("Source reference must be a valid HTTP or HTTPS URL.", true); $("#record-source").focus(); return; }
    }
    record.category = $("#record-category").value;
    record.assessment = $("#record-assessment").value;
    record.source = source;
    record.evidence = $("#record-evidence").value.trim();
    record.reviewedAt = new Date().toISOString();
    if (record.status === "excluded") record.status = "candidate";
    persist(); render();
    $("#record-ready-note").textContent = isReady(record)
      ? "Ready: reviewed with a source reference and evidence. Export still requires a final human check."
      : "To become export-ready: record a public source, observations, and select “Suspicious indicators observed”.";
    showToast(isReady(record) ? "Review saved. Candidate is ready for a final check." : "Review saved.");
  }
  function buildAIPrompt(record) {
    return [
      "You are assisting with a cautious public-interest review for the IMPHNEN Berantas Web Ilegal hackathon.",
      "Analyze ONLY the supplied public evidence below. Do not visit, crawl, scan, probe, exploit, or interact with the candidate website.",
      "Do not infer wrongdoing from the domain name alone. Do not invent facts, sources, screenshots, page contents, ownership, or legal conclusions.",
      "If evidence is missing or inconclusive, say INSUFFICIENT EVIDENCE. Distinguish observed facts from inference and benign alternative explanations.",
      "Return: (1) concise summary of observed evidence, (2) possible category, (3) confidence with reasons, (4) missing evidence, (5) cautious recommendation: investigate through lawful public sources, do not report yet, or human review.",
      "A model assessment is not a legal finding and does not determine whether the organizer accepts an entry.", "",
      "CANDIDATE URL: " + (record.submissionUrl || record.url),
      "CATEGORY SELECTED BY RESEARCHER: " + (record.category || "Uncategorized"),
      "PUBLIC SOURCE: " + (record.source || "Not provided"),
      "RESEARCHER NOTES: " + (record.evidence || "No observations provided"),
      "OBSERVATION DATE: " + dateLabel(record.reviewedAt || record.createdAt)
    ].join("\n");
  }
  async function copyText(value) {
    try {
      if (navigator.clipboard && window.isSecureContext) await navigator.clipboard.writeText(value);
      else {
        const field = document.createElement("textarea"); field.value = value;
        field.style.position = "fixed"; field.style.opacity = "0"; document.body.appendChild(field);
        field.select(); const copied = document.execCommand("copy"); field.remove();
        if (!copied) throw new Error("Clipboard unavailable");
      }
      showToast("Copied to clipboard.");
    } catch (error) { showToast("Could not access the clipboard. Select and copy the text manually.", true); }
  }
  function downloadFile(filename, content, mime) {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const link = document.createElement("a"); link.href = url; link.download = filename;
    document.body.appendChild(link); link.click(); link.remove(); URL.revokeObjectURL(url);
  }
  function exportNextBatch() {
    const ready = state.records.filter(isReady).sort((a, b) => new Date(a.createdAt) - new Date(b.createdAt));
    if (!ready.length) { showToast("No export-ready candidates. Review a candidate and add its public source and evidence first.", true); return; }
    const batch = ready.slice(0, MAX_BULK);
    const urls = batch.map((record) => record.submissionUrl);
    const stamp = new Date().toISOString().replace(/[-:]/g, "").replace(/\..+/, "").replace("T", "-");
    downloadFile("303-submission-" + stamp + ".txt", urls.join("\n") + "\n", "text/plain;charset=utf-8");
    showToast("Exported " + batch.length + " reviewed URL(s). Submit them manually in the official form.");
  }
  function exportCSV() {
    const rows = [["url","normalized_key","category","assessment","source","evidence","local_status","created_at","reviewed_at","submitted_at"]];
    state.records.forEach((record) => rows.push([
      record.submissionUrl || record.url, record.normalized, record.category, record.assessment,
      record.source, record.evidence, record.status, record.createdAt, record.reviewedAt || "", record.submittedAt || ""
    ]));
    const csv = rows.map((row) => row.map((cell) => '"' + String(cell == null ? "" : cell).replace(/"/g, '""') + '"').join(",")).join("\r\n");
    downloadFile("303-fieldkit-records.csv", "\uFEFF" + csv, "text/csv;charset=utf-8");
  }
  function exportBackup() {
    const payload = { app: "303 Fieldkit", schemaVersion: 1, exportedAt: new Date().toISOString(), records: state.records };
    downloadFile("303-fieldkit-backup.json", JSON.stringify(payload, null, 2), "application/json;charset=utf-8");
    showToast("JSON backup exported.");
  }
  function markSubmitted() {
    const record = state.records.find((item) => item.id === $("#record-id").value);
    if (!record) return;
    record.status = "submitted"; record.submittedAt = new Date().toISOString();
    persist(); render(); els.dialog.close();
    showToast("Marked locally as manually submitted. No submission was sent by this app.");
  }
  function toggleExcluded() {
    const record = state.records.find((item) => item.id === $("#record-id").value);
    if (!record) return;
    record.status = record.status === "excluded" ? "candidate" : "excluded";
    persist(); render(); els.dialog.close();
    showToast(record.status === "excluded" ? "Candidate excluded from export." : "Candidate restored to queue.");
  }
  function deleteRecord() {
    const id = $("#record-id").value;
    if (!state.records.some((item) => item.id === id)) return;
    if (!window.confirm("Delete this local record permanently? Export a backup first if you need it.")) return;
    state.records = state.records.filter((item) => item.id !== id);
    persist(); render(); els.dialog.close(); showToast("Local record deleted.");
  }
  function setView(view) {
    document.querySelectorAll(".view").forEach((element) => element.classList.toggle("active", element.id === "view-" + view));
    document.querySelectorAll(".nav-item").forEach((element) => element.classList.toggle("active", element.dataset.view === view));
    $("#current-view-label").textContent = view === "queue" ? "Candidate queue" : view === "guide" ? "Field guide" : "Overview";
    if (window.location.hash !== "#" + view) history.replaceState(null, "", "#" + view);
    if (view === "queue") renderQueue();
  }

  document.querySelectorAll("[data-view]").forEach((button) => button.addEventListener("click", () => setView(button.dataset.view)));
  document.querySelectorAll("[data-go]").forEach((button) => button.addEventListener("click", () => setView(button.dataset.go)));
  els.addLeads.addEventListener("click", addLeads);
  els.leadInput.addEventListener("input", () => {
    const lines = els.leadInput.value.split(/\r?\n/).filter((line) => line.trim()).length;
    els.lineCount.textContent = lines + " line" + (lines === 1 ? "" : "s") + " · up to 20 per official bulk submission";
  });
  els.queueSearch.addEventListener("input", renderQueue);
  els.queueFilter.addEventListener("change", renderQueue);
  document.addEventListener("click", (event) => {
    const button = event.target.closest("[data-record-id]");
    if (button) openRecord(button.dataset.recordId);
  });
  $("#save-record").addEventListener("click", saveRecord);
  $("#copy-ai-prompt").addEventListener("click", () => {
    const record = state.records.find((item) => item.id === $("#record-id").value);
    if (record) copyText(buildAIPrompt(record));
  });
  $("#mark-submitted").addEventListener("click", markSubmitted);
  $("#exclude-record").addEventListener("click", toggleExcluded);
  $("#delete-record").addEventListener("click", deleteRecord);
  $("#export-batch").addEventListener("click", exportNextBatch);
  $("#export-csv").addEventListener("click", exportCSV);
  $("#backup-button").addEventListener("click", exportBackup);
  $("#backup-button-bottom").addEventListener("click", exportBackup);
  window.addEventListener("hashchange", () => {
    const view = window.location.hash.replace("#", "");
    if (["overview","queue","guide"].includes(view)) setView(view);
  });

  loadState(); render();
  const initialView = window.location.hash.replace("#", "");
  if (["overview","queue","guide"].includes(initialView)) setView(initialView);
  if ("serviceWorker" in navigator && location.protocol.startsWith("http")) {
    window.addEventListener("load", () => navigator.serviceWorker.register("./sw.js").catch(() => {}));
  }
})();
