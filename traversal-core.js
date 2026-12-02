(() => {
  "use strict";

  const MAX_DEPTH = 3;
  const MAX_BATCH = 5;
  const MAX_TOTAL = 15;

  function createState() {
    return { queue: [], investigated: [] };
  }

  function normalizePivot(finding) {
    if (!finding || typeof finding !== "object") return null;
    const domain = String(finding.domain || "").trim().toLowerCase().replace(/\.$/, "");
    if (!domain) return null;
    const parsedDepth = Number(finding.depth);
    const depth = Number.isFinite(parsedDepth) ? Math.max(1, Math.floor(parsedDepth)) : 1;
    return { domain, depth };
  }

  function canQueue(state, finding) {
    const pivot = normalizePivot(finding);
    if (!pivot) return { ok: false, reason: "invalid" };
    if (pivot.depth >= MAX_DEPTH) return { ok: false, reason: "max-depth" };
    if (state.queue.some((item) => item.domain === pivot.domain)) return { ok: false, reason: "queued" };

    const previous = state.investigated.find((item) => item.domain === pivot.domain);
    if (previous && previous.status !== "cancelled") return { ok: false, reason: "investigated" };
    if (state.queue.length >= MAX_BATCH) return { ok: false, reason: "batch-limit" };
    if (state.queue.length + state.investigated.length >= MAX_TOTAL) return { ok: false, reason: "total-limit" };
    return { ok: true, pivot };
  }

  function enqueue(state, finding) {
    const result = canQueue(state, finding);
    if (!result.ok) return result;
    state.queue.push(result.pivot);
    return { ok: true, pivot: result.pivot };
  }

  function takeBatch(state) {
    return state.queue.splice(0, MAX_BATCH);
  }

  function mark(state, pivot, status) {
    const entry = { domain: pivot.domain, depth: pivot.depth, status, updatedAt: new Date().toISOString() };
    const index = state.investigated.findIndex((item) => item.domain === pivot.domain);
    if (index >= 0) state.investigated[index] = entry;
    else state.investigated.push(entry);
    return entry;
  }

  function restore(state, pivots) {
    const candidates = Array.isArray(pivots) ? pivots : [];
    for (const pivot of candidates) {
      const previous = state.investigated.find((item) => item.domain === pivot.domain);
      if (previous && previous.status === "cancelled") {
        state.investigated = state.investigated.filter((item) => item.domain !== pivot.domain);
      }
    }
    const seen = new Set(state.queue.map((item) => item.domain));
    const pending = candidates.filter((item) => {
      if (!item || !item.domain || seen.has(item.domain)) return false;
      seen.add(item.domain);
      return !state.investigated.some((entry) => entry.domain === item.domain);
    });
    state.queue = [...pending, ...state.queue].slice(0, MAX_BATCH);
    return state.queue;
  }

  function get(state, domain) {
    return state.queue.find((item) => item.domain === domain) ||
      state.investigated.find((item) => item.domain === domain) || null;
  }

  function status(state, domain) {
    const queued = state.queue.some((item) => item.domain === domain);
    if (queued) return "queued";
    const item = state.investigated.find((entry) => entry.domain === domain);
    return item ? item.status : null;
  }

  function stats(state) {
    return {
      queued: state.queue.length,
      investigated: state.investigated.length,
      total: state.queue.length + state.investigated.length,
      maxTotal: MAX_TOTAL,
      maxDepth: MAX_DEPTH,
      maxBatch: MAX_BATCH
    };
  }

  const api = {
    MAX_DEPTH,
    MAX_BATCH,
    MAX_TOTAL,
    createState,
    canQueue,
    enqueue,
    takeBatch,
    mark,
    restore,
    get,
    status,
    stats
  };

  if (typeof module !== "undefined" && module.exports) module.exports = api;
  if (typeof globalThis !== "undefined") globalThis.FieldkitTraversal = api;
})();