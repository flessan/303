const test = require("node:test");
const assert = require("node:assert/strict");
const {
  MAX_DEPTH,
  MAX_BATCH,
  MAX_TOTAL,
  createState,
  enqueue,
  takeBatch,
  mark,
  restore,
  status,
  stats
} = require("../traversal-core.js");

test("queues valid pivots once and keeps their discovery depth", () => {
  const state = createState();
  assert.deepEqual(enqueue(state, { domain: "child.example.com", depth: 1 }), {
    ok: true,
    pivot: { domain: "child.example.com", depth: 1 }
  });
  assert.equal(enqueue(state, { domain: "child.example.com", depth: 1 }).reason, "queued");
  assert.equal(state.queue.length, 1);
});

test("stops expansion at the configured maximum depth", () => {
  const state = createState();
  assert.equal(MAX_DEPTH, 3);
  assert.equal(enqueue(state, { domain: "layer-three.example", depth: 3 }).reason, "max-depth");
  assert.equal(enqueue(state, { domain: "layer-two.example", depth: 2 }).ok, true);
});

test("limits a pivot batch and the total number of investigated domains", () => {
  const state = createState();
  for (let index = 0; index < MAX_BATCH; index += 1) {
    assert.equal(enqueue(state, { domain: "batch-" + index + ".example", depth: 1 }).ok, true);
  }
  assert.equal(enqueue(state, { domain: "overflow.example", depth: 1 }).reason, "batch-limit");

  for (let round = 0; round < 3; round += 1) {
    const batch = takeBatch(state);
    for (const pivot of batch) mark(state, pivot, "done");
    if (round < 2) {
      for (let index = 0; index < MAX_BATCH; index += 1) {
        enqueue(state, { domain: "round-" + round + "-" + index + ".example", depth: 1 });
      }
    }
  }
  assert.equal(stats(state).investigated, MAX_TOTAL);
  assert.equal(enqueue(state, { domain: "last.example", depth: 1 }).reason, "total-limit");
});

test("restores the current and remaining pivots after cancellation", () => {
  const state = createState();
  for (const domain of ["one.example", "two.example", "three.example"]) {
    enqueue(state, { domain, depth: 1 });
  }
  const batch = takeBatch(state);
  mark(state, batch[0], "running");
  mark(state, batch[0], "cancelled");
  restore(state, batch);
  assert.equal(status(state, "one.example"), "queued");
  assert.deepEqual(state.queue.map((item) => item.domain), ["one.example", "two.example", "three.example"]);
  assert.equal(state.investigated.length, 0);
});
