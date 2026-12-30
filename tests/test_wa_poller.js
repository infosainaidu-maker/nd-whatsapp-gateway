"use strict";

const assert = require("node:assert/strict");
const { test } = require("node:test");
const { createWaPoller, parseServerSeq } = require("../static/wa_poller.js");

function makeFakeClock() {
  let nextId = 1;
  const timers = new Map();
  return {
    setTimeoutFn(fn, ms) {
      const id = nextId++;
      timers.set(id, { fn, ms });
      return id;
    },
    clearTimeoutFn(id) {
      timers.delete(id);
    },
    count() {
      return timers.size;
    },
    async runNext() {
      const first = timers.entries().next();
      if (first.done) return false;
      const [id, entry] = first.value;
      timers.delete(id);
      await entry.fn();
      return true;
    },
  };
}

function makeResp(wa, ok = true) {
  return { ok, status: ok ? 200 : 503, data: ok ? { ok: true, whatsapp: wa } : { ok: false, error: "temp_error" } };
}

test("parseServerSeq handles missing, zero, negative, NaN, and valid values", () => {
  assert.equal(parseServerSeq(null), null);
  assert.equal(parseServerSeq(undefined), null);
  assert.equal(parseServerSeq(""), null);
  assert.equal(parseServerSeq(0), null);
  assert.equal(parseServerSeq(-3), null);
  assert.equal(parseServerSeq("bad"), null);
  assert.equal(parseServerSeq(NaN), null);
  assert.equal(parseServerSeq(7), 7);
  assert.equal(parseServerSeq("12"), 12);
});

test("V34 polling executes 1st, 2nd, 3rd+ requests and never self-invalidates", async () => {
  const clock = makeFakeClock();
  const seen = [];
  const authChanges = [];
  const sequence = [
    { connection_status: "qr_ready", auth_state: "qr_required", state_seq: 2, state_epoch: "ep1", qr_data_url: "data:image/png;base64,QR1" },
    { connection_status: "authenticating", auth_state: "qr_scanned", state_seq: 3, state_epoch: "ep1", qr_data_url: null },
    { connection_status: "authenticating", auth_state: "syncing", state_seq: 4, state_epoch: "ep1", qr_data_url: null },
    { connection_status: "connected", auth_state: "connected", state_seq: 5, state_epoch: "ep1", qr_data_url: null },
  ];
  let idx = 0;

  const poller = createWaPoller({
    fetchStatus: async () => makeResp(sequence[Math.min(idx++, sequence.length - 1)]),
    shouldPoll: () => true,
    onState: (wa) => seen.push(`${wa.auth_state}:${wa.state_seq}`),
    onAuthChange: (wa) => authChanges.push(wa.auth_state),
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
  });

  poller.start();
  await clock.runNext(); // 1st request
  await clock.runNext(); // 2nd request
  await clock.runNext(); // 3rd request
  await clock.runNext(); // 4th request

  assert.deepEqual(seen, ["qr_required:2", "qr_scanned:3", "syncing:4", "connected:5"]);
  assert.deepEqual(authChanges, ["qr_required", "qr_scanned", "syncing", "connected"]);
  assert.equal(clock.count(), 1, "Next timer must remain scheduled after every response");
  assert.equal(poller.getDebugSnapshot().completedRequests, 4);
  poller.stop();
  assert.equal(clock.count(), 0);
});

test("stale backend state_seq responses cannot overwrite newer state", async () => {
  const clock = makeFakeClock();
  const seen = [];
  const seq = [
    { connection_status: "connected", auth_state: "connected", state_seq: 10, state_epoch: "ep1" },
    { connection_status: "qr_ready", auth_state: "qr_required", state_seq: 4, state_epoch: "ep1" }, // stale!
    { connection_status: "connected", auth_state: "connected", state_seq: 11, state_epoch: "ep1" },
  ];
  let idx = 0;

  const poller = createWaPoller({
    fetchStatus: async () => makeResp(seq[idx++]),
    onState: (wa) => seen.push(`${wa.auth_state}:${wa.state_seq}`),
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
  });

  poller.start();
  await clock.runNext();
  await clock.runNext();
  await clock.runNext();

  assert.deepEqual(seen, ["connected:10", "connected:11"]);
  assert.equal(poller.getDebugSnapshot().staleCount, 1);
  poller.stop();
});

test("backend state_epoch change resets state_seq after server restart", async () => {
  const clock = makeFakeClock();
  const seen = [];
  const seq = [
    { connection_status: "connected", auth_state: "connected", state_seq: 42, state_epoch: "boot_A" },
    { connection_status: "qr_ready", auth_state: "qr_required", state_seq: 2, state_epoch: "boot_B" },
  ];
  let idx = 0;

  const poller = createWaPoller({
    fetchStatus: async () => makeResp(seq[idx++]),
    onState: (wa) => seen.push(`${wa.auth_state}:${wa.state_seq}`),
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
  });

  poller.start();
  await clock.runNext();
  await clock.runNext();
  assert.deepEqual(seen, ["connected:42", "qr_required:2"]);
  poller.stop();
});

test("switching views stops polling and returning restarts cleanly without duplicates", async () => {
  const clock = makeFakeClock();
  let view = "connection";
  let hits = 0;

  const poller = createWaPoller({
    fetchStatus: async () => {
      hits += 1;
      return makeResp({ connection_status: "qr_ready", auth_state: "qr_required", state_seq: hits, state_epoch: "ep1" });
    },
    shouldPoll: () => view === "connection",
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
  });

  poller.start();
  poller.start(); // duplicate start must replace previous timer
  assert.equal(clock.count(), 1);
  await clock.runNext();
  assert.equal(hits, 1);

  // Switch away from connection view
  view = "dashboard";
  poller.stop();
  assert.equal(clock.count(), 0);
  assert.equal(poller.getDebugSnapshot().running, false);

  // Return to connection view
  view = "connection";
  poller.start();
  assert.equal(clock.count(), 1);
  await clock.runNext();
  assert.equal(hits, 2);
  poller.stop();
});

test("temporary network errors back off without stopping polling or false disconnect", async () => {
  const clock = makeFakeClock();
  const errors = [];
  let recovered = 0;
  const states = [];
  let attempt = 0;

  const poller = createWaPoller({
    fetchStatus: async () => {
      attempt += 1;
      if (attempt === 1) return makeResp({ connection_status: "connected", auth_state: "connected", state_seq: 1, state_epoch: "ep1" });
      if (attempt >= 2 && attempt <= 4) throw new TypeError("Network down");
      return makeResp({ connection_status: "connected", auth_state: "connected", state_seq: 2, state_epoch: "ep1" });
    },
    onState: (wa) => states.push(wa.auth_state),
    onTransientError: (n) => errors.push(n),
    onTransientRecovered: () => { recovered += 1; },
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
  });

  poller.start();
  await clock.runNext(); // ok connected
  await clock.runNext(); // fail 1 (no error banner yet!)
  await clock.runNext(); // fail 2 (no error banner yet!)
  assert.deepEqual(errors, []);
  await clock.runNext(); // fail 3 -> transient warning
  assert.deepEqual(errors, [3]);
  await clock.runNext(); // recovered!
  assert.equal(recovered, 1);
  assert.deepEqual(states, ["connected", "connected"]);
  assert.equal(clock.count(), 1);
  poller.stop();
});

test("lifecycle race: old pending request resolving after stop+start cannot clear new inFlight or mutate state", async () => {
  const clock = makeFakeClock();
  const seen = [];
  const deferred = [];

  const poller = createWaPoller({
    fetchStatus: ({ signal, requestSeq }) =>
      new Promise((resolve, reject) => {
        deferred.push({ signal, requestSeq, resolve, reject });
      }),
    onState: (wa) => seen.push(`${wa.auth_state}:${wa.state_seq}`),
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
  });

  // 1. Start lifecycle 1 and launch request #1
  poller.start();
  const p1 = clock.runNext();
  assert.equal(deferred.length, 1);
  assert.equal(poller.getDebugSnapshot().inFlight, true);
  assert.equal(poller.getDebugSnapshot().activeReqSeq, 1);

  // 2. Stop polling while request #1 is STILL pending
  poller.stop();
  assert.equal(deferred[0].signal.aborted, true, "Old request signal must be aborted on stop()");
  assert.equal(poller.getDebugSnapshot().inFlight, false);

  // 3. Restart lifecycle 2 and launch request #2
  poller.start();
  const p2 = clock.runNext();
  assert.equal(deferred.length, 2);
  assert.equal(poller.getDebugSnapshot().inFlight, true);
  assert.equal(poller.getDebugSnapshot().activeReqSeq, 2);

  // 4. Old request #1 finally resolves AFTER lifecycle 2 started
  deferred[0].resolve(makeResp({ connection_status: "qr_ready", auth_state: "qr_required", state_seq: 99, state_epoch: "ep1" }));
  await p1;

  // MUST NOT clear request #2's inFlight flag, MUST NOT apply stale UI update, MUST NOT schedule duplicate timer
  const snapMid = poller.getDebugSnapshot();
  assert.equal(snapMid.inFlight, true, "Old request finally block must NOT clear new lifecycle inFlight");
  assert.equal(snapMid.activeReqSeq, 2, "Lifecycle 2 request ownership must remain intact");
  assert.equal(snapMid.ignoredOldLifecycleCount, 1);
  assert.deepEqual(seen, [], "Old request must NOT update UI for new lifecycle");
  assert.equal(clock.count(), 0, "Old request must NOT schedule a duplicate timer");

  // Attempt overlapping tick while request #2 is still running -> MUST be blocked (no duplicate request #3)
  await poller._runTickForTest();
  assert.equal(deferred.length, 2, "Duplicate request must NOT be created while request #2 is in flight");

  // 5. Complete request #2 -> new lifecycle proceeds cleanly and schedules next poll
  deferred[1].resolve(makeResp({ connection_status: "connected", auth_state: "connected", state_seq: 5, state_epoch: "ep1" }));
  await p2;
  assert.equal(poller.getDebugSnapshot().inFlight, false);
  assert.deepEqual(seen, ["connected:5"]);
  assert.equal(clock.count(), 1, "New lifecycle must schedule its next poll cleanly");
  poller.stop();
});

test("lifecycle race: delayed abort/rejection from old request and repeated stop/start cycles stay clean", async () => {
  const clock = makeFakeClock();
  const seen = [];
  const deferred = [];

  const poller = createWaPoller({
    fetchStatus: ({ signal, requestSeq }) =>
      new Promise((resolve, reject) => {
        deferred.push({ signal, requestSeq, resolve, reject });
      }),
    onState: (wa) => seen.push(`${wa.auth_state}:${wa.state_seq}`),
    setTimeoutFn: clock.setTimeoutFn,
    clearTimeoutFn: clock.clearTimeoutFn,
  });

  // Rapid stop/start cycles leaving multiple delayed requests pending
  const promises = [];
  for (let i = 0; i < 4; i++) {
    poller.start();
    promises.push(clock.runNext());
    if (i < 3) poller.stop();
  }
  assert.equal(deferred.length, 4);
  assert.equal(poller.getDebugSnapshot().activeReqSeq, 4);
  assert.equal(poller.getDebugSnapshot().inFlight, true);

  // Reject old requests with both AbortError and network TypeError
  deferred[0].reject(Object.assign(new Error("aborted"), { name: "AbortError" }));
  deferred[1].reject(new TypeError("late network failure"));
  deferred[2].resolve(makeResp({ connection_status: "error", auth_state: "browser_error", state_seq: 50, state_epoch: "ep1" }));
  await Promise.all(promises.slice(0, 3));

  assert.equal(poller.getDebugSnapshot().inFlight, true);
  assert.equal(poller.getDebugSnapshot().activeReqSeq, 4);
  assert.equal(poller.getDebugSnapshot().failCount, 0, "Old rejected requests must NOT increment new lifecycle failCount");
  assert.deepEqual(seen, []);

  // Resolve current request #4 cleanly
  deferred[3].resolve(makeResp({ connection_status: "authenticating", auth_state: "syncing", state_seq: 1, state_epoch: "ep1" }));
  await promises[3];
  assert.equal(poller.getDebugSnapshot().inFlight, false);
  assert.deepEqual(seen, ["syncing:1"]);
  assert.equal(clock.count(), 1);
  poller.stop();
});

