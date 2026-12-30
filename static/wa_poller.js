/* ND WhatsApp Gateway V34 — Reliable WhatsApp Status Polling Controller
 *
 * Strictly separates ownership and ordering concepts:
 *   1. lifecycleToken  — incremented ONLY on start()/stop(); never by requests.
 *   2. activeRequest   — owned descriptor { token, reqSeq, controller } for the
 *                        single current request; an older/stopped request can
 *                        NEVER clear or mutate a newer lifecycle's state.
 *   3. requestSeq      — monotonic per-request counter; prevents older in-flight
 *                        requests from overwriting newer applied responses.
 *   4. lastServerSeq   — highest valid backend wa.state_seq applied within the
 *                        current backend state_epoch (resets if backend restarts).
 */
(function (root, factory) {
  const api = factory();
  if (typeof module === "object" && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.createWaPoller = api.createWaPoller;
  }
})(typeof window !== "undefined" ? window : globalThis, function () {
  "use strict";

  const ACTIVE_STATES = new Set([
    "starting",
    "launching",
    "initializing",
    "loading",
    "browser_ready",
    "loading_whatsapp",
    "qr_ready",
    "qr_required",
    "qr_scanned",
    "authenticating",
    "syncing",
    "pairing_ready",
    "reconnecting",
  ]);

  function parseServerSeq(raw) {
    if (raw === null || raw === undefined || raw === "") return null;
    const n = Number(raw);
    if (!Number.isFinite(n) || n <= 0) return null;
    return Math.floor(n);
  }

  function createWaPoller(opts) {
    const fetchStatus = opts.fetchStatus;
    const shouldPoll = opts.shouldPoll || (() => true);
    const onState = opts.onState || (() => {});
    const onAuthChange = opts.onAuthChange || (() => {});
    const onTransientError = opts.onTransientError || (() => {});
    const onTransientRecovered = opts.onTransientRecovered || (() => {});
    const setTimer = opts.setTimeoutFn || ((fn, ms) => setTimeout(fn, ms));
    const clearTimer = opts.clearTimeoutFn || ((id) => clearTimeout(id));
    const AbortCtor = opts.AbortControllerCtor || (typeof AbortController === "function" ? AbortController : null);

    const initialDelayMs = Number.isFinite(opts.initialDelayMs) ? opts.initialDelayMs : 500;
    const activeDelayMs = Number.isFinite(opts.activeDelayMs) ? opts.activeDelayMs : 1200;
    const idleDelayMs = Number.isFinite(opts.idleDelayMs) ? opts.idleDelayMs : 3000;
    const failureThreshold = Number.isFinite(opts.failureThreshold) ? opts.failureThreshold : 3;
    const maxBackoffMs = Number.isFinite(opts.maxBackoffMs) ? opts.maxBackoffMs : 8000;

    let lifecycleToken = 0;
    let requestSeq = 0;
    let lastAppliedReqSeq = 0;
    let lastServerSeq = 0;
    let lastServerEpoch = null;
    let lastAuthState = null;
    let lastConnStatus = null;
    let failCount = 0;
    let timerId = null;
    let activeRequest = null; // { token, reqSeq, controller }
    let running = false;
    let staleCount = 0;
    let ignoredOldLifecycleCount = 0;
    let completedRequests = 0;

    function isOwned(token, reqObj) {
      return running && token === lifecycleToken && activeRequest === reqObj;
    }

    function clearPendingTimer() {
      if (timerId !== null) {
        clearTimer(timerId);
        timerId = null;
      }
    }

    function scheduleNext(token, delayMs) {
      if (!running || token !== lifecycleToken) return;
      clearPendingTimer();
      timerId = setTimer(() => {
        timerId = null;
        tick(token);
      }, delayMs);
    }

    function computeDelay(wa) {
      const st = (wa && (wa.auth_state || wa.connection_status)) || "";
      return ACTIVE_STATES.has(st) ? activeDelayMs : idleDelayMs;
    }

    function computeErrorDelay() {
      return Math.min(maxBackoffMs, 2000 + failCount * 1000);
    }

    async function tick(token) {
      if (!running || token !== lifecycleToken) return;
      if (!shouldPoll()) {
        stop();
        return;
      }
      if (activeRequest !== null) return;

      const myReqSeq = ++requestSeq;
      const ctrl = AbortCtor ? new AbortCtor() : null;
      const reqObj = { token, reqSeq: myReqSeq, controller: ctrl };
      activeRequest = reqObj;
      let nextDelay = idleDelayMs;
      let shouldSchedule = false;

      try {
        const res = await fetchStatus({ signal: ctrl ? ctrl.signal : undefined, requestSeq: myReqSeq });
        // Strict ownership check: stale/stopped/restarted requests MUST NOT mutate state
        if (!isOwned(token, reqObj)) {
          ignoredOldLifecycleCount += 1;
          return;
        }
        completedRequests += 1;

        if (res && res.ok && res.data && res.data.whatsapp) {
          const wa = res.data.whatsapp;
          const hadErrors = failCount >= failureThreshold;
          failCount = 0;
          if (hadErrors) {
            onTransientRecovered();
          }

          const epoch = typeof wa.state_epoch === "string" && wa.state_epoch ? wa.state_epoch : null;
          if (epoch && lastServerEpoch && epoch !== lastServerEpoch) {
            // Backend restarted with a fresh monotonic state_seq stream
            lastServerSeq = 0;
            lastAppliedReqSeq = 0;
          }
          if (epoch) lastServerEpoch = epoch;

          const serverSeq = parseServerSeq(wa.state_seq);
          const isStaleByServerSeq = serverSeq !== null && lastServerSeq > 0 && serverSeq < lastServerSeq;
          const isStaleByReqSeq = serverSeq === null && myReqSeq < lastAppliedReqSeq;

          if (isStaleByServerSeq || isStaleByReqSeq) {
            staleCount += 1;
            nextDelay = activeDelayMs;
          } else {
            if (serverSeq !== null && serverSeq > lastServerSeq) {
              lastServerSeq = serverSeq;
            }
            if (myReqSeq > lastAppliedReqSeq) {
              lastAppliedReqSeq = myReqSeq;
            }
            const nextAuth = wa.auth_state || wa.connection_status || "disconnected";
            const nextConn = wa.connection_status || "disconnected";
            const changed = lastAuthState !== nextAuth || lastConnStatus !== nextConn;
            const prevAuth = lastAuthState;
            lastAuthState = nextAuth;
            lastConnStatus = nextConn;
            onState(wa, { changed, prevAuthState: prevAuth, authState: nextAuth, requestSeq: myReqSeq, serverSeq });
            if (changed) {
              onAuthChange(wa, { prevAuthState: prevAuth, authState: nextAuth });
            }
            nextDelay = computeDelay(wa);
          }
          shouldSchedule = true;
        } else {
          const errReason = res && res.data && res.data.error;
          if (errReason === "cancelled") {
            return;
          }
          failCount += 1;
          if (failCount >= failureThreshold) {
            onTransientError(failCount, res ? res.data : { error: "poll_failed" });
          }
          nextDelay = computeErrorDelay();
          shouldSchedule = true;
        }
      } catch (err) {
        if (!isOwned(token, reqObj)) {
          ignoredOldLifecycleCount += 1;
          return;
        }
        if (err && err.name === "AbortError") {
          return;
        }
        failCount += 1;
        if (failCount >= failureThreshold) {
          onTransientError(failCount, err);
        }
        nextDelay = computeErrorDelay();
        shouldSchedule = true;
      } finally {
        // CRITICAL: Only the request that currently owns activeRequest may clear it.
        if (activeRequest === reqObj) {
          activeRequest = null;
        }
      }

      if (shouldSchedule && running && token === lifecycleToken) {
        scheduleNext(token, nextDelay);
      }
    }

    function start(startOpts) {
      stop();
      const preserveSeq = Boolean(startOpts && startOpts.preserveSeq);
      if (!preserveSeq) {
        lastServerSeq = 0;
        lastAppliedReqSeq = 0;
        lastServerEpoch = null;
      }
      failCount = 0;
      running = true;
      const token = ++lifecycleToken;
      scheduleNext(token, initialDelayMs);
      return token;
    }

    function stop() {
      lifecycleToken += 1;
      running = false;
      clearPendingTimer();
      const prev = activeRequest;
      activeRequest = null;
      if (prev && prev.controller) {
        try {
          prev.controller.abort();
        } catch (_e) {
          // Ignore abort errors
        }
      }
    }

    function getDebugSnapshot() {
      return {
        running,
        inFlight: activeRequest !== null,
        activeReqSeq: activeRequest ? activeRequest.reqSeq : null,
        lifecycleToken,
        requestSeq,
        lastAppliedReqSeq,
        lastServerSeq,
        lastServerEpoch,
        lastAuthState,
        failCount,
        staleCount,
        ignoredOldLifecycleCount,
        completedRequests,
        hasPendingTimer: timerId !== null,
      };
    }

    return {
      start,
      stop,
      getDebugSnapshot,
      _runTickForTest: () => tick(lifecycleToken),
    };
  }

  return { createWaPoller, parseServerSeq, ACTIVE_STATES };
});
