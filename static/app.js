/* ND WhatsApp Gateway — Naidu Digital
   Frontend SPA Controller (no fake data, no fake QR, no exposed secrets) */

(function () {
  "use strict";

  const state = {
    view: "dashboard",
    mode: /\.onrender\.com$/i.test(window.location.hostname || "") ? "cloud" : "local",
    admin: null,
    needsSetup: false,
    baseUrl: `${window.location.origin}/api/v1`,
    wa: null,
    waTimer: null,
    apps: [],
    keys: [],
    docsTab: "overview",
  };

  const VIEW_META = {
    dashboard: { title: "Dashboard", subtitle: "Live status, API metrics, and gateway health (V34)" },
    connection: { title: "WhatsApp Connection", subtitle: "Authorized QR-based WhatsApp Web session manager" },
    keys: { title: "API Key Management", subtitle: "Generate, regenerate, test, close, and revoke independent API keys" },
    applications: { title: "Applications", subtitle: "Create, edit, disable, or delete external projects like Naidu Nexus" },
    messages: { title: "Message Management", subtitle: "Dispatch real test & regular messages and attachments via WhatsApp Web" },
    inbox: { title: "Inbox", subtitle: "Real incoming & outgoing WhatsApp conversations (no fake sample data)" },
    bulk: { title: "Bulk Excel Send", subtitle: "Upload Excel/CSV (From | To [dual supported] | Content) — messages only" },
    formats: { title: "Formats & Invoice PDF", subtitle: "Setup Hospital, School, Shop profiles and generate/send Invoice PDFs" },
    otp: { title: "OTP Management", subtitle: "Cryptographically generated, hashed OTP send & verify console" },
    history: { title: "Message History", subtitle: "Searchable delivery ledger with CSV export" },
    webhooks: { title: "Webhooks & Events", subtitle: "HMAC-SHA256 signed outbound webhooks & inbound event log" },
    docs: { title: "API Documentation", subtitle: "REST v1 reference, multipart uploads, webhooks & live API tester" },
    settings: { title: "Settings", subtitle: "Encrypted vault status, gateway URL, browser engine & security" },
  };

  // ---- Utilities ----
  const $ = (sel, root = document) => root.querySelector(sel);
  const $$ = (sel, root = document) => Array.from(root.querySelectorAll(sel));

  function esc(val) {
    return String(val ?? "")
      .replace(/&/g, "&amp;")
      .replace(/</g, "&lt;")
      .replace(/>/g, "&gt;")
      .replace(/"/g, "&quot;")
      .replace(/'/g, "&#39;");
  }

  function fmtDate(iso) {
    if (!iso) return "—";
    try {
      const d = new Date(iso);
      return Number.isNaN(d.getTime()) ? esc(iso) : d.toLocaleString();
    } catch {
      return esc(iso);
    }
  }

  function fmtUptime(sec) {
    sec = Number(sec || 0);
    const h = Math.floor(sec / 3600);
    const m = Math.floor((sec % 3600) / 60);
    const s = sec % 60;
    if (h > 0) return `${h}h ${m}m`;
    if (m > 0) return `${m}m ${s}s`;
    return `${s}s`;
  }

  let _lastToastKey = "";
  let _lastToastAt = 0;
  function toast(message, kind = "info") {
    const key = `${kind}:${message}`;
    const now = Date.now();
    // Deduplicate identical toasts emitted within 4s (prevents polling toast spam)
    if (key === _lastToastKey && now - _lastToastAt < 4000) return;
    _lastToastKey = key;
    _lastToastAt = now;
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.textContent = message;
    $("#toast-root").appendChild(el);
    setTimeout(() => el.remove(), 4200);
  }

  async function copyText(text, label = "Copied to clipboard") {
    try {
      await navigator.clipboard.writeText(text);
      toast(label, "ok");
    } catch {
      const ta = document.createElement("textarea");
      ta.value = text;
      ta.style.position = "fixed";
      ta.style.opacity = "0";
      document.body.appendChild(ta);
      ta.select();
      document.execCommand("copy");
      ta.remove();
      toast(label, "ok");
    }
  }

  async function api(path, opts = {}) {
    const timeoutMs = opts.timeoutMs || 20000;
    const controller = new AbortController();
    let timedOut = false;
    let externalAborted = false;
    const onExternalAbort = () => {
      externalAborted = true;
      controller.abort();
    };
    if (opts.signal) {
      if (opts.signal.aborted) {
        return {
          status: 0,
          ok: false,
          data: { ok: false, error: "cancelled", message: "Request cancelled." },
        };
      }
      opts.signal.addEventListener("abort", onExternalAbort, { once: true });
    }
    const timer = setTimeout(() => {
      timedOut = true;
      controller.abort();
    }, timeoutMs);
    const headers = Object.assign({ "Content-Type": "application/json" }, opts.headers || {});
    let res;
    try {
      res = await fetch(path, {
        method: opts.method || "GET",
        headers,
        credentials: "same-origin",
        signal: controller.signal,
        body: opts.body !== undefined ? JSON.stringify(opts.body) : undefined,
      });
    } catch (err) {
      clearTimeout(timer);
      if (opts.signal) opts.signal.removeEventListener("abort", onExternalAbort);
      if (externalAborted) {
        return {
          status: 0,
          ok: false,
          data: { ok: false, error: "cancelled", message: "Request cancelled." },
        };
      }
      const isAbort = timedOut || (err && err.name === "AbortError");
      return {
        status: 0,
        ok: false,
        data: {
          ok: false,
          error: isAbort ? "timeout" : "network_error",
          message: isAbort
            ? `Request timed out after ${Math.round(timeoutMs / 1000)}s. Server may still be starting up.`
            : "Could not reach the gateway server. Check that it is running and you are online.",
        },
      };
    } finally {
      clearTimeout(timer);
      if (opts.signal) opts.signal.removeEventListener("abort", onExternalAbort);
    }
    let data = {};
    try {
      data = await res.json();
    } catch {
      data = { ok: false, message: `Unexpected response (HTTP ${res.status})` };
    }
    if (res.status === 423 && path.startsWith("/api/admin/") && !path.includes("/auth/")) {
      state.admin = null;
      showLocked();
    } else if (res.status === 401 && path.startsWith("/api/admin/") && !path.includes("/auth/")) {
      state.admin = null;
      showAuth();
    } else if ((res.status === 0 || res.status === 502 || res.status === 503 || res.status === 504) && path.startsWith("/api/admin/") && !path.includes("/auth/") && !path.includes("/whatsapp/status")) {
      // Do NOT kick user to login on temporary network/backend hiccups
      toast(data.message || `Temporary backend error (HTTP ${res.status || "network"}).`, "err");
    }
    return { status: res.status, ok: res.ok && data.ok !== false, data };
  }

  function waPillClass(status) {
    if (status === "connected" || status === "pairing_ready") return "pill-ok";
    if (
      [
        "qr_ready",
        "qr_required",
        "qr_scanned",
        "starting",
        "initializing",
        "launching",
        "loading",
        "browser_ready",
        "loading_whatsapp",
        "reconnecting",
        "authenticating",
        "syncing",
        "session_expired",
        "qr_expired",
        "logged_out",
      ].includes(status)
    ) return "pill-warn";
    if (["error", "network_error", "browser_error"].includes(status)) return "pill-err";
    return "pill-neutral";
  }

  function updateWaIndicators(wa) {
    if (!wa) return;
    state.wa = wa;
    const connSt = wa.connection_status || "disconnected";
    const authSt = wa.auth_state || connSt;
    const labelMap = {
      connected: "Connected",
      qr_ready: "Scan QR Code",
      qr_required: "Scan QR Code",
      qr_scanned: "QR Scanned",
      pairing_ready: "Pairing Code Ready",
      starting: "Starting Browser",
      initializing: "Initializing",
      launching: "Starting Browser",
      loading: "Loading WhatsApp",
      browser_ready: "Browser Ready",
      loading_whatsapp: "Loading WhatsApp",
      authenticating: "Authenticating",
      syncing: "Syncing Chats",
      reconnecting: "Reconnecting",
      session_expired: "QR Expired",
      qr_expired: "QR Expired",
      logged_out: "Logged Out",
      network_error: "Network Error",
      browser_error: "Browser Error",
      error: "Error",
      idle: "Disconnected",
      disconnected: "Disconnected",
      unknown: "Checking Status",
    };
    const dot = $("#sidebar-wa-dot");
    const isConnected = connSt === "connected" && authSt === "connected";
    const isWarn = !isConnected && [
      "qr_ready", "qr_required", "qr_scanned", "pairing_ready",
      "starting", "initializing", "launching", "loading",
      "browser_ready", "loading_whatsapp", "authenticating",
      "syncing", "reconnecting", "session_expired", "qr_expired", "logged_out",
    ].includes(authSt);
    dot.className = "status-dot " + (isConnected ? "dot-online" : (isWarn ? "dot-warn" : "dot-offline"));
    const label = labelMap[authSt] || labelMap[connSt] || authSt;
    $("#sidebar-wa-text").textContent = label;
    const pill = $("#topbar-wa-pill");
    pill.className = "pill " + waPillClass(authSt);
    pill.textContent = `WA: ${label}`;
  }

  // ---- Modal ----
  let _activeModalTimer = null;
  function openModal({ title, bodyHtml, footerHtml = "", wide = false, onMount = null }) {
    if (_activeModalTimer) {
      clearInterval(_activeModalTimer);
      _activeModalTimer = null;
    }
    $("#modal-title").textContent = title;
    $("#modal-body").innerHTML = bodyHtml;
    $("#modal-footer").innerHTML = footerHtml;
    const dlg = $(".modal-dialog", $("#modal-root"));
    if (dlg) dlg.classList.toggle("modal-wide", Boolean(wide));
    $("#modal-root").classList.remove("hidden");
    if (onMount) onMount($("#modal-root"));
  }
  function closeModal() {
    if (_activeModalTimer) {
      clearInterval(_activeModalTimer);
      _activeModalTimer = null;
    }
    $("#modal-root").classList.add("hidden");
    const dlg = $(".modal-dialog", $("#modal-root"));
    if (dlg) dlg.classList.remove("modal-wide");
    $("#modal-body").innerHTML = "";
    $("#modal-footer").innerHTML = "";
  }
  $("#modal-close").addEventListener("click", closeModal);
  $("#modal-backdrop").addEventListener("click", closeModal);

  // ---- Vault Lock / Cloud Sign-In Gate (V30: mode-aware, zero bypass/remember-me) ----
  function showLocked(message, opts = {}) {
    stopWaPoll();
    state.admin = null;
    if (opts.mode) state.mode = opts.mode;
    const isCloud = state.mode === "cloud";
    $("#app-shell").classList.add("hidden");
    $("#auth-screen").classList.remove("hidden");
    const cForm = $("#cloud-login-form");
    const cErr = $("#cloud-login-error");
    const errEl = $("#auth-error");
    const rBtn = $("#vault-retry-btn");
    if (cErr) cErr.classList.add("hidden");
    if (errEl) errEl.classList.add("hidden");

    if (opts.requiresCloudSignin && isCloud) {
      document.title = "ND WhatsApp Gateway V34 | Hosted Sign In";
      if (cForm) cForm.classList.remove("hidden");
      if (rBtn) rBtn.classList.add("hidden");
      $("#auth-subtitle").textContent = message || "Sign in with the hosted vault passphrase configured for this Render deployment.";
      return;
    }

    if (cForm) cForm.classList.add("hidden");
    if (rBtn) rBtn.classList.remove("hidden");
    document.title = isCloud ? "ND WhatsApp Gateway V34 | Hosted Status" : "ND WhatsApp Gateway V34 | Locked";
    const sub = $("#auth-subtitle");
    if (sub) {
      if (message) {
        sub.textContent = message;
      } else if (isCloud) {
        sub.textContent = "Hosted vault is locked or not configured. Verify ND_DATA_DIR=/data and ND_VAULT_PASSPHRASE in Render Dashboard -> Service -> Environment, and confirm the persistent disk is mounted at /data.";
      } else {
        sub.textContent = "Vault is locked. Launch the application and unlock using the native private-phrase dialog and folder picker.";
      }
    }
  }

  // Backward-compatible internal alias used by api() 401/423 handler
  function showAuth() {
    if (state.mode === "cloud") {
      showLocked("Your browser session ended or expired. Sign in again to access the hosted gateway.", {
        mode: "cloud",
        requiresCloudSignin: true,
      });
    } else {
      showLocked("Vault is locked or session expired. Restart the application to unlock.", { mode: "local" });
    }
  }

  let _cloudLoginInFlight = false;
  const cloudLoginForm = $("#cloud-login-form");
  if (cloudLoginForm) {
    cloudLoginForm.addEventListener("submit", async (e) => {
      e.preventDefault();
      if (_cloudLoginInFlight) return;
      _cloudLoginInFlight = true;
      const errEl = $("#cloud-login-error");
      const btn = $("#cloud-login-submit");
      const input = $("#cloud-passphrase");
      if (errEl) errEl.classList.add("hidden");
      btn.disabled = true;
      btn.textContent = "Verifying...";
      try {
        const passphrase = input.value;
        input.value = "";
        const r = await api("/api/admin/auth/cloud-login", { method: "POST", body: { passphrase } });
        if (!r.ok) {
          if (errEl) {
            errEl.textContent = r.data.message || (r.status === 0 ? "Backend unreachable. Retry in a moment." : "Sign-in failed.");
            errEl.classList.remove("hidden");
          }
          return;
        }
        state.mode = r.data.mode || "cloud";
        state.admin = r.data.admin;
        showApp();
      } finally {
        _cloudLoginInFlight = false;
        btn.disabled = false;
        btn.textContent = "Sign In";
      }
    });
  }

  const retryBtn = $("#vault-retry-btn");
  if (retryBtn) {
    retryBtn.addEventListener("click", () => {
      _bootInFlight = false;
      boot();
    });
  }

  // Disable right-click and common view-source/inspect shortcuts
  document.addEventListener("contextmenu", (e) => e.preventDefault());
  document.addEventListener("keydown", (e) => {
    const k = (e.key || "").toLowerCase();
    if (
      e.key === "F12" ||
      (e.ctrlKey && e.shiftKey && (k === "i" || k === "j" || k === "c")) ||
      (e.ctrlKey && (k === "u" || k === "s"))
    ) {
      e.preventDefault();
    }
  });

  function showApp() {
    const isCloud = state.mode === "cloud";
    document.title = isCloud ? "ND WhatsApp Gateway V34 (Cloud) | Naidu Digital" : "ND WhatsApp Gateway V34 | Naidu Digital";
    $("#auth-screen").classList.add("hidden");
    $("#app-shell").classList.remove("hidden");
    const name = state.admin?.full_name || "Vault Owner";
    $("#user-display-name").textContent = name;
    $("#user-avatar").textContent = name.charAt(0).toUpperCase();
    const lockBtn = $("#lock-vault-btn");
    if (lockBtn) {
      lockBtn.disabled = false;
      lockBtn.textContent = isCloud ? "Sign Out" : "Lock & Exit Vault";
      lockBtn.title = isCloud
        ? "Sign out of this browser session without stopping the hosted Render gateway"
        : "Encrypt vault, wipe key from memory, and exit";
    }
    navigate(state.view || "dashboard");
  }

  $("#lock-vault-btn").addEventListener("click", async () => {
    const isCloud = state.mode === "cloud";
    const btn = $("#lock-vault-btn");
    btn.disabled = true;
    btn.textContent = isCloud ? "Signing Out..." : "Encrypting & Locking...";
    try {
      const endpoint = isCloud ? "/api/admin/auth/logout" : "/api/admin/auth/lock";
      await api(endpoint, { method: "POST" });
    } finally {
      state.admin = null;
      if (isCloud) {
        showLocked("Signed out of your browser session. The hosted Render gateway and WhatsApp session remain running.", {
          mode: "cloud",
          requiresCloudSignin: true,
        });
        toast("Signed out. Hosted gateway remains online.", "ok");
      } else {
        showLocked("Vault encrypted, key cleared, and locked. Re-launch the application to unlock again.", {
          mode: "local",
        });
        toast("Vault locked safely.", "ok");
      }
      btn.disabled = false;
      btn.textContent = isCloud ? "Sign Out" : "Lock & Exit Vault";
    }
  });

  // ---- Navigation & Mobile Drawer ----
  function closeSidebar() {
    $("#sidebar").classList.remove("open");
    $("#sidebar-backdrop").classList.remove("open");
  }
  $("#menu-toggle").addEventListener("click", () => {
    $("#sidebar").classList.add("open");
    $("#sidebar-backdrop").classList.add("open");
  });
  $("#sidebar-close").addEventListener("click", closeSidebar);
  $("#sidebar-backdrop").addEventListener("click", closeSidebar);

  $$(".nav-item").forEach((btn) => {
    btn.addEventListener("click", () => {
      closeSidebar();
      navigate(btn.dataset.view);
    });
  });

  $("#topbar-refresh").addEventListener("click", () => navigate(state.view));

  const _waPoller = typeof window.createWaPoller === "function"
    ? window.createWaPoller({
        fetchStatus: ({ signal }) => api("/api/admin/whatsapp/status", { timeoutMs: 10000, signal }),
        shouldPoll: () => Boolean(state.admin && state.view === "connection"),
        initialDelayMs: 500,
        activeDelayMs: 1200,
        idleDelayMs: 3000,
        failureThreshold: 3,
        maxBackoffMs: 8000,
        onState: (wa) => {
          updateWaIndicators(wa);
          renderConnectionPanels(wa);
        },
        onTransientError: (failCount) => {
          const errEl = $("#conn-error");
          if (errEl && errEl.classList.contains("hidden")) {
            errEl.dataset.pollWarn = "1";
            errEl.innerHTML = `<div><strong>Temporary Polling Issue:</strong> Could not refresh WhatsApp status (${failCount} failed attempts). Keeping last known state.</div>`;
            errEl.classList.remove("hidden");
          }
        },
        onTransientRecovered: () => {
          const errEl = $("#conn-error");
          if (errEl && errEl.dataset.pollWarn === "1") {
            delete errEl.dataset.pollWarn;
            errEl.classList.add("hidden");
            errEl.innerHTML = "";
          }
        },
      })
    : null;

  function startWaPoll() {
    if (_waPoller) {
      _waPoller.start({ preserveSeq: true });
    }
  }

  function stopWaPoll() {
    if (_waPoller) {
      _waPoller.stop();
    }
    if (state.waTimer) {
      clearTimeout(state.waTimer);
      clearInterval(state.waTimer);
      state.waTimer = null;
    }
  }

  async function navigate(view) {
    state.view = VIEW_META[view] ? view : "dashboard";
    stopWaPoll();
    $$(".nav-item").forEach((b) => b.classList.toggle("active", b.dataset.view === state.view));
    const meta = VIEW_META[state.view];
    $("#page-title").textContent = meta.title;
    $("#page-subtitle").textContent = meta.subtitle;
    const content = $("#content");
    content.innerHTML = `<div class="card"><span class="muted">Loading ${esc(meta.title)}...</span></div>`;

    try {
      if (state.view === "dashboard") await renderDashboard();
      else if (state.view === "connection") { await renderConnection(); startWaPoll(); }
      else if (state.view === "keys") await renderKeys();
      else if (state.view === "applications") await renderApplications();
      else if (state.view === "messages") await renderMessages();
      else if (state.view === "inbox") await renderInbox();
      else if (state.view === "bulk") await renderBulk();
      else if (state.view === "formats") await renderFormats();
      else if (state.view === "otp") await renderOtp();
      else if (state.view === "history") await renderHistory();
      else if (state.view === "webhooks") await renderWebhooks();
      else if (state.view === "docs") await renderDocs();
      else if (state.view === "settings") await renderSettings();
    } catch (err) {
      content.innerHTML = `<div class="alert alert-danger">Failed to load view: ${esc(err.message)}</div>`;
    }
  }

  // ---- 1. Dashboard ----
  async function renderDashboard() {
    const r = await api("/api/admin/dashboard");
    if (!r.ok) return;
    const { usage, whatsapp, recent_messages, recent_logs, base_url, uptime_seconds } = r.data;
    state.baseUrl = base_url;
    updateWaIndicators(whatsapp);

    const series = usage.daily_series || [];
    const maxVal = Math.max(1, ...series.map((d) => Number(d.total || 0)));
    const barsHtml = series.length
      ? series
          .map((d) => {
            const sentH = Math.round(((d.sent || 0) / maxVal) * 100);
            const failH = Math.round(((d.failed || 0) / maxVal) * 100);
            return `
              <div class="chart-col" title="${esc(d.day)}: ${d.sent} sent, ${d.failed} failed">
                <div class="chart-stack">
                  ${d.failed > 0 ? `<div class="bar-failed" style="height:${Math.max(6, failH)}%"></div>` : ""}
                  ${d.sent > 0 ? `<div class="bar-sent" style="height:${Math.max(6, sentH)}%"></div>` : ""}
                </div>
                <span class="chart-label">${esc((d.day || "").slice(5))}</span>
              </div>`;
          })
          .join("")
      : `<div class="muted small" style="margin:auto;">No message activity yet. Sent and failed counts appear here once messages are dispatched.</div>`;

    const msgRows = (recent_messages || []).length
      ? recent_messages
          .map(
            (m) => `
          <tr>
            <td class="mono">${esc(m.recipient)}</td>
            <td><span class="pill ${m.kind === "otp" ? "pill-gold" : "pill-info"}">${esc(m.kind)}</span></td>
            <td><span class="pill ${m.status === "sent" ? "pill-ok" : "pill-err"}">${esc(m.status)}</span></td>
            <td>${esc(m.app_name || "Admin Console")}</td>
            <td class="small muted">${fmtDate(m.created_at)}</td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="5" class="muted">No messages recorded yet.</td></tr>`;

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="alert alert-warn">
          <strong>Authorized Prototype Notice:</strong> This dashboard operates <strong>without Meta Cloud API credentials</strong>.
          Real WhatsApp messaging uses an unofficial QR-authenticated WhatsApp Web browser session for authorized testing only.
        </div>

        <div class="grid-4">
          <div class="stat-card">
            <div class="stat-label">Messages Sent</div>
            <div class="stat-value">${usage.messages_sent || 0}</div>
            <div class="stat-meta">${usage.messages_today || 0} attempted today • ${usage.messages_failed || 0} failed</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">API Requests</div>
            <div class="stat-value">${usage.total_requests || 0}</div>
            <div class="stat-meta">${usage.requests_today || 0} today across /api/v1/*</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">Active API Keys</div>
            <div class="stat-value">${usage.active_api_keys || 0}</div>
            <div class="stat-meta">${usage.total_applications || 0} registered applications</div>
          </div>
          <div class="stat-card">
            <div class="stat-label">OTPs Verified</div>
            <div class="stat-value">${usage.otps_verified || 0}</div>
            <div class="stat-meta">${usage.total_otps || 0} total OTP records</div>
          </div>
        </div>

        <div class="grid-sidebar">
          <div class="card card-navy stack-md">
            <div class="card-header" style="margin-bottom:0;">
              <div>
                <div class="card-title">WhatsApp Session Health</div>
                <div class="muted small">Real browser session state (never simulated)</div>
              </div>
              <span class="pill ${waPillClass(whatsapp.connection_status)}">${esc(whatsapp.connection_status)}</span>
            </div>
            <div class="grid-2" style="gap:12px;">
              <div>
                <div class="small muted">Session Status</div>
                <div style="font-weight:600; text-transform:capitalize;">${esc(whatsapp.session_status)}</div>
              </div>
              <div>
                <div class="small muted">Reconnection</div>
                <div style="font-weight:600; text-transform:capitalize;">${esc(whatsapp.reconnection_status)}</div>
              </div>
              <div>
                <div class="small muted">Browser Engine</div>
                <div style="font-weight:600;">${esc(whatsapp.browser_channel || (whatsapp.browser_engine_ready ? "Available (Idle)" : "Not Ready"))}</div>
              </div>
              <div>
                <div class="small muted">Gateway Uptime</div>
                <div style="font-weight:600;">${fmtUptime(uptime_seconds)}</div>
              </div>
            </div>
            <div class="row">
              <button class="btn btn-gold btn-sm" id="dash-go-conn">Manage QR Connection</button>
              <button class="btn btn-outline-light btn-sm" id="dash-go-keys">Generate API Key</button>
              <button class="btn btn-outline-light btn-sm" id="dash-go-docs">API Docs &amp; Tester</button>
            </div>
          </div>

          <div class="card">
            <div class="card-header">
              <div class="card-title">7-Day Message Volume</div>
              <span class="pill pill-gold">Gold = Sent • Red = Failed</span>
            </div>
            <div class="chart-bars">${barsHtml}</div>
          </div>
        </div>

        <div class="card">
          <div class="card-header">
            <div class="card-title">Recent Messages</div>
            <button class="btn btn-cream btn-sm" id="dash-go-history">View Full History</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Recipient</th><th>Type</th><th>Status</th><th>Application</th><th>Timestamp</th></tr>
              </thead>
              <tbody>${msgRows}</tbody>
            </table>
          </div>
        </div>

        <div class="card card-cream row-between">
          <div>
            <div class="small muted" style="font-weight:600; text-transform:uppercase;">API Base URL</div>
            <div class="mono" style="font-weight:600; color:var(--navy-900); word-break:break-all;">${esc(base_url)}</div>
          </div>
          <button class="btn btn-navy btn-sm" id="dash-copy-base">Copy Base URL</button>
        </div>
      </div>
    `;

    $("#dash-go-conn").onclick = () => navigate("connection");
    $("#dash-go-keys").onclick = () => navigate("keys");
    $("#dash-go-docs").onclick = () => navigate("docs");
    $("#dash-go-history").onclick = () => navigate("history");
    $("#dash-copy-base").onclick = () => copyText(base_url, "API Base URL copied");
  }

  // ---- 2. WhatsApp Connection ----
  async function renderConnection() {
    const r = await api("/api/admin/whatsapp/status");
    if (!r.ok) return;
    const wa = r.data.whatsapp;
    updateWaIndicators(wa);

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="alert alert-warn">
          <strong>Unofficial Functionality &amp; Limitations:</strong> ${esc(wa.unofficial_notice)}
          No fake QR codes or mock connections are ever generated here.
        </div>

        <div class="grid-sidebar">
          <div class="card stack-md">
            <div class="card-header" style="margin-bottom:0;">
              <div class="card-title">QR Authentication</div>
              <span id="conn-pill" class="pill ${waPillClass(wa.connection_status)}">${esc(wa.connection_status)}</span>
            </div>

            <div id="conn-qr-stage" class="qr-stage"></div>

            <div class="row">
              <button id="btn-wa-connect" class="btn btn-gold">Connect WhatsApp</button>
              <button id="btn-wa-heal" class="btn btn-navy">Auto-Solve / Heal</button>
              <button id="btn-wa-preview" class="btn btn-cream">Preview Live WhatsApp</button>
              <a href="https://web.whatsapp.com" target="_blank" rel="noopener" class="btn btn-outline">Open Official WhatsApp Web</a>
              <button id="btn-wa-disconnect" class="btn btn-danger">Disconnect</button>
              <button id="btn-wa-reset" class="btn btn-outline">Disconnect &amp; Clear Session</button>
            </div>

            <div class="card card-cream stack-sm" style="margin-top:6px;">
              <div class="card-title" style="font-size:14px;">Link with Phone Number (8-Character Pairing Code)</div>
              <div class="small muted">Prefer phone number login instead of QR scan? Enter your WhatsApp number with country code to get the real pairing code from web.whatsapp.com.</div>
              <form id="pairing-form" class="row" style="align-items:flex-end;">
                <div class="field" style="flex:1; min-width:200px;">
                  <label for="pair-phone">WhatsApp Number</label>
                  <input id="pair-phone" type="text" placeholder="+919876543210" required />
                </div>
                <button type="submit" id="btn-pair-submit" class="btn btn-gold">Get Pairing Code</button>
              </form>
              <div id="pair-result" class="hidden"></div>
            </div>
            <div id="conn-error" class="alert alert-danger hidden"></div>
          </div>

          <div class="stack-md">
            <div class="card stack-sm">
              <div class="card-title">Live Session Telemetry</div>
              <div class="grid-2" style="gap:10px; margin-top:6px;">
                <div><div class="small muted">Connection Status</div><div id="conn-stat-connection" style="font-weight:700; text-transform:capitalize;">—</div></div>
                <div><div class="small muted">Session Status</div><div id="conn-stat-session" style="font-weight:700; text-transform:capitalize;">—</div></div>
                <div><div class="small muted">Reconnection Status</div><div id="conn-stat-reconnect" style="font-weight:700; text-transform:capitalize;">—</div></div>
                <div><div class="small muted">Browser Engine</div><div id="conn-stat-browser" style="font-weight:700;">—</div></div>
                <div><div class="small muted">Connected At</div><div id="conn-stat-connected-at" class="small">—</div></div>
                <div><div class="small muted">Last Checked</div><div id="conn-stat-checked" class="small">—</div></div>
              </div>
              <div id="conn-browsers-list" class="small muted" style="padding-top:8px; border-top:1px solid var(--border);"></div>
            </div>

            <div class="card">
              <div class="card-title" style="margin-bottom:10px;">Session Event Log</div>
              <div id="conn-events" class="event-feed"></div>
            </div>
          </div>
        </div>
      </div>
    `;

    let _connectReqBusy = false;
    $("#btn-wa-connect").onclick = async () => {
      if (_connectReqBusy) return;
      _connectReqBusy = true;
      const btn = $("#btn-wa-connect");
      btn.disabled = true;
      btn.textContent = "Launching...";
      try {
        const res = await api("/api/admin/whatsapp/connect", { method: "POST" });
        if (res.ok) {
          updateWaIndicators(res.data.whatsapp);
          renderConnectionPanels(res.data.whatsapp);
          startWaPoll();
          toast("Real WhatsApp Web session launch requested.", "info");
        } else {
          if (res.data && res.data.whatsapp) {
            updateWaIndicators(res.data.whatsapp);
            renderConnectionPanels(res.data.whatsapp);
          }
          toast(res.data.message || "Failed to launch session.", "err");
        }
      } finally {
        _connectReqBusy = false;
        btn.textContent = "Connect WhatsApp";
      }
    };

    $("#btn-wa-disconnect").onclick = async () => {
      const res = await api("/api/admin/whatsapp/disconnect", { method: "POST", body: { clear_session: false } });
      if (res.ok) {
        updateWaIndicators(res.data.whatsapp);
        renderConnectionPanels(res.data.whatsapp);
        toast("WhatsApp session disconnected.", "ok");
      }
    };

    $("#btn-wa-heal").onclick = async () => {
      const btn = $("#btn-wa-heal");
      btn.disabled = true;
      btn.textContent = "Healing...";
      const res = await api("/api/admin/whatsapp/heal", { method: "POST" });
      btn.disabled = false;
      btn.textContent = "Auto-Solve / Heal";
      if (res.ok) {
        updateWaIndicators(res.data.whatsapp);
        renderConnectionPanels(res.data.whatsapp);
        toast("Auto-Solver refreshed & healed the session.", "ok");
      } else {
        toast(res.data.message || "Auto-Solver encountered an issue.", "err");
      }
    };

    $("#btn-wa-preview").onclick = () => {
      const ts = Date.now();
      openModal({
        title: "Live WhatsApp Web Preview (Full View)",
        wide: true,
        bodyHtml: `
          <div class="stack-sm">
            <div class="row-between">
              <span class="small muted">Real-time view of your active WhatsApp Web session. Auto-refreshes every 3 seconds while open.</span>
              <span class="pill pill-ok">Live</span>
            </div>
            <img id="live-wa-img" src="/api/admin/whatsapp/preview?t=${ts}" alt="Live WhatsApp Web Preview" style="width:100%; max-height:74vh; object-fit:contain; border-radius:10px; border:1px solid var(--border); background:#f3efe6;" />
          </div>
        `,
        footerHtml: `
          <button class="btn btn-gold" id="m-wa-refresh">Refresh Now</button>
          <a href="https://web.whatsapp.com" target="_blank" rel="noopener" class="btn btn-navy">Open Official WhatsApp Web</a>
          <button class="btn btn-outline" id="m-wa-close">Close</button>
        `,
        onMount: () => {
          _activeModalTimer = setInterval(() => {
            const img = $("#live-wa-img");
            if (!img || $("#modal-root").classList.contains("hidden")) {
              if (_activeModalTimer) { clearInterval(_activeModalTimer); _activeModalTimer = null; }
              return;
            }
            img.src = `/api/admin/whatsapp/preview?t=${Date.now()}`;
          }, 3000);
          $("#m-wa-close").onclick = closeModal;
          $("#m-wa-refresh").onclick = () => {
            const img = $("#live-wa-img");
            if (img) img.src = `/api/admin/whatsapp/preview?t=${Date.now()}`;
          };
        },
      });
    };

    $("#pairing-form").onsubmit = async (e) => {
      e.preventDefault();
      const btn = $("#btn-pair-submit");
      const out = $("#pair-result");
      btn.disabled = true;
      btn.textContent = "Requesting...";
      out.className = "hidden";
      const res = await api("/api/admin/whatsapp/pairing-code", {
        method: "POST",
        body: { phone: $("#pair-phone").value.trim() },
      });
      btn.disabled = false;
      btn.textContent = "Get Pairing Code";
      if (res.ok && res.data.pairing_code) {
        out.className = "alert alert-success";
        out.innerHTML = `<strong>Pairing Code:</strong> <span class="mono" style="font-size:20px; font-weight:800; letter-spacing:2px;">${esc(res.data.pairing_code)}</span><div class="small" style="margin-top:4px;">On your phone: WhatsApp &rarr; Linked Devices &rarr; Link a Device &rarr; Link with phone number instead &rarr; Enter this code.</div>`;
        toast("Pairing code generated!", "ok");
      } else {
        out.className = "alert alert-danger";
        out.textContent = res.data.message || "Could not get pairing code. Ensure QR screen is loaded first.";
      }
    };

    $("#btn-wa-reset").onclick = () => {
      openModal({
        title: "Clear Persisted Session?",
        bodyHtml: `<p class="muted">This disconnects the browser and deletes local WhatsApp Web login data. You will need to scan a fresh QR code next time.</p>`,
        footerHtml: `
          <button class="btn btn-outline" id="m-cancel">Cancel</button>
          <button class="btn btn-danger" id="m-confirm">Disconnect &amp; Clear</button>
        `,
        onMount: () => {
          $("#m-cancel").onclick = closeModal;
          $("#m-confirm").onclick = async () => {
            closeModal();
            const res = await api("/api/admin/whatsapp/disconnect", { method: "POST", body: { clear_session: true } });
            if (res.ok) {
              updateWaIndicators(res.data.whatsapp);
              renderConnectionPanels(res.data.whatsapp);
              toast("Session disconnected and cleared.", "ok");
            }
          };
        },
      });
    };

    renderConnectionPanels(wa);
  }

  function renderConnectionPanels(wa) {
    if (!$("#conn-qr-stage")) return;
    const st = wa.connection_status || "disconnected";
    const authSt = wa.auth_state || st;
    $("#conn-pill").className = "pill " + waPillClass(st);
    $("#conn-pill").textContent = authSt !== st ? `${authSt} (${st})` : st;
    $("#conn-stat-connection").textContent = authSt !== st ? `${authSt} (${st})` : st;
    $("#conn-stat-session").textContent = wa.session_status || "inactive";
    $("#conn-stat-reconnect").textContent = wa.reconnection_status || "idle";
    const bVer = wa.browser_version ? ` (${wa.browser_version})` : "";
    $("#conn-stat-browser").textContent = (wa.browser_channel || (wa.browser_engine_ready ? "Detected (Idle)" : "Not Found")) + bVer;
    $("#conn-stat-connected-at").textContent = fmtDate(wa.connected_at);
    $("#conn-stat-checked").textContent = fmtDate(wa.last_checked_at);

    const browsers = (wa.available_browsers || []).map((b) => b.channel).join(", ");
    const workerTxt = wa.worker_alive ? "Alive" : "Idle";
    const launchTxt = wa.browser_launch_state || "idle";
    $("#conn-browsers-list").textContent = wa.browser_engine_ready
      ? `Playwright ready • Browsers: ${browsers} • Worker: ${workerTxt} • Launch: ${launchTxt}`
      : `Playwright/browser executable NOT detected • Worker: ${workerTxt}`;

    const errEl = $("#conn-error");
    if (wa.last_error) {
      delete errEl.dataset.pollWarn;
      const cat = wa.last_error_category && wa.last_error_category !== "none" ? wa.last_error_category : "unknown";
      const retryable = wa.last_error_retryable !== false;
      const actionMap = {
        browser_missing: "Install Playwright Chromium (or Chrome/Edge) on the host, then restart.",
        browser_launch_failed: "Chromium failed to start. Check server RAM (>=512MB) and logs, then retry.",
        missing_browser_deps: "Linux browser shared libraries are missing in the container image.",
        profile_locked: "Wait a moment for the previous browser process to exit, then click Connect.",
        profile_not_writable: "Check write permissions and persistent disk mount at /data.",
        launch_failed: "Check server memory/logs and click Connect WhatsApp to retry.",
        network_unavailable: "Outbound DNS/TCP:443 to web.whatsapp.com failed. Check server internet access.",
        dns_failed: "DNS lookup for web.whatsapp.com failed. Check network/DNS settings and retry.",
        whatsapp_load_timeout: "Timed out loading web.whatsapp.com. Check network speed/RAM and retry.",
        navigation_failed: "Check outbound internet access to web.whatsapp.com and click Connect WhatsApp.",
        browser_closed: "The browser exited unexpectedly. Click Connect WhatsApp to relaunch.",
        worker_crashed: "The browser worker exited unexpectedly. Click Connect WhatsApp to restart.",
        worker_start_failed: "Could not start the browser worker thread. Check server resources and retry.",
        auth_stuck_timeout: "Authentication timed out without loading chats. Click Preview Live WhatsApp to inspect, then click Auto-Solve / Heal (keeps saved session).",
        qr_load_timeout: "WhatsApp Web did not display a QR code in time. Click Preview Live WhatsApp to inspect, then click Auto-Solve / Heal or Connect WhatsApp.",
        unsupported_browser: "Redeploy the latest Render Docker build (includes official Google Chrome Stable) or update Chrome on desktop, then click Connect WhatsApp.",
        session_error: "Check Session Event Log and retry if needed.",
      };
      errEl.innerHTML = `
        <div><strong>Error (${esc(cat)}):</strong> ${esc(wa.last_error)}</div>
        <div class="small" style="margin-top:4px;"><strong>Retryable:</strong> ${retryable ? "Yes" : "No"} • <strong>Action:</strong> ${esc(actionMap[cat] || "Review logs and click Connect WhatsApp to retry.")}</div>
      `;
      errEl.classList.remove("hidden");
    } else if (errEl.dataset.pollWarn !== "1") {
      errEl.classList.add("hidden");
    }

    const stage = $("#conn-qr-stage");
    if (st === "connected" && authSt === "connected") {
      stage.innerHTML = `
        <div style="font-size:42px; color:var(--ok);">&#10003;</div>
        <div style="font-weight:700; font-size:16px; color:var(--navy-900);">WhatsApp Web Authenticated &amp; Connected</div>
        <div class="muted small">Messages and OTPs can now be dispatched through your live linked session.</div>
      `;
    } else if (st === "qr_ready" && wa.qr_data_url) {
      stage.innerHTML = `
        <div class="qr-frame"><img src="${wa.qr_data_url}" alt="Live WhatsApp Web QR Code" /></div>
        <div style="font-weight:600; color:var(--navy-900);">Scan with WhatsApp on your phone</div>
        <div class="muted small">Open WhatsApp &rarr; Linked Devices &rarr; Link a Device • Updated ${fmtDate(wa.qr_updated_at)}</div>
      `;
    } else if (st === "pairing_ready" && wa.pairing_code) {
      stage.innerHTML = `
        <div class="pill pill-ok">PAIRING CODE READY</div>
        <div class="mono" style="font-size:28px; font-weight:800; letter-spacing:3px; color:var(--navy-900); margin:10px 0;">${esc(wa.pairing_code)}</div>
        <div class="muted small">On your phone: WhatsApp &rarr; Linked Devices &rarr; Link with phone number instead &rarr; Enter this code for ${esc(wa.pairing_phone || "")}.</div>
      `;
    } else if (st === "session_expired") {
      stage.innerHTML = `
        <div class="pill pill-warn">QR / SESSION EXPIRED</div>
        <div style="font-weight:600; color:var(--navy-900);">QR code expired on WhatsApp Web</div>
        <div class="muted small">Click <strong>Auto-Solve / Heal</strong> or <strong>Connect WhatsApp</strong> to load a fresh QR code.</div>
      `;
    } else if (st === "error") {
      stage.innerHTML = `
        <div class="pill pill-danger">CONNECTION ERROR</div>
        <div style="font-weight:600; color:var(--navy-900);">Could not connect WhatsApp Web</div>
        <div class="muted small">${esc(wa.last_error || "Check browser installation and click Connect WhatsApp to retry.")}</div>
      `;
    } else if (["starting", "launching", "initializing", "loading", "browser_ready", "loading_whatsapp", "reconnecting", "qr_scanned", "authenticating", "syncing"].includes(authSt) || ["starting", "launching", "browser_ready", "loading_whatsapp", "reconnecting", "authenticating"].includes(st)) {
      const msgMap = {
        starting: "Starting browser worker in background...",
        initializing: "Initializing WhatsApp Web browser worker...",
        launching: "Launching browser engine...",
        browser_ready: "Browser ready. Navigating to web.whatsapp.com...",
        loading: "Loading WhatsApp Web login screen...",
        loading_whatsapp: "Loading WhatsApp Web login screen...",
        qr_scanned: "QR code scanned! Waiting for browser authentication confirmation...",
        authenticating: "Authenticating browser session (no aggressive auto-reload)...",
        syncing: "Browser authenticated! Syncing chats — waiting for chat list readiness...",
        reconnecting: "Re-verifying WhatsApp Web session without deleting profile...",
      };
      const label = msgMap[authSt] || msgMap[st] || "Waiting for live WhatsApp Web browser state...";
      const elapsed = Number(wa.auth_elapsed_seconds || 0);
      const sigs = wa.auth_signals || {};
      const sigParts = [
        `nav:${sigs.has_pane_side || sigs.has_nav_sidebar ? "yes" : "no"}`,
        `header:${Number(sigs.header_action_count || 0)}`,
        `search:${sigs.has_search_input ? "yes" : "no"}`,
        `chats:${Number(sigs.chat_row_count || 0)}`,
        `startup:${sigs.has_full_startup_loader ? "yes" : "no"}`,
        `progress:${sigs.has_progress_bar ? "yes" : "no"}`,
      ].join(" • ");
      const showHelp = elapsed >= 20 || ["qr_scanned", "authenticating", "syncing", "loading"].includes(authSt);
      stage.innerHTML = `
        <div class="pill pill-warn">${esc(authSt.replace(/_/g, " ").toUpperCase())}${elapsed > 0 ? ` (${elapsed}s)` : ""}</div>
        <div style="font-weight:600; color:var(--navy-900);">${esc(label)}</div>
        <div class="muted small">Fetching authentic state directly from web.whatsapp.com. State updates automatically without stale overwrites.</div>
        ${showHelp ? `<div class="small mono muted" style="margin-top:6px;">${esc(sigParts)}</div>` : ""}
        ${elapsed >= 45 ? `<div class="small" style="margin-top:6px; color:var(--warn, #9a6700);">Taking longer than usual — click <strong>Preview Live WhatsApp</strong> to inspect the browser screen, or <strong>Auto-Solve / Heal</strong> to safely reload after 60s.</div>` : ""}
      `;
    } else if (authSt === "logged_out") {
      stage.innerHTML = `
        <div class="pill pill-warn">LOGGED OUT</div>
        <div style="font-weight:600; color:var(--navy-900);">WhatsApp Web session was logged out</div>
        <div class="muted small">Click <strong>Connect WhatsApp</strong> to load a fresh QR code and re-link your phone.</div>
      `;
    } else if (authSt === "network_error") {
      stage.innerHTML = `
        <div class="pill pill-danger">NETWORK ERROR</div>
        <div style="font-weight:600; color:var(--navy-900);">Network error reaching web.whatsapp.com</div>
        <div class="muted small">Valid session data is preserved. Check outbound connectivity and retry.</div>
      `;
    } else {
      stage.innerHTML = `
        <div class="pill pill-neutral">NO ACTIVE SESSION</div>
        <div style="font-weight:600; color:var(--navy-900);">WhatsApp is currently disconnected</div>
        <div class="muted small">Click <strong>Connect WhatsApp</strong> to launch a real browser session and retrieve an authentic QR code.</div>
      `;
    }

    const evEl = $("#conn-events");
    const events = wa.events || [];
    evEl.innerHTML = events.length
      ? events
          .map(
            (ev) => `
          <div class="event-item ${esc(ev.level)}">
            <div class="small muted">${fmtDate(ev.ts)}</div>
            <div>${esc(ev.message)}</div>
          </div>`
          )
          .join("")
      : `<div class="muted small">No events yet.</div>`;

    const connectBtn = $("#btn-wa-connect");
    if (connectBtn) {
      const stuck = (st === "authenticating" || st === "loading_whatsapp") && Number(wa.auth_elapsed_seconds || 0) >= 90;
      const workerDead = wa.worker_alive === false;
      connectBtn.disabled = Boolean(wa.connect_in_flight) || (!stuck && !workerDead && [
        "connected",
        "starting",
        "launching",
        "browser_ready",
        "loading_whatsapp",
        "qr_ready",
        "pairing_ready",
        "authenticating",
        "reconnecting",
      ].includes(st));
    }
    $("#btn-wa-disconnect").disabled = st === "disconnected" || st === "idle";
  }

  // ---- 3. API Key Management ----
  async function renderKeys() {
    const [appsRes, keysRes] = await Promise.all([api("/api/admin/applications"), api("/api/admin/keys")]);
    state.apps = appsRes.data.applications || [];
    state.keys = keysRes.data.keys || [];
    state.baseUrl = keysRes.data.base_url || state.baseUrl;

    const appOpts = state.apps.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join("");
    const rows = state.keys.length
      ? state.keys
          .map(
            (k) => `
          <tr>
            <td><strong>${esc(k.name)}</strong></td>
            <td>${esc(k.app_name)}</td>
            <td class="mono">${esc(k.key_prefix)}••••••••${esc(k.key_last4)}</td>
            <td>${k.request_count || 0}</td>
            <td class="small muted">${fmtDate(k.last_used_at)}</td>
            <td><span class="pill ${k.is_active ? "pill-ok" : "pill-err"}">${k.is_active ? "Active" : "Revoked"}</span></td>
            <td>
              <div class="row" style="gap:6px;">
                <button class="btn btn-cream btn-sm" data-edit-key="${esc(k.id)}" data-key-name="${esc(k.name)}">Edit</button>
                <button class="btn btn-navy btn-sm" data-regen-key="${esc(k.id)}">Regenerate</button>
                ${k.is_active
                  ? `<button class="btn btn-outline btn-sm" data-revoke="${esc(k.id)}">Close</button>`
                  : `<button class="btn btn-gold btn-sm" data-reactivate="${esc(k.id)}">Re-open</button>`}
                <button class="btn btn-danger btn-sm" data-del-key="${esc(k.id)}">Delete</button>
              </div>
            </td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="7" class="muted">No API keys created yet. Generate an independent key for your project above.</td></tr>`;

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="card card-cream">
          <div class="card-header">
            <div>
              <div class="card-title">Create New API Key</div>
              <div class="small muted">Keys are hashed with SHA-256 at rest and shown only once upon creation.</div>
            </div>
            <span class="pill pill-gold">Prefix: ndwhatsapp_</span>
          </div>
          <form id="create-key-form" class="grid-3" style="align-items:end;">
            <div class="field">
              <label for="key-app">Application / Project</label>
              <select id="key-app" required>${appOpts || `<option value="">Create an application first</option>`}</select>
            </div>
            <div class="field">
              <label for="key-name">Key Label</label>
              <input id="key-name" type="text" placeholder="e.g. Production Backend Key" required />
            </div>
            <div>
              <button type="submit" class="btn btn-gold btn-block" ${!state.apps.length ? "disabled" : ""}>Generate API Key</button>
            </div>
          </form>
        </div>

        <div class="card stack-sm">
          <div class="card-title">Test API Base URL &amp; Key Connection</div>
          <div class="small muted">Verifies your Base URL and API key on the backend without storing or exposing the key in browser storage.</div>
          <form id="api-conn-test-form" class="grid-3" style="align-items:end;">
            <div class="field">
              <label for="test-base-url">API Base URL</label>
              <input id="test-base-url" type="text" value="${esc(state.baseUrl)}" required />
            </div>
            <div class="field">
              <label for="test-api-key">API Key (ndwhatsapp_...)</label>
              <input id="test-api-key" type="password" placeholder="Paste key to test (never saved)" required autocomplete="off" />
            </div>
            <button type="submit" id="test-api-btn" class="btn btn-navy">Test Connection</button>
          </form>
          <div id="api-conn-test-out" class="hidden"></div>
        </div>

        <div class="card">
          <div class="card-header">
            <div class="card-title">Issued API Keys</div>
            <span class="small muted">API Base URL: <span class="mono">${esc(state.baseUrl)}</span></span>
          </div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>Label</th><th>Project</th><th>Masked Key</th><th>Requests</th><th>Last Used</th><th>Status</th><th>Actions</th></tr>
              </thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    $("#create-key-form").onsubmit = async (e) => {
      e.preventDefault();
      const app_id = $("#key-app").value;
      const name = $("#key-name").value.trim();
      const r = await api("/api/admin/keys", { method: "POST", body: { app_id, name } });
      if (!r.ok) {
        toast(r.data.message || "Failed to generate key.", "err");
        return;
      }
      const plain = r.data.plain_api_key;
      const envSnippet = `ND_WHATSAPP_ENABLED=true\nND_WHATSAPP_API_BASE_URL=${r.data.base_url}\nND_WHATSAPP_API_KEY=${plain}`;
      openModal({
        title: "API Key Generated — Copy Now",
        bodyHtml: `
          <div class="stack-md">
            <div class="alert alert-warn"><strong>Important:</strong> ${esc(r.data.warning)}</div>
            <div class="field">
              <label>Generated API Key</label>
              <div class="row" style="flex-wrap:nowrap;">
                <input type="text" readonly value="${esc(plain)}" class="mono" id="new-key-val" />
                <button class="btn btn-gold btn-sm" id="copy-new-key">Copy</button>
              </div>
            </div>
            <div class="field">
              <label>External Application .env Snippet</label>
              <div class="code-box">${esc(envSnippet)}</div>
              <button class="btn btn-navy btn-sm" id="copy-env-snippet" style="align-self:flex-start;">Copy .env Snippet</button>
            </div>
          </div>
        `,
        footerHtml: `<button class="btn btn-cream" id="m-done">I Have Saved This Key</button>`,
        onMount: () => {
          $("#copy-new-key").onclick = () => copyText(plain, "API key copied!");
          $("#copy-env-snippet").onclick = () => copyText(envSnippet, ".env snippet copied!");
          $("#m-done").onclick = () => { closeModal(); renderKeys(); };
        },
      });
    };

    $("#api-conn-test-form").onsubmit = async (e) => {
      e.preventDefault();
      const out = $("#api-conn-test-out");
      const btn = $("#test-api-btn");
      btn.disabled = true;
      btn.textContent = "Testing...";
      out.className = "hidden";
      const r = await api("/api/admin/api-test", {
        method: "POST",
        body: {
          base_url: $("#test-base-url").value.trim(),
          api_key: $("#test-api-key").value.trim(),
        },
      });
      btn.disabled = false;
      btn.textContent = "Test Connection";
      $("#test-api-key").value = "";
      if (r.ok && r.data.ok) {
        out.className = "alert alert-success";
        out.textContent = `${r.data.message} (HTTP ${r.data.status_code}, ${r.data.latency_ms} ms, WA: ${r.data.whatsapp_status || "unknown"})`;
      } else {
        out.className = "alert alert-danger";
        out.textContent = `Test failed (HTTP ${r.data.status_code || r.status}): ${r.data.message || r.data.error || "Unknown error"}`;
      }
    };

    $$("[data-regen-key]").forEach((btn) => {
      btn.onclick = async () => {
        const r = await api(`/api/admin/keys/${btn.dataset.regenKey}/regenerate`, { method: "POST" });
        if (!r.ok) { toast(r.data.message || "Regenerate failed.", "err"); return; }
        const plain = r.data.plain_api_key;
        openModal({
          title: "API Key Regenerated — Copy Now",
          bodyHtml: `
            <div class="stack-md">
              <div class="alert alert-warn"><strong>Important:</strong> ${esc(r.data.warning)}</div>
              <div class="row" style="flex-wrap:nowrap;">
                <input type="text" readonly value="${esc(plain)}" class="mono" />
                <button class="btn btn-gold btn-sm" id="copy-regen-key">Copy</button>
              </div>
            </div>
          `,
          footerHtml: `<button class="btn btn-cream" id="m-regen-done">Done</button>`,
          onMount: () => {
            $("#copy-regen-key").onclick = () => copyText(plain, "New API key copied!");
            $("#m-regen-done").onclick = () => { closeModal(); renderKeys(); };
          },
        });
      };
    });

    $$("[data-revoke]").forEach((btn) => {
      btn.onclick = async () => {
        const r = await api(`/api/admin/keys/${btn.dataset.revoke}/revoke`, { method: "POST" });
        if (r.ok) { toast("API key closed/revoked.", "ok"); renderKeys(); }
      };
    });
    $$("[data-reactivate]").forEach((btn) => {
      btn.onclick = async () => {
        const r = await api(`/api/admin/keys/${btn.dataset.reactivate}/reactivate`, { method: "POST" });
        if (r.ok) { toast("API key re-opened and active.", "ok"); renderKeys(); }
      };
    });
    $$("[data-edit-key]").forEach((btn) => {
      btn.onclick = () => {
        const kid = btn.dataset.editKey;
        const curName = btn.dataset.keyName || "";
        openModal({
          title: "Edit API Key Label",
          bodyHtml: `<div class="field"><label>Key Label</label><input id="ek-name" value="${esc(curName)}" required /></div>`,
          footerHtml: `<button class="btn btn-outline" id="ek-cancel">Cancel</button><button class="btn btn-gold" id="ek-save">Save Changes</button>`,
          onMount: () => {
            $("#ek-cancel").onclick = closeModal;
            $("#ek-save").onclick = async () => {
              const res = await api(`/api/admin/keys/${kid}`, { method: "PUT", body: { name: $("#ek-name").value.trim() } });
              if (res.ok) { closeModal(); toast("API key updated.", "ok"); renderKeys(); }
              else toast(res.data.message || "Update failed.", "err");
            };
          },
        });
      };
    });
    $$("[data-del-key]").forEach((btn) => {
      btn.onclick = async () => {
        const r = await api(`/api/admin/keys/${btn.dataset.delKey}`, { method: "DELETE" });
        if (r.ok) { toast("API key deleted.", "ok"); renderKeys(); }
      };
    });
  }

  // ---- 4. Applications ----
  async function renderApplications() {
    const r = await api("/api/admin/applications");
    state.apps = r.data.applications || [];
    state.baseUrl = r.data.base_url || state.baseUrl;

    const cards = state.apps.length
      ? state.apps
          .map((a) => {
            const snippet = `ND_WHATSAPP_ENABLED=true\nND_WHATSAPP_API_BASE_URL=${state.baseUrl}\nND_WHATSAPP_API_KEY=PASTE_YOUR_GENERATED_KEY`;
            return `
          <div class="card stack-sm">
            <div class="row-between">
              <div>
                <div class="card-title">${esc(a.name)}</div>
                <div class="small muted">${esc(a.environment)} • ID: <span class="mono">${esc(a.id)}</span></div>
              </div>
              <span class="pill ${a.is_active ? "pill-ok" : "pill-err"}">${a.is_active ? "Active" : "Disabled"}</span>
            </div>
            <p class="small muted">${esc(a.description || "No description provided.")}</p>
            <div class="grid-3" style="gap:8px; padding:10px 0; border-top:1px solid var(--border); border-bottom:1px solid var(--border);">
              <div><div class="small muted">Active Keys</div><strong>${a.active_keys || 0}</strong></div>
              <div><div class="small muted">Today / Limit</div><strong>${a.messages_today || 0} / ${a.daily_limit}</strong></div>
              <div><div class="small muted">Rate / Min</div><strong>${a.rate_limit_per_min}</strong></div>
            </div>
            <div class="row">
              <button class="btn btn-gold btn-sm" data-env="${esc(a.id)}">.env Config</button>
              <button class="btn btn-navy btn-sm" data-edit-app="${esc(a.id)}">Edit</button>
              <button class="btn btn-cream btn-sm" data-toggle-app="${esc(a.id)}" data-active="${a.is_active ? 1 : 0}">${a.is_active ? "Close / Disable" : "Re-open"}</button>
              <button class="btn btn-outline btn-sm" data-del-app="${esc(a.id)}">Delete</button>
            </div>
            <pre class="hidden" id="snip-${esc(a.id)}">${esc(snippet)}</pre>
          </div>`;
          })
          .join("")
      : `<div class="card muted">No applications yet. Create your first project above.</div>`;

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="card card-cream row-between">
          <div>
            <div class="card-title">Connected Applications &amp; Projects</div>
            <div class="small muted">Each application has independent API keys, rate limits, and daily quotas.</div>
          </div>
          <button id="btn-new-app" class="btn btn-gold">+ Register Application</button>
        </div>
        <div class="grid-2">${cards}</div>
      </div>
    `;

    $("#btn-new-app").onclick = () => {
      openModal({
        title: "Register New Application",
        bodyHtml: `
          <form id="new-app-form" class="stack-md">
            <div class="field"><label>Application Name</label><input id="app-name" required placeholder="e.g. Naidu Billing CRM" /></div>
            <div class="field"><label>Description</label><input id="app-desc" placeholder="Backend service using WhatsApp OTP & alerts" /></div>
            <div class="grid-2">
              <div class="field"><label>Environment</label>
                <select id="app-env"><option value="production">Production</option><option value="staging">Staging</option><option value="testing">Testing</option></select>
              </div>
              <div class="field"><label>Daily Message Limit</label><input id="app-daily" type="number" min="1" value="1000" required /></div>
            </div>
            <div class="field"><label>Rate Limit (requests / min)</label><input id="app-rate" type="number" min="1" value="60" required /></div>
          </form>
        `,
        footerHtml: `<button class="btn btn-outline" id="m-cancel">Cancel</button><button class="btn btn-gold" id="m-save">Create Application</button>`,
        onMount: () => {
          $("#m-cancel").onclick = closeModal;
          $("#m-save").onclick = async () => {
            const payload = {
              name: $("#app-name").value.trim(),
              description: $("#app-desc").value.trim(),
              environment: $("#app-env").value,
              daily_limit: Number($("#app-daily").value || 1000),
              rate_limit_per_min: Number($("#app-rate").value || 60),
            };
            const res = await api("/api/admin/applications", { method: "POST", body: payload });
            if (!res.ok) { toast(res.data.message || "Could not create app.", "err"); return; }
            closeModal();
            toast("Application registered.", "ok");
            renderApplications();
          };
        },
      });
    };

    $$("[data-env]").forEach((btn) => {
      btn.onclick = () => {
        const text = $(`#snip-${btn.dataset.env}`).textContent;
        openModal({
          title: "Backend Integration (.env)",
          bodyHtml: `
            <div class="stack-sm">
              <p class="small muted">Add these variables to your application's secure backend environment. Never expose your API key in frontend JavaScript.</p>
              <div class="code-box">${esc(text)}</div>
            </div>
          `,
          footerHtml: `<button class="btn btn-gold" id="m-copy-snip">Copy .env Block</button><button class="btn btn-outline" id="m-close-snip">Close</button>`,
          onMount: () => {
            $("#m-copy-snip").onclick = () => copyText(text, ".env snippet copied!");
            $("#m-close-snip").onclick = closeModal;
          },
        });
      };
    });

    $$("[data-edit-app]").forEach((btn) => {
      btn.onclick = () => {
        const a = state.apps.find((x) => x.id === btn.dataset.editApp);
        if (!a) return;
        openModal({
          title: `Edit Application: ${a.name}`,
          bodyHtml: `
            <div class="stack-md">
              <div class="field"><label>Application Name</label><input id="ea-name" value="${esc(a.name)}" required /></div>
              <div class="field"><label>Description</label><input id="ea-desc" value="${esc(a.description || "")}" /></div>
              <div class="grid-2">
                <div class="field"><label>Environment</label>
                  <select id="ea-env">
                    <option value="production" ${a.environment === "production" ? "selected" : ""}>Production</option>
                    <option value="staging" ${a.environment === "staging" ? "selected" : ""}>Staging</option>
                    <option value="testing" ${a.environment === "testing" ? "selected" : ""}>Testing</option>
                  </select>
                </div>
                <div class="field"><label>Daily Message Limit</label><input id="ea-daily" type="number" min="1" value="${esc(a.daily_limit)}" required /></div>
              </div>
              <div class="field"><label>Rate Limit (requests / min)</label><input id="ea-rate" type="number" min="1" value="${esc(a.rate_limit_per_min)}" required /></div>
            </div>
          `,
          footerHtml: `<button class="btn btn-outline" id="ea-cancel">Cancel</button><button class="btn btn-gold" id="ea-save">Save Changes</button>`,
          onMount: () => {
            $("#ea-cancel").onclick = closeModal;
            $("#ea-save").onclick = async () => {
              const res = await api(`/api/admin/applications/${a.id}`, {
                method: "PUT",
                body: {
                  name: $("#ea-name").value.trim(),
                  description: $("#ea-desc").value.trim(),
                  environment: $("#ea-env").value,
                  daily_limit: Number($("#ea-daily").value || 1000),
                  rate_limit_per_min: Number($("#ea-rate").value || 60),
                },
              });
              if (!res.ok) { toast(res.data.message || "Update failed.", "err"); return; }
              closeModal();
              toast("Application updated.", "ok");
              renderApplications();
            };
          },
        });
      };
    });

    $$("[data-toggle-app]").forEach((btn) => {
      btn.onclick = async () => {
        const nextActive = btn.dataset.active !== "1";
        const res = await api(`/api/admin/applications/${btn.dataset.toggleApp}`, { method: "PUT", body: { is_active: nextActive } });
        if (res.ok) { toast(`Application ${nextActive ? "enabled" : "disabled"}.`, "ok"); renderApplications(); }
      };
    });

    $$("[data-del-app]").forEach((btn) => {
      btn.onclick = async () => {
        const res = await api(`/api/admin/applications/${btn.dataset.delApp}`, { method: "DELETE" });
        if (res.ok) { toast("Application removed.", "ok"); renderApplications(); }
      };
    });
  }

  // ---- 5. Message Management ----
  async function renderMessages() {
    const [appsRes, waRes] = await Promise.all([api("/api/admin/applications"), api("/api/admin/whatsapp/status")]);
    const apps = appsRes.data.applications || [];
    const wa = waRes.data.whatsapp;
    updateWaIndicators(wa);
    const appOpts = apps.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join("");

    $("#content").innerHTML = `
      <div class="stack-lg">
        ${wa.connection_status !== "connected" ? `<div class="alert alert-danger"><strong>WhatsApp Disconnected:</strong> Sending will honestly return HTTP 503 until you connect a real WhatsApp Web QR session.</div>` : ""}

        <div class="grid-sidebar">
          <div class="card">
            <div class="card-title" style="margin-bottom:14px;">Send WhatsApp Message</div>
            <form id="send-msg-form" class="stack-md">
              <div class="grid-2">
                <div class="field">
                  <label for="msg-to">Recipient (International Format)</label>
                  <input id="msg-to" type="text" required placeholder="+919876543210" />
                </div>
                <div class="field">
                  <label for="msg-app">Attribute to Application</label>
                  <select id="msg-app"><option value="">Admin Console</option>${appOpts}</select>
                </div>
              </div>
              <div class="field">
                <label for="msg-ref">Reference ID (Optional)</label>
                <input id="msg-ref" type="text" placeholder="e.g. INV-1024" />
              </div>
              <div class="field">
                <label for="msg-body">Message Body</label>
                <textarea id="msg-body" required placeholder="Type your message..."></textarea>
              </div>
              <div id="send-msg-result" class="hidden"></div>
              <button type="submit" id="send-msg-btn" class="btn btn-gold">Send Real Message</button>
            </form>
          </div>

          <div class="card card-cream stack-sm">
            <div class="card-title">Send PDF / File Attachment + Text</div>
            <p class="small muted">Attach any PDF, invoice, image, Excel, or document file with an optional message caption.</p>
            <form id="send-doc-form" class="stack-sm">
              <div class="field">
                <label for="doc-to">Recipient (International Format)</label>
                <input id="doc-to" type="text" required placeholder="+919876543210" />
              </div>
              <div class="field">
                <label for="doc-file">Attachment File (.pdf, .png, .jpg, .xlsx, .docx, .csv)</label>
                <input id="doc-file" type="file" accept=".pdf,.png,.jpg,.jpeg,.xlsx,.csv,.txt,.doc,.docx" required />
                <div id="doc-file-preview" class="hidden" style="margin-top:8px; padding:10px; border:1px solid var(--border); border-radius:8px; background:#fff;"></div>
              </div>
              <div class="field">
                <label for="doc-caption">Caption / Text Message</label>
                <textarea id="doc-caption" style="min-height:70px;" placeholder="Message sent along with your PDF / attachment..."></textarea>
              </div>
              <div id="doc-upload-progress" class="hidden" style="background:rgba(10,22,40,0.08); border-radius:6px; overflow:hidden; height:8px;">
                <div id="doc-upload-bar" style="height:100%; width:0%; background:var(--gold-500); transition:width 0.15s;"></div>
              </div>
              <div id="doc-upload-label" class="small muted hidden"></div>
              <div id="send-doc-result" class="hidden"></div>
              <button type="submit" id="send-doc-btn" class="btn btn-navy">Send Attachment + Text</button>
            </form>
          </div>
        </div>

        <div class="card card-cream stack-sm">
          <div class="card-title">Quick Message Templates</div>
          <div class="row">
            <button type="button" class="btn btn-outline btn-sm" data-tpl="Hello from Naidu Digital! Your account update is ready.">Welcome / Account Update</button>
            <button type="button" class="btn btn-outline btn-sm" data-tpl="Payment confirmation from Naidu Digital: we have received your payment. Thank you!">Payment Receipt</button>
            <button type="button" class="btn btn-outline btn-sm" data-tpl="Reminder from Naidu Digital: your scheduled appointment is coming up soon.">Appointment Reminder</button>
          </div>
        </div>
      </div>
    `;

    $$("[data-tpl]").forEach((b) => {
      b.onclick = () => { $("#msg-body").value = b.dataset.tpl; };
    });

    const docFileInput = $("#doc-file");
    const docPreview = $("#doc-file-preview");
    docFileInput.onchange = () => {
      const f = docFileInput.files && docFileInput.files[0];
      if (!f) { docPreview.className = "hidden"; docPreview.innerHTML = ""; return; }
      const kb = (f.size / 1024).toFixed(1);
      const isImg = f.type && f.type.startsWith("image/");
      docPreview.className = "stack-sm";
      docPreview.innerHTML = `
        <div class="row-between">
          <span class="small"><strong>${esc(f.name)}</strong> (${kb} KB)</span>
          <button type="button" id="doc-file-clear" class="btn btn-outline btn-sm">Remove</button>
        </div>
        ${isImg ? `<img id="doc-thumb" alt="Preview" style="max-height:140px; max-width:100%; border-radius:6px; object-fit:contain;" />` : ""}
      `;
      $("#doc-file-clear").onclick = () => {
        docFileInput.value = "";
        docPreview.className = "hidden";
        docPreview.innerHTML = "";
      };
      if (isImg) {
        const reader = new FileReader();
        reader.onload = () => { const img = $("#doc-thumb"); if (img) img.src = String(reader.result || ""); };
        reader.readAsDataURL(f);
      }
    };

    $("#send-doc-form").onsubmit = async (e) => {
      e.preventDefault();
      const file = $("#doc-file").files[0];
      const out = $("#send-doc-result");
      const btn = $("#send-doc-btn");
      const progWrap = $("#doc-upload-progress");
      const progBar = $("#doc-upload-bar");
      const progLbl = $("#doc-upload-label");
      if (!file) { toast("Please choose a file to attach.", "err"); return; }
      btn.disabled = true;
      btn.textContent = "Uploading & Sending...";
      out.className = "hidden";
      progWrap.classList.remove("hidden");
      progLbl.classList.remove("hidden");
      progBar.style.width = "5%";
      progLbl.textContent = `Uploading '${file.name}' (${(file.size / 1024).toFixed(1)} KB)...`;
      try {
        const fd = new FormData();
        fd.append("to", $("#doc-to").value.trim());
        fd.append("app_id", $("#msg-app").value);
        fd.append("filename", file.name);
        fd.append("mime_type", file.type || "");
        fd.append("caption", $("#doc-caption").value.trim());
        fd.append("idempotency_key", `ui-doc-${Date.now()}-${Math.random().toString(36).slice(2, 10)}`);
        fd.append("file", file, file.name);

        const r = await new Promise((resolve) => {
          const xhr = new XMLHttpRequest();
          xhr.open("POST", "/api/admin/documents/send", true);
          xhr.withCredentials = true;
          xhr.timeout = 110000;
          xhr.upload.onprogress = (ev) => {
            if (ev.lengthComputable) {
              const pct = Math.min(85, Math.round((ev.loaded / ev.total) * 85));
              progBar.style.width = `${pct}%`;
              progLbl.textContent = pct >= 85 ? "Uploaded to gateway — sending through WhatsApp Web..." : `Uploading ${pct}%...`;
            }
          };
          xhr.onload = () => {
            progBar.style.width = "100%";
            let parsed = {};
            try { parsed = JSON.parse(xhr.responseText || "{}"); } catch {}
            resolve({ status: xhr.status, ok: xhr.status >= 200 && xhr.status < 300 && parsed.ok !== false, data: parsed });
          };
          xhr.onerror = () => resolve({ status: 0, ok: false, data: { error: "network_error", message: "Network error during attachment upload." } });
          xhr.ontimeout = () => resolve({ status: 0, ok: false, data: { error: "timeout", message: "Attachment upload/send timed out." } });
          xhr.send(fd);
        });
        progLbl.classList.add("hidden");
        if (r.ok && r.data.status === "sent") {
          out.className = "alert alert-success";
          out.textContent = `[SENT] Attachment '${r.data.filename}' sent & verified in WhatsApp chat! (ID: ${r.data.message_id || ""})`;
          toast("Attachment sent & verified!", "ok");
        } else if (r.data && (r.data.status === "sent_unconfirmed" || r.data.status === "timeout")) {
          const stLbl = r.data.delivery_stage || r.data.status.toUpperCase();
          out.className = "alert alert-warning";
          out.textContent = `[${stLbl}] (HTTP ${r.status}): ${r.data.message || "Send outcome is uncertain/timed out. Check WhatsApp chat before retrying to avoid duplicates."}`;
          toast("Send unconfirmed/timed out — check WhatsApp chat.", "err");
        } else {
          const stLbl = (r.data && r.data.delivery_stage) || "FAILED";
          out.className = "alert alert-danger";
          out.textContent = `[${stLbl}] HTTP ${r.status} (${r.data.error || r.data.error_code || "failed"}): ${r.data.message}`;
          toast("Attachment NOT sent — see error.", "err");
        }
      } catch (err) {
        out.className = "alert alert-danger";
        out.textContent = String(err.message || err);
      } finally {
        progWrap.classList.add("hidden");
        progBar.style.width = "0%";
        btn.disabled = false;
        btn.textContent = "Send Attachment + Text";
      }
    };

    $("#send-msg-form").onsubmit = async (e) => {
      e.preventDefault();
      const btn = $("#send-msg-btn");
      const out = $("#send-msg-result");
      btn.disabled = true;
      btn.textContent = "Dispatching...";
      out.className = "hidden";
      const r = await api("/api/admin/messages/send", {
        method: "POST",
        body: {
          to: $("#msg-to").value.trim(),
          app_id: $("#msg-app").value,
          reference_id: $("#msg-ref").value.trim(),
          message: $("#msg-body").value.trim(),
        },
      });
      btn.disabled = false;
      btn.textContent = "Send Real Message";
      if (r.ok) {
        out.className = "alert alert-success";
        out.textContent = `Message sent! ID: ${r.data.message.id}`;
        toast("Real message submitted.", "ok");
      } else {
        out.className = "alert alert-danger";
        out.textContent = `HTTP ${r.status} (${r.data.error}): ${r.data.message}`;
        toast("Message not sent — see error details.", "err");
      }
    };
  }

  // ---- 5a. Real Inbox & Conversations (V29) ----
  async function renderInbox() {
    $("#content").innerHTML = `
      <div class="stack-md">
        <div class="card card-cream row-between">
          <div>
            <div class="card-title">Live WhatsApp Inbox</div>
            <div class="small muted">Displays real incoming chat previews and your outgoing gateway messages. Zero fake sample conversations.</div>
          </div>
          <div class="row">
            <input id="inbox-search" placeholder="Search contact, phone, message..." style="min-width:220px;" />
            <button id="inbox-refresh" class="btn btn-navy btn-sm">Refresh</button>
          </div>
        </div>
        <div class="grid-sidebar">
          <div class="card stack-sm" style="max-height:65vh; overflow-y:auto;">
            <div class="card-title">Conversations</div>
            <div id="inbox-conv-list" class="stack-sm small muted">Loading conversations...</div>
          </div>
          <div class="card stack-sm" style="max-height:65vh; overflow-y:auto;">
            <div class="row-between">
              <div class="card-title" id="inbox-thread-title">All Messages</div>
              <select id="inbox-dir-filter" style="width:auto;">
                <option value="">All</option>
                <option value="in">Incoming</option>
                <option value="out">Outgoing</option>
              </select>
            </div>
            <div id="inbox-msg-list" class="stack-sm small muted">Loading messages...</div>
          </div>
        </div>
      </div>
    `;

    let activePhone = "";
    async function loadInbox() {
      const search = $("#inbox-search").value.trim();
      const dir = $("#inbox-dir-filter").value;
      const [cRes, mRes] = await Promise.all([
        api(`/api/admin/inbox/conversations?search=${encodeURIComponent(search)}`),
        api(`/api/admin/inbox/messages?phone=${encodeURIComponent(activePhone)}&direction=${encodeURIComponent(dir)}&search=${encodeURIComponent(search)}`),
      ]);
      const convs = (cRes.ok && cRes.data.conversations) || [];
      const msgs = (mRes.ok && mRes.data.messages) || [];
      const cBox = $("#inbox-conv-list");
      const mBox = $("#inbox-msg-list");
      if (!convs.length) {
        cBox.innerHTML = `<div class="muted small">No real conversations captured yet. Connect WhatsApp or send a message to see live data.</div>`;
      } else {
        cBox.innerHTML = convs.map((c) => `
          <div class="event-item" style="cursor:pointer; ${activePhone === c.phone ? "border-color:var(--gold-500); background:#fffaf0;" : ""}" data-inbox-phone="${esc(c.phone)}">
            <div class="row-between">
              <strong>${esc(c.contact_name || c.phone)}</strong>
              <span class="pill pill-neutral">${c.message_count || 0}</span>
            </div>
            <div class="small muted mono">${esc(c.phone)}</div>
            <div class="small muted">${esc((c.last_body || "").slice(0, 80))}</div>
          </div>
        `).join("");
        $$("[data-inbox-phone]").forEach((el) => {
          el.onclick = () => {
            activePhone = activePhone === el.dataset.inboxPhone ? "" : el.dataset.inboxPhone;
            $("#inbox-thread-title").textContent = activePhone ? `Conversation: ${activePhone}` : "All Messages";
            loadInbox();
          };
        });
      }
      if (!msgs.length) {
        mBox.innerHTML = `<div class="muted small">No matching messages.</div>`;
      } else {
        mBox.innerHTML = msgs.map((m) => `
          <div class="event-item ${m.direction === "in" ? "info" : (m.status === "sent" ? "success" : "warning")}">
            <div class="row-between">
              <span><strong>${m.direction === "in" ? "IN" : "OUT"}</strong> • ${esc(m.contact_name || m.phone)}</span>
              <span class="pill ${m.status === "sent" || m.status === "received" ? "pill-ok" : "pill-warn"}">${esc(m.status)}</span>
            </div>
            <div style="margin:4px 0; word-break:break-word;">${esc(m.body)}</div>
            <div class="small muted">${m.media_filename ? `📎 ${esc(m.media_filename)} • ` : ""}${fmtDate(m.event_ts || m.created_at)}</div>
          </div>
        `).join("");
      }
    }
    $("#inbox-refresh").onclick = loadInbox;
    $("#inbox-dir-filter").onchange = loadInbox;
    $("#inbox-search").oninput = () => { clearTimeout(window._ibTimer); window._ibTimer = setTimeout(loadInbox, 250); };
    loadInbox();
  }

  // ---- 7b. Webhooks & Events (V29) ----
  async function renderWebhooks() {
    const [whRes, evRes] = await Promise.all([
      api("/api/admin/webhooks"),
      api("/api/admin/webhooks/events?limit=60"),
    ]);
    const hooks = (whRes.ok && whRes.data.webhooks) || [];
    const events = (evRes.ok && evRes.data.events) || [];

    const hookRows = hooks.length
      ? hooks.map((h) => `
          <tr>
            <td><strong>${esc(h.name)}</strong></td>
            <td class="mono small" style="word-break:break-all;">${esc(h.url)}</td>
            <td class="small">${esc((h.events || []).join(", "))}</td>
            <td><span class="pill ${h.is_active ? "pill-ok" : "pill-err"}">${h.is_active ? "Active" : "Paused"}</span></td>
            <td class="small">${h.last_status_code || "—"} ${h.last_error ? `<div style="color:var(--err);">${esc(h.last_error)}</div>` : ""}</td>
            <td>
              <div class="row" style="gap:6px;">
                <button class="btn btn-cream btn-sm" data-wh-test="${esc(h.id)}">Test</button>
                <button class="btn btn-outline btn-sm" data-wh-toggle="${esc(h.id)}" data-active="${h.is_active ? 1 : 0}">${h.is_active ? "Pause" : "Enable"}</button>
                <button class="btn btn-danger btn-sm" data-wh-del="${esc(h.id)}">Delete</button>
              </div>
            </td>
          </tr>`).join("")
      : `<tr><td colspan="6" class="muted">No webhooks configured yet.</td></tr>`;

    const evRows = events.length
      ? events.map((ev) => `
          <tr>
            <td class="mono small">${esc(ev.event_id)}</td>
            <td><span class="pill ${ev.direction === "inbound" ? "pill-info" : "pill-gold"}">${esc(ev.direction)}</span></td>
            <td>${esc(ev.event_type)}</td>
            <td><span class="pill ${ev.status === "delivered" || ev.status === "accepted" ? "pill-ok" : "pill-err"}">${esc(ev.status)}</span></td>
            <td class="small">${ev.http_status || "—"}</td>
            <td class="small muted">${fmtDate(ev.created_at)}</td>
          </tr>`).join("")
      : `<tr><td colspan="6" class="muted">No webhook events recorded yet.</td></tr>`;

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="card card-cream">
          <div class="card-title" style="margin-bottom:10px;">Add Outbound Webhook (HMAC-SHA256 Signed)</div>
          <form id="wh-create-form" class="stack-md">
            <div class="grid-2">
              <div class="field"><label>Name</label><input id="wh-name" placeholder="CRM Webhook" required /></div>
              <div class="field"><label>Target URL (http/https)</label><input id="wh-url" placeholder="https://example.com/webhooks/nd" required /></div>
            </div>
            <div class="row" style="gap:12px;">
              <label class="small"><input type="checkbox" class="wh-ev" value="message.incoming" checked /> message.incoming</label>
              <label class="small"><input type="checkbox" class="wh-ev" value="message.status" checked /> message.status</label>
              <label class="small"><input type="checkbox" class="wh-ev" value="connection.status" checked /> connection.status</label>
              <label class="small"><input type="checkbox" class="wh-ev" value="automation.event" /> automation.event</label>
            </div>
            <button type="submit" class="btn btn-gold" style="align-self:flex-start;">Create Webhook</button>
          </form>
        </div>

        <div class="card">
          <div class="card-title" style="margin-bottom:10px;">Configured Webhooks</div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Name</th><th>URL</th><th>Events</th><th>Status</th><th>Last Delivery</th><th>Actions</th></tr></thead>
              <tbody>${hookRows}</tbody>
            </table>
          </div>
        </div>

        <div class="card">
          <div class="card-title" style="margin-bottom:10px;">Event Log (Outbound &amp; Inbound)</div>
          <div class="small muted" style="margin-bottom:8px;">Inbound signed endpoint: <code>POST /api/v1/webhooks/inbound</code> with <code>X-ND-Signature-256</code>.</div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Event ID</th><th>Direction</th><th>Event</th><th>Status</th><th>HTTP</th><th>Time</th></tr></thead>
              <tbody>${evRows}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    $("#wh-create-form").onsubmit = async (e) => {
      e.preventDefault();
      const eventsSel = $$(".wh-ev").filter((c) => c.checked).map((c) => c.value);
      const r = await api("/api/admin/webhooks", {
        method: "POST",
        body: { name: $("#wh-name").value.trim(), url: $("#wh-url").value.trim(), events: eventsSel },
      });
      if (!r.ok) { toast(r.data.message || "Failed to create webhook.", "err"); return; }
      openModal({
        title: "Webhook Created — Save Signing Secret",
        bodyHtml: `<div class="stack-sm"><div class="alert alert-warn">${esc(r.data.warning)}</div><input type="text" readonly class="mono" value="${esc(r.data.signing_secret)}" /></div>`,
        footerHtml: `<button class="btn btn-gold" id="wh-copy-sec">Copy Secret</button><button class="btn btn-cream" id="wh-sec-done">Done</button>`,
        onMount: () => {
          $("#wh-copy-sec").onclick = () => copyText(r.data.signing_secret, "Signing secret copied!");
          $("#wh-sec-done").onclick = () => { closeModal(); renderWebhooks(); };
        },
      });
    };

    $$("[data-wh-test]").forEach((btn) => {
      btn.onclick = async () => {
        const r = await api(`/api/admin/webhooks/${btn.dataset.whTest}/test`, { method: "POST" });
        if (r.ok) { toast("Test event dispatched!", "ok"); setTimeout(renderWebhooks, 700); }
        else toast(r.data.message || "Test failed.", "err");
      };
    });
    $$("[data-wh-toggle]").forEach((btn) => {
      btn.onclick = async () => {
        const next = btn.dataset.active !== "1";
        const r = await api(`/api/admin/webhooks/${btn.dataset.whToggle}`, { method: "PUT", body: { is_active: next } });
        if (r.ok) { toast(`Webhook ${next ? "enabled" : "paused"}.`, "ok"); renderWebhooks(); }
      };
    });
    $$("[data-wh-del]").forEach((btn) => {
      btn.onclick = async () => {
        const r = await api(`/api/admin/webhooks/${btn.dataset.whDel}`, { method: "DELETE" });
        if (r.ok) { toast("Webhook deleted.", "ok"); renderWebhooks(); }
      };
    });
  }

  // ---- 5b. Bulk Excel Send (From | To [dual supported] | Content) ----
  async function renderBulk() {
    const [appsRes, waRes] = await Promise.all([api("/api/admin/applications"), api("/api/admin/whatsapp/status")]);
    const apps = appsRes.data.applications || [];
    const wa = waRes.data.whatsapp;
    updateWaIndicators(wa);
    const appOpts = apps.map((a) => `<option value="${esc(a.id)}">${esc(a.name)}</option>`).join("");
    let parsedData = null;

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="alert alert-info">
          <strong>Excel Format (3 Columns):</strong> Column 1 = <code>From</code> | Column 2 = <code>To</code> (supports <strong>dual/multiple numbers in the same cell</strong> separated by comma, semicolon, slash, or newline) | Column 3 = <code>Content</code>.
          <strong>Messages only</strong> (no OTP or payment auto-links).
        </div>

        <div class="card card-cream stack-md">
          <div class="row-between">
            <div>
              <div class="card-title">Upload Excel (.xlsx) or CSV File</div>
              <div class="small muted">Download the sample template to test single and dual-number rows immediately.</div>
            </div>
            <a class="btn btn-gold btn-sm" href="/api/admin/bulk/template" download>Download Excel Template</a>
          </div>
          <div class="grid-3" style="align-items:end;">
            <div class="field">
              <label for="bulk-file">Select .xlsx or .csv File</label>
              <input id="bulk-file" type="file" accept=".xlsx,.csv" />
            </div>
            <div class="field">
              <label for="bulk-app">Attribute to Project</label>
              <select id="bulk-app"><option value="">Admin Console</option>${appOpts}</select>
            </div>
            <button id="bulk-parse-btn" class="btn btn-navy">Preview File</button>
          </div>
        </div>

        <div id="bulk-preview-card" class="card hidden stack-md">
          <div class="row-between">
            <div>
              <div class="card-title">Bulk Preview</div>
              <div id="bulk-summary" class="small muted"></div>
            </div>
            <button id="bulk-send-btn" class="btn btn-gold">Send Bulk Messages</button>
          </div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>Row</th><th>From</th><th>To (Single / Dual)</th><th>Parsed Numbers</th><th>Content</th></tr></thead>
              <tbody id="bulk-tbody"></tbody>
            </table>
          </div>
          <div id="bulk-results" class="hidden stack-sm"></div>
        </div>
      </div>
    `;

    function readFileAsBase64(file) {
      return new Promise((resolve, reject) => {
        const reader = new FileReader();
        reader.onload = () => resolve(String(reader.result || ""));
        reader.onerror = () => reject(new Error("Failed to read file."));
        reader.readAsDataURL(file);
      });
    }

    $("#bulk-parse-btn").onclick = async () => {
      const f = $("#bulk-file").files[0];
      if (!f) { toast("Please choose an .xlsx or .csv file first.", "err"); return; }
      const b64 = await readFileAsBase64(f);
      const r = await api("/api/admin/bulk/parse", { method: "POST", body: { filename: f.name, file_base64: b64 } });
      if (!r.ok) { toast(r.data.message || "Failed to parse file.", "err"); return; }
      parsedData = r.data.parsed;
      $("#bulk-preview-card").classList.remove("hidden");
      $("#bulk-results").classList.add("hidden");
      $("#bulk-summary").textContent = `${parsedData.total_rows} row(s) • ${parsedData.dual_rows} dual-number row(s) • ${parsedData.valid_recipients} valid recipient(s) • ${parsedData.invalid_recipients} invalid`;
      $("#bulk-tbody").innerHTML = (parsedData.rows || [])
        .map((row) => {
          const badges = (row.recipients || [])
            .map((rec) => rec.valid
              ? `<span class="pill pill-ok mono">${esc(rec.normalized)}</span>`
              : `<span class="pill pill-err">${esc(rec.raw || "Empty")}: ${esc(rec.error)}</span>`)
            .join(" ");
          return `
            <tr>
              <td>#${row.row_number}</td>
              <td>${esc(row.from || "—")}</td>
              <td class="mono small">${esc(row.to_raw)} ${row.is_dual ? `<span class="pill pill-gold">DUAL</span>` : ""}</td>
              <td><div class="row" style="gap:4px;">${badges}</div></td>
              <td style="max-width:300px; word-break:break-word;">${esc(row.content || "(empty)")}</td>
            </tr>`;
        })
        .join("");
      toast(`Parsed ${parsedData.valid_recipients} valid recipient(s).`, "ok");
    };

    $("#bulk-send-btn").onclick = async () => {
      if (!parsedData || !(parsedData.expanded || []).length) {
        toast("No valid recipients to send.", "err");
        return;
      }
      const btn = $("#bulk-send-btn");
      btn.disabled = true;
      btn.textContent = "Sending Bulk...";
      const items = parsedData.expanded.filter((x) => x.has_content).map((x) => ({ from: x.from, to: x.to, content: x.content }));
      const r = await api("/api/admin/bulk/send", { method: "POST", body: { app_id: $("#bulk-app").value, items } });
      btn.disabled = false;
      btn.textContent = "Send Bulk Messages";
      const resBox = $("#bulk-results");
      resBox.classList.remove("hidden");
      const summaryCls = r.data.sent > 0 ? "alert-success" : "alert-danger";
      const detailRows = (r.data.results || [])
        .map((x) => `<div class="event-item ${x.status === "sent" ? "success" : "error"}"><strong>${esc(x.to)}</strong> — ${esc(x.status.toUpperCase())}${x.error ? `: ${esc(x.error)}` : ""}</div>`)
        .join("");
      resBox.innerHTML = `<div class="alert ${summaryCls}">${esc(r.data.message || "Completed.")}</div><div class="event-feed">${detailRows}</div>`;
    };
  }

  // ---- 5c. Business Formats & Invoice PDF Builder (Hospital / School / Shop) ----
  async function renderFormats() {
    const [profRes, waRes] = await Promise.all([api("/api/admin/profiles"), api("/api/admin/whatsapp/status")]);
    const profiles = profRes.data.profiles || [];
    updateWaIndicators(waRes.data.whatsapp);
    const profOpts = profiles.map((p) => `<option value="${esc(p.id)}">${esc(p.business_name)} (${esc(p.category.toUpperCase())})</option>`).join("");

    const profileCards = profiles
      .map(
        (p) => `
      <div class="card stack-sm">
        <div class="row-between">
          <div>
            <div class="card-title">${esc(p.business_name)}</div>
            <div class="small muted">${esc(p.tagline || "Saved business profile")} • Profile ID: <span class="mono">${esc(p.id)}</span></div>
          </div>
          <span class="pill pill-gold">${esc(p.category.toUpperCase())}</span>
        </div>
        <div class="small muted">Currency: <strong>${esc(p.currency)}</strong> • Thank You: ${esc(p.thank_you_note)}</div>
        <div class="row">
          <button class="btn btn-cream btn-sm" data-edit-prof="${esc(p.id)}">Edit Format</button>
          <button class="btn btn-outline btn-sm" data-del-prof="${esc(p.id)}">Delete</button>
        </div>
      </div>`
      )
      .join("");

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="card card-cream row-between">
          <div>
            <div class="card-title">Saved Business / Industry Formats</div>
            <div class="small muted">Setup once for Hospital, School, Shop/Retail, or Custom business. Reuse in invoices &amp; API calls via <code>profile_id</code>.</div>
          </div>
          <button id="btn-new-prof" class="btn btn-gold">+ Add Business Profile</button>
        </div>
        <div class="grid-3">${profileCards || `<div class="card muted">No profiles yet.</div>`}</div>

        <div class="card stack-md">
          <div class="card-title">Invoice / Receipt PDF Generator &amp; WhatsApp Sender</div>
          <div class="grid-3">
            <div class="field">
              <label>Business Profile (Hospital / School / Shop)</label>
              <select id="inv-profile">${profOpts}</select>
            </div>
            <div class="field">
              <label>Customer / Patient / Student Name</label>
              <input id="inv-customer" placeholder="e.g. Ramesh Kumar" value="Valued Customer" />
            </div>
            <div class="field">
              <label>Recipient WhatsApp Phone</label>
              <input id="inv-phone" placeholder="+919876543210" />
            </div>
          </div>
          <div class="grid-3">
            <div class="field"><label>Invoice / Bill Number</label><input id="inv-no" placeholder="Auto-generated if blank" /></div>
            <div class="field"><label>Discount</label><input id="inv-discount" type="number" min="0" step="0.01" value="0" /></div>
            <div class="field"><label>Tax (%)</label><input id="inv-tax" type="number" min="0" step="0.1" value="0" /></div>
          </div>

          <div class="stack-sm">
            <div class="row-between">
              <strong class="small" style="text-transform:uppercase; color:var(--navy-800);">Products / Services / Fees</strong>
              <button type="button" class="btn btn-cream btn-sm" id="inv-add-item">+ Add Row</button>
            </div>
            <div id="inv-items" class="stack-sm"></div>
            <div class="row-between card card-cream" style="padding:12px 16px;">
              <div class="small muted">Auto-calculated Grand Total</div>
              <div id="inv-grand-total" style="font-family:Georgia,serif; font-size:22px; font-weight:700; color:var(--navy-900);">₹0.00</div>
            </div>
          </div>

          <div class="field">
            <label>Thank You Message (printed on PDF &amp; used as WhatsApp caption)</label>
            <input id="inv-thankyou" value="Thank you for your business! Visit again." />
          </div>

          <div id="inv-status" class="hidden"></div>
          <div class="row">
            <button type="button" class="btn btn-navy" id="inv-download-btn">Download Invoice PDF</button>
            <button type="button" class="btn btn-gold" id="inv-send-btn">Generate &amp; Send PDF on WhatsApp</button>
          </div>
        </div>
      </div>
    `;

    const itemsWrap = $("#inv-items");
    function addItemRow(name = "", qty = 1, price = 0) {
      const row = document.createElement("div");
      row.className = "grid-3 inv-row";
      row.style.alignItems = "end";
      row.innerHTML = `
        <div class="field"><label>Product / Service</label><input class="it-name" placeholder="Item name" value="${esc(name)}" /></div>
        <div class="grid-2" style="gap:8px;">
          <div class="field"><label>Qty</label><input class="it-qty" type="number" min="1" step="1" value="${esc(qty)}" /></div>
          <div class="field"><label>Price</label><input class="it-price" type="number" min="0" step="0.01" value="${esc(price)}" /></div>
        </div>
        <button type="button" class="btn btn-outline btn-sm it-del">Remove</button>
      `;
      row.querySelector(".it-del").onclick = () => { row.remove(); calcTotal(); };
      row.querySelectorAll("input").forEach((inp) => inp.addEventListener("input", calcTotal));
      itemsWrap.appendChild(row);
      calcTotal();
    }

    function collectInvoice() {
      const items = $$(".inv-row", itemsWrap).map((r) => ({
        name: r.querySelector(".it-name").value.trim() || "Item",
        qty: Number(r.querySelector(".it-qty").value || 1),
        price: Number(r.querySelector(".it-price").value || 0),
      }));
      return {
        profile_id: $("#inv-profile").value,
        to: $("#inv-phone").value.trim(),
        invoice: {
          customer_name: $("#inv-customer").value.trim() || "Valued Customer",
          customer_phone: $("#inv-phone").value.trim(),
          invoice_number: $("#inv-no").value.trim(),
          discount: Number($("#inv-discount").value || 0),
          tax_percent: Number($("#inv-tax").value || 0),
          thank_you_message: $("#inv-thankyou").value.trim(),
          items,
        },
      };
    }

    function calcTotal() {
      const p = profiles.find((x) => x.id === $("#inv-profile").value);
      const sym = p?.currency || "₹";
      const inv = collectInvoice().invoice;
      const sub = inv.items.reduce((s, x) => s + (x.qty * x.price), 0);
      const taxable = Math.max(0, sub - inv.discount);
      const grand = taxable + taxable * (inv.tax_percent / 100);
      $("#inv-grand-total").textContent = `${sym}${grand.toFixed(2)}`;
    }

    $("#inv-profile").onchange = () => {
      const p = profiles.find((x) => x.id === $("#inv-profile").value);
      if (p?.thank_you_note) $("#inv-thankyou").value = p.thank_you_note;
      calcTotal();
    };
    $("#inv-discount").oninput = calcTotal;
    $("#inv-tax").oninput = calcTotal;
    $("#inv-add-item").onclick = () => addItemRow("", 1, 0);
    addItemRow("Consultation / Product A", 1, 500);

    $("#inv-download-btn").onclick = async () => {
      const payload = collectInvoice();
      const res = await fetch("/api/admin/invoices/pdf", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        credentials: "same-origin",
        body: JSON.stringify(payload),
      });
      if (!res.ok) { toast("Could not generate PDF.", "err"); return; }
      const blob = await res.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = (payload.invoice.invoice_number || "ND_Invoice") + ".pdf";
      a.click();
      URL.revokeObjectURL(url);
      toast("Invoice PDF downloaded.", "ok");
    };

    $("#inv-send-btn").onclick = async () => {
      const payload = collectInvoice();
      const out = $("#inv-status");
      if (!payload.to) { toast("Enter recipient WhatsApp phone number.", "err"); return; }
      const btn = $("#inv-send-btn");
      btn.disabled = true;
      btn.textContent = "Sending PDF...";
      const r = await api("/api/admin/invoices/send", { method: "POST", body: payload });
      btn.disabled = false;
      btn.textContent = "Generate & Send PDF on WhatsApp";
      if (r.ok && r.data.status === "sent") {
        out.className = "alert alert-success";
        out.textContent = `Invoice PDF (${r.data.filename}) sent & verified in WhatsApp chat!`;
        toast("Invoice PDF sent!", "ok");
      } else if (r.data && r.data.status === "sent_unconfirmed") {
        out.className = "alert alert-warning";
        out.textContent = `UNCERTAIN (HTTP ${r.status}): ${r.data.message || "Preview closed, but outgoing bubble was not confirmed. Check chat before retrying."}`;
        toast("Invoice send unconfirmed — check chat.", "err");
      } else {
        out.className = "alert alert-danger";
        out.textContent = `HTTP ${r.status} (${r.data.error || r.data.error_code || "failed"}): ${r.data.message}`;
        toast("PDF not sent — see status message.", "err");
      }
    };

    function openProfileModal(existing = null) {
      openModal({
        title: existing ? `Edit Format: ${existing.business_name}` : "New Business / Industry Format",
        bodyHtml: `
          <div class="stack-md">
            <div class="grid-2">
              <div class="field"><label>Business Type (Any: Hospital, School, Shop, Clinic, Agency, etc.)</label>
                <input id="pf-cat" list="pf-cat-list" value="${esc(existing?.category || "")}" placeholder="e.g. Hospital, School, Shop, Restaurant, Agency" required />
                <datalist id="pf-cat-list">
                  <option value="Hospital"></option>
                  <option value="Clinic"></option>
                  <option value="School"></option>
                  <option value="College"></option>
                  <option value="Shop / Retail"></option>
                  <option value="Restaurant"></option>
                  <option value="Agency"></option>
                  <option value="Coaching"></option>
                  <option value="Salon"></option>
                  <option value="Service Business"></option>
                </datalist>
              </div>
              <div class="field"><label>Currency Symbol</label><input id="pf-cur" value="${esc(existing?.currency || "₹")}" /></div>
            </div>
            <div class="field"><label>Business / Organization Name</label><input id="pf-name" value="${esc(existing?.business_name || "")}" placeholder="Enter your business name" required /></div>
            <div class="field"><label>Tagline / Subtitle</label><input id="pf-tag" value="${esc(existing?.tagline || "")}" /></div>
            <div class="grid-2">
              <div class="field"><label>Phone</label><input id="pf-phone" value="${esc(existing?.phone || "")}" /></div>
              <div class="field"><label>Email</label><input id="pf-email" value="${esc(existing?.email || "")}" /></div>
            </div>
            <div class="field"><label>Address</label><input id="pf-addr" value="${esc(existing?.address || "")}" /></div>
            <div class="field"><label>Thank You Message (printed on PDF)</label><input id="pf-ty" value="${esc(existing?.thank_you_note || "Thank you for choosing us!")}" /></div>
            <div class="field"><label>Default WhatsApp Message Sent With PDF (optional)</label><input id="pf-tpl" value="${esc(existing?.default_template || "")}" placeholder="e.g. Please find your invoice attached. Thank you!" /></div>
          </div>
        `,
        footerHtml: `<button class="btn btn-outline" id="pf-cancel">Cancel</button><button class="btn btn-gold" id="pf-save">${existing ? "Save Format" : "Create Format"}</button>`,
        onMount: () => {
          $("#pf-cancel").onclick = closeModal;
          $("#pf-save").onclick = async () => {
            const body = {
              category: $("#pf-cat").value,
              currency: $("#pf-cur").value.trim() || "₹",
              business_name: $("#pf-name").value.trim(),
              tagline: $("#pf-tag").value.trim(),
              phone: $("#pf-phone").value.trim(),
              email: $("#pf-email").value.trim(),
              address: $("#pf-addr").value.trim(),
              thank_you_note: $("#pf-ty").value.trim(),
              default_template: $("#pf-tpl").value.trim(),
            };
            const url = existing ? `/api/admin/profiles/${existing.id}` : "/api/admin/profiles";
            const res = await api(url, { method: existing ? "PUT" : "POST", body });
            if (!res.ok) { toast(res.data.message || "Save failed.", "err"); return; }
            closeModal();
            toast("Business format saved.", "ok");
            renderFormats();
          };
        },
      });
    }

    $("#btn-new-prof").onclick = () => openProfileModal(null);
    $$("[data-edit-prof]").forEach((b) => {
      b.onclick = () => openProfileModal(profiles.find((x) => x.id === b.dataset.editProf));
    });
    $$("[data-del-prof]").forEach((b) => {
      b.onclick = async () => {
        const res = await api(`/api/admin/profiles/${b.dataset.delProf}`, { method: "DELETE" });
        if (res.ok) { toast("Profile deleted.", "ok"); renderFormats(); }
      };
    });
  }

  // ---- 6. OTP Management ----
  async function renderOtp() {
    const [otpsRes, waRes] = await Promise.all([api("/api/admin/otps"), api("/api/admin/whatsapp/status")]);
    updateWaIndicators(waRes.data.whatsapp);
    const otps = otpsRes.data.otps || [];

    const rows = otps.length
      ? otps
          .map(
            (o) => `
          <tr>
            <td class="mono small">${esc(o.id)}</td>
            <td class="mono">${esc(o.recipient)}</td>
            <td>${esc(o.purpose)}</td>
            <td>${o.attempts}/${o.max_attempts}</td>
            <td><span class="pill ${o.status === "verified" ? "pill-ok" : (o.status === "sent" ? "pill-gold" : "pill-err")}">${esc(o.status)}</span></td>
            <td class="small muted">${fmtDate(o.expires_at)}</td>
          </tr>`
          )
          .join("")
      : `<tr><td colspan="6" class="muted">No OTP records yet.</td></tr>`;

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="grid-2">
          <div class="card">
            <div class="card-title" style="margin-bottom:12px;">Send Real OTP</div>
            <form id="otp-send-form" class="stack-md">
              <div class="field"><label>Recipient Phone</label><input id="otp-to" required placeholder="+919876543210" /></div>
              <div class="grid-2">
                <div class="field"><label>Purpose</label><input id="otp-purpose" value="login" /></div>
                <div class="field"><label>Code Length</label><select id="otp-len"><option value="4">4 digits</option><option value="6" selected>6 digits</option><option value="8">8 digits</option></select></div>
              </div>
              <div id="otp-send-out" class="hidden"></div>
              <button class="btn btn-gold" type="submit" id="otp-send-btn">Generate &amp; Send OTP</button>
            </form>
            <div class="small muted" style="margin-top:10px;">Raw OTP codes are never stored in the database and never returned in API responses.</div>
          </div>

          <div class="card">
            <div class="card-title" style="margin-bottom:12px;">Verify OTP Code</div>
            <form id="otp-verify-form" class="stack-md">
              <div class="field"><label>OTP ID (optional if Phone provided)</label><input id="v-otp-id" placeholder="otp_..." /></div>
              <div class="field"><label>Recipient Phone</label><input id="v-otp-to" placeholder="+919876543210" /></div>
              <div class="field"><label>6-Digit Code</label><input id="v-otp-code" required placeholder="Enter code received on WhatsApp" /></div>
              <div id="otp-verify-out" class="hidden"></div>
              <button class="btn btn-navy" type="submit">Verify OTP</button>
            </form>
          </div>
        </div>

        <div class="card">
          <div class="card-title" style="margin-bottom:12px;">Recent OTP Audit Log</div>
          <div class="table-wrap">
            <table>
              <thead><tr><th>OTP ID</th><th>Recipient</th><th>Purpose</th><th>Attempts</th><th>Status</th><th>Expires At</th></tr></thead>
              <tbody>${rows}</tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    $("#otp-send-form").onsubmit = async (e) => {
      e.preventDefault();
      const out = $("#otp-send-out");
      const btn = $("#otp-send-btn");
      btn.disabled = true;
      const r = await api("/api/admin/otp/send", {
        method: "POST",
        body: {
          to: $("#otp-to").value.trim(),
          purpose: $("#otp-purpose").value.trim(),
          length: Number($("#otp-len").value),
        },
      });
      btn.disabled = false;
      if (r.ok) {
        out.className = "alert alert-success";
        out.textContent = `OTP dispatched! OTP ID: ${r.data.otp_id} • Expires: ${fmtDate(r.data.expires_at)}`;
        $("#v-otp-id").value = r.data.otp_id;
        $("#v-otp-to").value = $("#otp-to").value.trim();
        toast("OTP sent via WhatsApp.", "ok");
      } else {
        out.className = "alert alert-danger";
        out.textContent = `HTTP ${r.status} (${r.data.error}): ${r.data.message}`;
        toast("OTP delivery failed.", "err");
      }
      setTimeout(() => renderOtp(), 400);
    };

    $("#otp-verify-form").onsubmit = async (e) => {
      e.preventDefault();
      const out = $("#otp-verify-out");
      const r = await api("/api/admin/otp/verify", {
        method: "POST",
        body: {
          otp_id: $("#v-otp-id").value.trim(),
          to: $("#v-otp-to").value.trim(),
          code: $("#v-otp-code").value.trim(),
        },
      });
      if (r.ok && r.data.verified) {
        out.className = "alert alert-success";
        out.textContent = `Verified! OTP ${r.data.otp_id} accepted.`;
        toast("OTP verified!", "ok");
      } else {
        out.className = "alert alert-danger";
        out.textContent = `${r.data.error || "invalid"}: ${r.data.message}`;
      }
    };
  }

  // ---- 7. Message History ----
  async function renderHistory() {
    $("#content").innerHTML = `
      <div class="stack-md">
        <div class="card card-cream">
          <form id="hist-filter" class="row" style="align-items:flex-end;">
            <div class="field" style="flex:1; min-width:180px;">
              <label>Search</label>
              <input id="h-search" placeholder="Phone, message, reference, ID..." />
            </div>
            <div class="field" style="min-width:140px;">
              <label>Status</label>
              <select id="h-status"><option value="">All</option><option value="sent">Sent</option><option value="failed">Failed</option></select>
            </div>
            <div class="field" style="min-width:130px;">
              <label>Type</label>
              <select id="h-kind"><option value="">All</option><option value="text">Text</option><option value="otp">OTP</option></select>
            </div>
            <button class="btn btn-navy" type="submit">Apply Filters</button>
            <a class="btn btn-gold" href="/api/admin/messages/export" download>Export CSV</a>
          </form>
        </div>

        <div class="card">
          <div id="hist-count" class="small muted" style="margin-bottom:10px;">Loading...</div>
          <div class="table-wrap">
            <table>
              <thead>
                <tr><th>ID</th><th>Recipient</th><th>Message / Masked OTP</th><th>Type</th><th>Status</th><th>App</th><th>Error / Info</th><th>Created</th></tr>
              </thead>
              <tbody id="hist-tbody"></tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    async function load() {
      const qs = new URLSearchParams({
        search: $("#h-search").value.trim(),
        status: $("#h-status").value,
        kind: $("#h-kind").value,
        limit: "100",
      });
      const r = await api(`/api/admin/messages?${qs.toString()}`);
      if (!r.ok) return;
      const rows = r.data.messages || [];
      $("#hist-count").textContent = `Showing ${rows.length} of ${r.data.total || 0} message record(s)`;
      $("#hist-tbody").innerHTML = rows.length
        ? rows
            .map(
              (m) => `
            <tr>
              <td class="mono small">${esc(m.id)}</td>
              <td class="mono">${esc(m.recipient)}</td>
              <td style="max-width:260px; word-break:break-word;">${esc(m.body)}</td>
              <td><span class="pill ${m.kind === "otp" ? "pill-gold" : "pill-info"}">${esc(m.kind)}</span></td>
              <td><span class="pill ${m.status === "sent" ? "pill-ok" : "pill-err"}">${esc(m.status)}</span></td>
              <td>${esc(m.app_name || "Admin Console")}</td>
              <td class="small" style="color:var(--err); max-width:220px;">${esc(m.error_message || "")}</td>
              <td class="small muted">${fmtDate(m.created_at)}</td>
            </tr>`
            )
            .join("")
        : `<tr><td colspan="8" class="muted">No matching records found.</td></tr>`;
    }

    $("#hist-filter").onsubmit = (e) => { e.preventDefault(); load(); };
    load();
  }

  // ---- 8. API Documentation & Live Tester ----
  async function renderDocs() {
    const sRes = await api("/api/admin/settings");
    const base = sRes.data?.effective_base_url || state.baseUrl;
    state.baseUrl = base;

    const endpoints = [
      { method: "POST", path: "/messages/send", desc: "Send a text WhatsApp message through the live connected session.", sample: `{\n  "to": "+919876543210",\n  "message": "Hello from Naidu Nexus!",\n  "reference_id": "ORD-1001"\n}` },
      { method: "POST", path: "/documents/send", desc: "Send a real PDF/document attachment (via file_base64) OR auto-generate & send an Invoice PDF from a saved Hospital/School/Shop profile (via invoice + profile_id).", sample: `{\n  "to": "+919876543210",\n  "profile_id": "<YOUR_PROFILE_ID>",\n  "caption": "Thank you for your purchase!",\n  "invoice": {\n    "customer_name": "Customer Name",\n    "items": [{ "name": "Product A", "qty": 2, "price": 500 }],\n    "tax_percent": 18,\n    "thank_you_message": "Thank you for shopping with us!"\n  }\n}` },
      { method: "POST", path: "/otp/send", desc: "Generate a cryptographically random OTP, store only its hash, and deliver via WhatsApp.", sample: `{\n  "to": "+919876543210",\n  "purpose": "login",\n  "length": 6,\n  "ttl_seconds": 300\n}` },
      { method: "POST", path: "/otp/verify", desc: "Verify an OTP code with constant-time comparison, expiry, and attempt limits.", sample: `{\n  "to": "+919876543210",\n  "code": "123456",\n  "purpose": "login"\n}` },
      { method: "GET", path: "/account/status", desc: "Inspect live WhatsApp connection status, session state, and application info.", sample: "" },
      { method: "GET", path: "/usage", desc: "Fetch request counts, message/OTP totals, daily limits, and remaining quota.", sample: "" },
    ];

    const docCards = endpoints
      .map(
        (ep) => `
      <div class="card stack-sm">
        <div class="row">
          <span class="pill ${ep.method === "POST" ? "pill-gold" : "pill-ok"}">${ep.method}</span>
          <span class="mono" style="font-weight:700;">${esc(base + ep.path)}</span>
        </div>
        <p class="small muted">${esc(ep.desc)}</p>
        ${ep.sample ? `<div class="code-box">${esc(ep.sample)}</div>` : ""}
      </div>`
      )
      .join("");

    const envExample = `ND_WHATSAPP_ENABLED=true\nND_WHATSAPP_API_BASE_URL=${base}\nND_WHATSAPP_API_KEY=PASTE_YOUR_GENERATED_KEY`;

    const aiPrompt = `Integrate ND WhatsApp Gateway (Naidu Digital) into my backend application.

RULES:
- NEVER expose the API key in frontend/browser code. All requests must run from the secure backend.
- Read configuration from environment variables:
  ND_WHATSAPP_ENABLED=true
  ND_WHATSAPP_API_BASE_URL=${base}
  ND_WHATSAPP_API_KEY=PASTE_YOUR_GENERATED_KEY
- Authenticate every request with header:
  Authorization: Bearer <ND_WHATSAPP_API_KEY>
  (or X-API-Key: <ND_WHATSAPP_API_KEY>)
- Content-Type: application/json

AVAILABLE ENDPOINTS:
1. POST ${base}/messages/send
   Body: { "to": "+919876543210", "message": "Hello!", "reference_id": "optional-id" }
2. POST ${base}/documents/send
   Option A (PDF/file base64): { "to": "+919876543210", "filename": "invoice.pdf", "file_base64": "...", "caption": "Your invoice" }
   Option B (Auto-generate Invoice PDF): { "to": "+919876543210", "profile_id": "<YOUR_PROFILE_ID>", "caption": "Your invoice", "invoice": { "customer_name": "Name", "items": [{ "name": "Item", "qty": 1, "price": 500 }], "tax_percent": 18, "discount": 0, "thank_you_message": "Thank you!" } }
3. POST ${base}/otp/send
   Body: { "to": "+919876543210", "purpose": "login", "length": 6, "ttl_seconds": 300 }
4. POST ${base}/otp/verify
   Body: { "to": "+919876543210", "code": "123456", "purpose": "login" }
5. GET ${base}/account/status
   Returns real WhatsApp connection status (connected: true/false).
6. GET ${base}/usage
   Returns message/OTP/request usage and daily limits.

ERROR HANDLING:
- 401: missing_api_key / invalid_api_key
- 403: api_key_revoked / application_disabled
- 429: rate_limit_exceeded / daily_limit_exceeded
- 503: whatsapp_not_connected (prompt admin to scan QR in gateway dashboard)
- Handle non-200 responses gracefully without faking success.

Create a clean, reusable backend service module (sendMessage, sendPdf, sendInvoicePdf, sendOtp, verifyOtp, getStatus, getUsage) using these exact endpoints and environment variables.`;

    const curlExample = `curl -X POST "${base}/messages/send" \\\n  -H "Authorization: Bearer ndwhatsapp_YOUR_GENERATED_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d '{"to":"+919876543210","message":"Hello from Naidu Digital"}'`;

    const pyExample = `import requests\n\nresp = requests.post(\n    "${base}/otp/send",\n    headers={"X-API-Key": "ndwhatsapp_YOUR_GENERATED_KEY"},\n    json={"to": "+919876543210", "purpose": "login", "length": 6, "ttl_seconds": 300},\n    timeout=45,\n)\nprint(resp.status_code, resp.json())`;

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="card card-navy stack-sm">
          <div class="row-between">
            <div>
              <div class="card-title">External Application Integration (.env)</div>
              <div class="small muted">All API calls must execute from your application's secure backend — never from browsers.</div>
            </div>
            <button class="btn btn-gold btn-sm" id="doc-copy-env">Copy .env</button>
          </div>
          <div class="code-box">${esc(envExample)}</div>
        </div>

        <div class="card card-cream stack-sm">
          <div class="row-between">
            <div>
              <div class="card-title">Built-in Copyable Integration Prompt (For Any Other Web Project / AI)</div>
              <div class="small muted">Paste this prompt into any AI coding assistant or share with a developer — it automatically understands all endpoints, PDFs, OTP, messages, .env config, and error handling.</div>
            </div>
            <button class="btn btn-gold btn-sm" id="doc-copy-prompt">Copy Full Prompt</button>
          </div>
          <div class="code-box" style="max-height:280px; overflow-y:auto;">${esc(aiPrompt)}</div>
        </div>

        <div class="card stack-md">
          <div class="card-title">Live Interactive API Tester</div>
          <p class="small muted">Executes a real HTTP request against this gateway using the API key you paste below. No hardcoded responses.</p>
          <form id="api-tester-form" class="stack-md">
            <div class="grid-2">
              <div class="field">
                <label>Endpoint</label>
                <select id="t-endpoint">
                  <option value="GET:/api/v1/account/status">GET /api/v1/account/status</option>
                  <option value="GET:/api/v1/usage">GET /api/v1/usage</option>
                  <option value="POST:/api/v1/messages/send">POST /api/v1/messages/send</option>
                  <option value="POST:/api/v1/documents/send">POST /api/v1/documents/send</option>
                  <option value="POST:/api/v1/otp/send">POST /api/v1/otp/send</option>
                  <option value="POST:/api/v1/otp/verify">POST /api/v1/otp/verify</option>
                </select>
              </div>
              <div class="field">
                <label>API Key (ndwhatsapp_...)</label>
                <input id="t-key" type="password" placeholder="Paste generated ndwhatsapp_ API key" required />
              </div>
            </div>
            <div class="field">
              <label>JSON Body (for POST requests)</label>
              <textarea id="t-body" class="mono" style="min-height:110px;">{\n  "to": "+919876543210",\n  "message": "Test message from ND Gateway API Tester"\n}</textarea>
            </div>
            <div class="row">
              <button type="submit" class="btn btn-gold" id="t-send-btn">Execute Real API Call</button>
              <span id="t-status" class="pill pill-neutral hidden"></span>
            </div>
          </form>
          <div id="t-response" class="code-box hidden"></div>
        </div>

        <div class="stack-md">
          <div class="card-title" style="font-size:17px;">REST API v1 Endpoints</div>
          ${docCards}
        </div>

        <div class="grid-2">
          <div class="card stack-sm">
            <div class="card-title">cURL Example</div>
            <div class="code-box">${esc(curlExample)}</div>
          </div>
          <div class="card stack-sm">
            <div class="card-title">Python Example</div>
            <div class="code-box">${esc(pyExample)}</div>
          </div>
        </div>
      </div>
    `;

    $("#doc-copy-env").onclick = () => copyText(envExample, ".env example copied!");
    $("#doc-copy-prompt").onclick = () => copyText(aiPrompt, "Full integration prompt copied!");

    $("#api-tester-form").onsubmit = async (e) => {
      e.preventDefault();
      const [method, path] = $("#t-endpoint").value.split(":");
      const key = $("#t-key").value.trim();
      const btn = $("#t-send-btn");
      const stEl = $("#t-status");
      const outEl = $("#t-response");
      btn.disabled = true;
      stEl.classList.add("hidden");
      outEl.classList.add("hidden");
      try {
        const opts = {
          method,
          headers: {
            "Content-Type": "application/json",
            Authorization: `Bearer ${key}`,
          },
        };
        if (method === "POST") {
          opts.body = $("#t-body").value;
        }
        const t0 = performance.now();
        const res = await fetch(path, opts);
        const ms = Math.round(performance.now() - t0);
        const text = await res.text();
        let pretty = text;
        try { pretty = JSON.stringify(JSON.parse(text), null, 2); } catch {}
        stEl.className = "pill " + (res.ok ? "pill-ok" : "pill-err");
        stEl.textContent = `HTTP ${res.status} • ${ms} ms`;
        stEl.classList.remove("hidden");
        outEl.textContent = pretty;
        outEl.classList.remove("hidden");
      } catch (err) {
        stEl.className = "pill pill-err";
        stEl.textContent = "Network Error";
        stEl.classList.remove("hidden");
        outEl.textContent = String(err);
        outEl.classList.remove("hidden");
      } finally {
        btn.disabled = false;
      }
    };
  }

  // ---- 9. Settings ----
  async function renderSettings() {
    const r = await api("/api/admin/settings");
    if (!r.ok) return;
    const s = r.data.settings || {};

    $("#content").innerHTML = `
      <div class="stack-lg">
        <div class="card">
          <div class="card-title" style="margin-bottom:14px;">Gateway Configuration</div>
          <form id="settings-form" class="stack-md">
            <div class="field">
              <label for="s-base-url">Public Gateway Base URL (optional, e.g. https://gateway.yourdomain.com/api/v1)</label>
              <input id="s-base-url" value="${esc(s.gateway_base_url || "")}" placeholder="${esc(r.data.effective_base_url)}" />
            </div>
            <div class="grid-3">
              <div class="field"><label>Default OTP Length</label><input id="s-otp-len" type="number" min="4" max="8" value="${esc(s.otp_default_length || "6")}" /></div>
              <div class="field"><label>Default OTP TTL (sec)</label><input id="s-otp-ttl" type="number" min="30" max="3600" value="${esc(s.otp_default_ttl_seconds || "300")}" /></div>
              <div class="field"><label>OTP Max Attempts</label><input id="s-otp-max" type="number" min="1" max="10" value="${esc(s.otp_max_attempts || "5")}" /></div>
            </div>
            <div class="field">
              <label>Default OTP Template (placeholders: {brand}, {code}, {minutes}, {purpose})</label>
              <input id="s-otp-tpl" value="${esc(s.otp_default_template || "")}" />
            </div>
            <div class="grid-3">
              <div class="field"><label>Default Rate Limit / min</label><input id="s-rate" type="number" min="1" value="${esc(s.default_rate_limit_per_min || "60")}" /></div>
              <div class="field"><label>Default Daily Limit</label><input id="s-daily" type="number" min="1" value="${esc(s.default_daily_limit || "1000")}" /></div>
              <div class="field"><label>WhatsApp Send Timeout (sec)</label><input id="s-timeout" type="number" min="15" max="120" value="${esc(s.wa_send_timeout_seconds || "35")}" /></div>
            </div>
            <div class="grid-2">
              <div class="field">
                <label>Browser Channel (for WhatsApp Web QR)</label>
                <select id="s-browser">
                  <option value="auto" ${s.wa_browser_channel === "auto" ? "selected" : ""}>Auto Detect (Chrome &rarr; Edge &rarr; Chromium)</option>
                  <option value="chrome" ${s.wa_browser_channel === "chrome" ? "selected" : ""}>Google Chrome</option>
                  <option value="msedge" ${s.wa_browser_channel === "msedge" ? "selected" : ""}>Microsoft Edge</option>
                </select>
              </div>
              <div class="field">
                <label>Browser Visibility</label>
                <select id="s-headless">
                  <option value="true" ${s.wa_headless !== "false" ? "selected" : ""}>Headless (Background — Recommended)</option>
                  <option value="false" ${s.wa_headless === "false" ? "selected" : ""}>Visible Window (Debug)</option>
                </select>
              </div>
            </div>
            <div class="row">
              <button type="submit" class="btn btn-gold">Save Settings</button>
              <a class="btn btn-outline" href="/api/admin/backup" download>Download Encrypted Backup (.enc)</a>
            </div>
          </form>
        </div>

        <div class="card card-cream stack-sm">
          <div class="row-between">
            <div>
              <div class="card-title">Encrypted Vault Status (V34)</div>
              <div class="small muted">All data lives inside your selected <strong>ND WhatsApp Gateway</strong> folder encrypted with <strong>AES-256-GCM + scrypt</strong>.</div>
            </div>
            <button type="button" id="vault-save-now-btn" class="btn btn-navy btn-sm">Save Encrypted Snapshot</button>
          </div>
          <div id="vault-status-box" class="small muted">Loading vault metadata...</div>
          <div class="small muted">
            ${state.mode === "cloud"
              ? "Security note (Hosted Cloud Mode): Vault is unlocked on startup using server-side environment variables (ND_DATA_DIR and ND_VAULT_PASSPHRASE). Signing out ends only your browser session and does not shut down the shared Render service."
              : "Security note (Local Desktop Mode): The gateway starts locked on every launch. There are no trusted-device bypasses, no saved phrases, and no persistent login cookies. While running, SQLite and Chromium use a restricted temporary working folder that is re-encrypted and removed on clean shutdown/lock (unexpected power loss or SSD wear-leveling cannot guarantee physical erasure)."}
          </div>
        </div>
      </div>
    `;

    $("#settings-form").onsubmit = async (e) => {
      e.preventDefault();
      const res = await api("/api/admin/settings", {
        method: "PUT",
        body: {
          gateway_base_url: $("#s-base-url").value.trim(),
          otp_default_length: $("#s-otp-len").value,
          otp_default_ttl_seconds: $("#s-otp-ttl").value,
          otp_max_attempts: $("#s-otp-max").value,
          otp_default_template: $("#s-otp-tpl").value.trim(),
          default_rate_limit_per_min: $("#s-rate").value,
          default_daily_limit: $("#s-daily").value,
          wa_send_timeout_seconds: $("#s-timeout").value,
          wa_browser_channel: $("#s-browser").value,
          wa_headless: $("#s-headless").value,
        },
      });
      if (res.ok) toast("Settings saved successfully.", "ok");
      else toast(res.data.message || "Failed to save settings.", "err");
    };

    function paintVaultBox(v) {
      const box = $("#vault-status-box");
      if (!box || !v) return;
      const files = (v.encrypted_files || []).length ? v.encrypted_files.join(", ") : "Pending first save";
      box.innerHTML = `
        <div><strong>Cipher:</strong> ${esc(v.cipher || "AES-256-GCM")} • <strong>KDF:</strong> ${esc(v.kdf || "scrypt")} • <strong>Folder:</strong> ${esc(v.vault_folder_name || "ND WhatsApp Gateway")}</div>
        <div><strong>Last Encrypted Save:</strong> ${v.last_saved_at ? fmtDate(v.last_saved_at) : "Not yet saved in this session"}</div>
        <div><strong>Encrypted Files:</strong> <span class="mono">${esc(files)}</span></div>
      `;
    }
    paintVaultBox(r.data.vault);

    $("#vault-save-now-btn").onclick = async () => {
      const btn = $("#vault-save-now-btn");
      btn.disabled = true;
      btn.textContent = "Encrypting...";
      const sv = await api("/api/admin/vault/save", { method: "POST" });
      btn.disabled = false;
      btn.textContent = "Save Encrypted Snapshot";
      if (sv.ok) {
        paintVaultBox(sv.data.vault);
        toast("Encrypted vault snapshot saved & verified!", "ok");
      } else {
        toast(sv.data.message || "Could not save vault snapshot.", "err");
      }
    };
  }

  // ---- Boot (with timeout, single-flight guard, and recovery UI) ----
  let _bootInFlight = false;
  async function boot() {
    if (_bootInFlight) return;
    _bootInFlight = true;
    const authErr = $("#auth-error");
    const authSub = $("#auth-subtitle");
    if (authSub) authSub.textContent = "Checking gateway vault status...";
    try {
      const r = await api("/api/admin/auth/state", { timeoutMs: 12000 });
      if (!r.ok) {
        showLocked("Could not reach the gateway server. Check your connection or deployment logs and click Check Status.", { mode: state.mode });
        if (authErr) {
          authErr.className = "alert alert-danger";
          authErr.classList.remove("hidden");
          authErr.textContent = r.data.message || "Could not verify gateway status.";
        }
        return;
      }
      if (r.data.mode) state.mode = r.data.mode;
      if (r.data.vault_locked) {
        showLocked(null, { mode: state.mode, requiresCloudSignin: false });
        return;
      }
      if (r.data.requires_cloud_signin && state.mode === "cloud") {
        showLocked("Enter the hosted vault passphrase to sign in to this Render deployment.", {
          mode: "cloud",
          requiresCloudSignin: true,
        });
        return;
      }
      if (!r.data.authenticated) {
        showLocked(null, { mode: state.mode, requiresCloudSignin: state.mode === "cloud" });
        return;
      }
      state.admin = r.data.admin;
      showApp();
    } finally {
      _bootInFlight = false;
    }
  }

  function syncOfflineBanner() {
    const banner = $("#offline-banner");
    if (!banner) return;
    banner.classList.toggle("hidden", navigator.onLine !== false);
  }
  window.addEventListener("offline", () => {
    syncOfflineBanner();
    toast("You are offline — WhatsApp sending requires an active internet connection.", "err");
  });
  window.addEventListener("online", () => {
    syncOfflineBanner();
    toast("Internet connection restored.", "ok");
  });
  syncOfflineBanner();

  boot();
})();
