# Changelog

## V34 (3.4.0) — 2026-12-30 — Final Critical Bug Fix & Production Reliability Repair (Source-Only)

### Non-Negotiable Scope
- **V28 EXE untouched:** `exe/NDWhatsAppGateway_v28.exe` was NOT modified, rebuilt, replaced, renamed, or deleted.

### Critical Fix 1 — Frontend WhatsApp Polling Self-Invalidation (`static/wa_poller.js`, `static/app.js`, `static/index.html`)
- **Fixed V33 Polling Bug:** In V33, `startWaPoll()` assigned `pollToken = ++_waPollSeq` and then incremented `_waPollSeq` again inside `tick()` (`reqSeq = ++_waPollSeq`), causing `pollToken !== _waPollSeq` to discard the very first response and halt polling.
- **Fixed Ignored `opts.signal` in `api()`:** Wired external `AbortSignal` cleanly into `fetch()` with distinct `cancelled` vs `timeout` handling.
- Extracted production polling state machine into `static/wa_poller.js` strictly separating `lifecycleToken`, `requestSeq`, and `lastServerSeq` + `state_epoch` (resets sequence cleanly after backend restart).
- Added Node.js regression test suite `tests/test_wa_poller.js` executing the exact production controller across multiple cycles, stale responses, epoch restarts, view switching, and network backoff (**6/6 PASS**).

### Critical Fix 2 — Conservative Authentication Classifier & Stability Streak (`whatsapp_service.py`)
- **Fixed V33 Single-Selector False Positive:** Removed `auth_score >= 2` logic where a single selector (`has_pane_side`, `has_search_input`, `has_chat_list_container`, `has_composer`) could report `connected`.
- Reordered priority so terminal/failure states (`browser_error`, `network_error`, `logged_out`, `qr_expired`, `qr_required`) ALWAYS override stale chat DOM behind modals.
- Grouped DOM landmarks into 5 independent functional groups (`g_nav`, `g_header`, `g_search`, `g_content`, `g_composer`) so duplicate selectors cannot double-count; requires `>= 3` groups or `>= 2` with `g_nav` + substantive content (`chat_row_count > 0` or `g_composer`).
- Added 2-observation stability confirmation streak (`auth_confirm_streak >= 2`) before promoting to `connected`.
- Added `state_epoch`, `last_status_update_at`, `pending_commands`, and `try/finally` worker crash cleanup (unblocks queued callers, resets `_connect_inflight`).

### Critical Fix 3 — Serialized Cloud Session Persistence & Rollback (`server.py`, `database.py`, `vault_manager.py`, `app.py`)
- Serialized all cloud DB mutations, cache updates, and encrypted snapshots under `GatewayContext._state_tx_lock` (`threading.RLock()`), preventing concurrent logins/logouts/key updates from interleaving or allowing stale snapshots to overwrite newer state.
- Routed `app.py`'s periodic cloud snapshot through `ctx.save_full_cloud_snapshot()`.
- Added `Database.get_api_key_raw()` / `restore_api_key_raw()` for exact pre-mutation SQLite rollback on failed persistence across `PUT`, `DELETE`, `revoke`, `reactivate`, and `regenerate`.
- Added `_pending_revocations` / `_pending_clear_all` so a session whose durable revocation failed stays blocked in-memory and automatically flushes on the next successful save (never resurrecting after restart).
- Added orphaned `.tmp_nd_*` cleanup on vault open in `vault_manager.py` and `_snapshot_seq` tracking.

### Diagnostics (`server.py`, `whatsapp_service.py`)
- Enriched `GET /api/diagnostics` with `backend_status`, `data_dir_writable` (boolean), `persist_seq`, `pending_revocations_count`, `pending_clear_all`, `state_epoch`, `last_status_update_at`, and `pending_commands` (strictly non-secret).

## V33 (3.3.0) — 2026-12-30 — Complete Production Source Fix (Source-Only)

### Non-Negotiable Scope
- **V28 EXE untouched:** `exe/NDWhatsAppGateway_v28.exe` was NOT modified, rebuilt, replaced, renamed, or deleted.

### Atomic Cloud Session & API Key Persistence (`server.py`)
- **Fixed Silent Persistence Failure Bug:** `_persist_cloud_db()` previously caught and swallowed all exceptions, allowing `create_memory_session()` to issue tokens even when durable encrypted writes failed.
- Added `SessionPersistenceError`; `_persist_cloud_db(raise_on_error=True)` now propagates failures and tracks `last_persist_at`, `last_persist_ok`, and redacted `last_persist_error` for diagnostics.
- `create_memory_session()` rolls back both the in-memory cache and SQLite `cloud_sessions` row if durable persistence fails; `POST /api/admin/auth/cloud-login` returns HTTP `503` (`session_persistence_failed`) with **no** `Set-Cookie`.
- `POST /api/admin/auth/logout` clears the caller's cookie while honestly returning HTTP `503` (`logout_persistence_failed`, `durable_revoked: false`) if durable revocation fails.
- All API key mutations (`POST`, `regenerate`, `revoke`, `reactivate`, `PUT`, `DELETE`) now persist immediately in cloud mode and return HTTP `503` on durable save failure (with rollback on create).

### Multi-Signal WhatsApp Auth Detector & Distinct States (`whatsapp_service.py`)
- Added language-independent multi-signal `classify_auth_signals()` and `collect_auth_signals()` evaluating structural DOM landmarks (QR canvas, reload button, `#pane-side`/`#side`, search input, chat list containers/rows, header action buttons, composer, nav sidebar, progress bar post-QR, logged-out modal, network error pages) without exposing text, cookies, QR data, or secrets.
- Added explicit `auth_state` covering all 13 states (`disconnected`, `initializing`, `loading`, `qr_required`, `qr_expired`, `qr_scanned`, `authenticating`, `syncing`, `connected`, `logged_out`, `network_error`, `browser_error`, `unknown`) alongside backward-compatible `connection_status`.
- Added monotonic `state_seq` counter incremented on every `_set_state()` change to prevent stale frontend responses from overwriting newer states.
- Never declares `connected` solely from QR disappearance and never wipes valid session profiles on transient selector/network errors.

### QR-to-Dashboard Sync & Enhanced Diagnostics (`static/app.js`, `static/index.html`, `server.py`, `whatsapp_service.py`)
- Added `_waPollSeq`, `_lastWaSeq`, and `AbortController` cancellation in `startWaPoll()` / `stopWaPoll()` so older slower poll responses never overwrite newer states and view switches cancel in-flight polls.
- Added 3-failure threshold before showing temporary polling warnings (no false disconnection on single transient glitch).
- Expanded `GET /api/diagnostics` with `session_persistence`, `render_config` (non-secret booleans including `nd_no_browser`, `is_data_mount`, `nd_data_dir_set`, `nd_vault_passphrase_set`), `playwright_version`, `chromium_launch_result`, `context_health`, `whatsapp_navigation_status`, `auth_state`, `state_seq`, `auth_signals` (non-secret booleans/counts only), and redacted `last_error`.
- Verified `ND_NO_BROWSER=1` only suppresses `webbrowser.open()` in `app.py` and does not affect Playwright.

## V32 (3.2.0) — 2026-12-30 — Deep Root Cause Investigation & Complete Repair (Source-Only)

### Non-Negotiable Scope
- **V28 EXE untouched:** `exe/NDWhatsAppGateway_v28.exe` was NOT modified, rebuilt, replaced, renamed, or deleted.

### Immediate Crash-Safe Cloud Session Durability (`vault_manager.py`, `server.py`)
- **Fixed Snapshot-Window Session Loss:** In V31, new cloud sessions and revocations waited up to 600s for the periodic snapshot. Added `EncryptedVault.save_encrypted_db()` (atomic online SQLite backup → AES-256-GCM encrypt → verify → `os.replace`) and invoked it **immediately** in cloud mode on `cloud-login`, `logout`, `clear_all_memory_sessions()`, and API key create/regenerate/revoke.

### Playwright & Docker Upgrade + CI Verification (`Dockerfile`, `requirements.txt`, `.github/workflows/ci.yml`)
- Upgraded **both** `requirements.txt` (`playwright==1.66.1`) and `Dockerfile` (`mcr.microsoft.com/playwright/python:v1.66.1-noble`) together so Python package and Linux Chromium revision match identically (replacing Oct 2024 `v1.48.0`).
- Added a CI check asserting exact Playwright/Dockerfile version alignment.
- Added a `docker-browser-check` GitHub Actions job that builds the Docker image and launches Chromium inside the container.

### 10-Stage Real Browser Diagnostic System & Safe Recovery (`whatsapp_service.py`, `server.py`, `static/app.js`)
- Implemented stages **A–J** (`A_playwright_package`, `B_browser_executable`, `C_browser_dependencies`, `D_browser_launch`, `E_browser_context`, `F_profile_writable`, `G_external_network`, `H_whatsapp_navigation`, `I_whatsapp_app_loaded`, `J_whatsapp_auth_or_qr`) exposed via `GET /api/diagnostics` (optional `?probe=1` runs DNS/TCP:443 check to `web.whatsapp.com`).
- Added `available_ram_mb` (Linux `/proc/meminfo`), `free_disk_mb`, and `resource_warnings` (<300 MB RAM / <200 MB disk).
- **Fixed `heal_session()` Auto-Solver:** Refuses to reload healthy `connected`, `authenticating`, or active `qr_ready` sessions.
- Added pre-navigation DNS/TCP:443 check with clean `network_unavailable` and `whatsapp_load_timeout` error categories.
- Updated frontend error guidance for `browser_launch_failed`, `missing_browser_deps`, `network_unavailable`, and `whatsapp_load_timeout`.

## V31 (3.1.0) — 2026-12-30 — Complete Master Repair & Reliability Upgrade (Source-Only)

### Non-Negotiable Scope
- **V28 EXE untouched:** `exe/NDWhatsAppGateway_v28.exe` was NOT modified, rebuilt, replaced, renamed, or deleted.

### Hosted Authentication & Session Persistence (`config.py`, `database.py`, `server.py`, `app.py`)
- Added `cloud_sessions` table inside the encrypted vault DB storing **SHA-256 hashed, expiring (24h default via `ND_CLOUD_SESSION_TTL_HOURS`), revocable** hosted browser sessions so Render restarts do not repeatedly log users out (never stores plaintext phrases or raw tokens).
- Local desktop mode remains strictly ephemeral in-memory (`Max-Age` omitted) and locked on every launch.
- Added periodic encrypted vault snapshot thread in cloud mode (`ND_SNAPSHOT_INTERVAL_SECONDS`, default `600s`) so changes survive sudden OOM/crash between clean shutdowns.
- Purges expired cloud sessions on startup; mode-aware `410` error copy never mentions Windows dialogs on cloud deployments.
- Added structured `retry_after_seconds` on `429` during `cloud-login`.

### WhatsApp Browser Engine & Worker Hardening (`whatsapp_service.py`)
- **Removed hardcoded outdated Windows `Chrome/131.0.0.0` user-agent** (and stealth flags) so Chromium uses its genuine matching OS & version UA.
- **Real browser executable verification:** `detect_available_browser()` now verifies an actual executable binary exists inside Playwright cache directories (not just folder presence).
- **Safe `SingletonLock` handling:** Checks live PID ownership encoded in Linux symlink target `<host>-<pid>` before deleting locks; checks `session_dir` writability and reports free disk MB.
- **No orphaned processes on failed launch/navigation:** Calls `close_browser()` on launch/navigation exceptions; adds bounded retry with exponential backoff (2 attempts, 2s backoff) on navigation failures.
- **Single-flight `connect()` & clean `shutdown()`:** `_connect_inflight` prevents duplicate launches; `shutdown()` joins worker cleanly and unblocks queued callers.
- **Hysteresis & secret redaction:** Requires 2 consecutive missed live-auth checks before moving `connected` → `reconnecting`; applies `redact_secrets()` to all error/event strings; tracks `browser_launch_state`, `last_error_category`, `last_error_retryable`, `worker_alive`, and `connect_attempts`.
- Added safe non-secret diagnostics endpoint `GET /api/diagnostics` (alias `/api/health/diagnostics`) and `worker_alive` on `/api/health`.

### Frontend Reliability & Error UX (`static/app.js`, `static/index.html`)
- Added `_cloudLoginInFlight` single-flight sign-in guard and `_connectReqBusy` guard.
- Added 4s toast deduplication so polling never spams repeated toasts.
- Tracked & cleared live preview modal timer inside `closeModal()` to prevent duplicate intervals.
- Disabled `#btn-wa-connect` across all active/in-progress states (`starting`, `launching`, `browser_ready`, `loading_whatsapp`, `qr_ready`, `pairing_ready`, `authenticating`, `reconnecting`, `connected`).
- Structured connection error panel displaying failure category, retryability, and recommended action.
- Temporary `502`/`503`/`504` / network errors (`status === 0`) no longer kick users to the login screen.

## V30 (3.0.0) — 2026-12-29 — Source-Only Security & Encrypted Vault Repair

### Render / Cloud Startup & Logout Isolation Patch
- **Fixed Shared Hosted Vault Lock/Shutdown Bug (`server.py`, `static/app.js`)**:
  - Previously, calling `/api/admin/auth/logout` or `/api/admin/auth/lock` from a browser on Render locked `ctx.vault_unlocked = False` for everyone and triggered `_perform_shutdown()`, killing the shared Render service.
  - Cloud mode (`operating_mode == "cloud"`) now isolates browser logout (`DELETE` only the caller's session token; hosted vault, WhatsApp session, and `/api/v1/*` stay online) and refuses browser-triggered `/api/admin/auth/lock` (`403 cloud_lock_disabled`).
- **Added Proper Hosted Cloud Sign-In (`vault_manager.py`, `server.py`, `static/index.html`, `static/app.js`)**:
  - Added `EncryptedVault.verify_phrase()` (temporary `scrypt` + AES-256-GCM verification; buffer zeroed, nothing stored) and rate-limited `POST /api/admin/auth/cloud-login`.
  - Cloud mode never silently auto-creates an authenticated browser session on `/api/admin/auth/state` (including after logout).
- **Mode-Aware Frontend & Cloud Disk Checks (`app.py`, `static/index.html`, `static/app.js`)**:
  - Removed unconditional Windows native-dialog text from `index.html`; cloud mode shows hosted sign-in or accurate Render env guidance (`ND_DATA_DIR=/data`, `ND_VAULT_PASSPHRASE`), never Windows folder-picker instructions.
  - Added `/data` writability & mount-point logging in `app.py` (`_verify_cloud_data_dir()`), and dynamic `os.environ.get("ND_VAULT_PASSPHRASE")` lookup.
  - Sidebar button shows **Sign Out** in cloud mode vs **Lock & Exit Vault** in local desktop mode.

### Non-Negotiable Scope
- **V28 EXE untouched:** `exe/NDWhatsAppGateway_v28.exe` was NOT opened, modified, rebuilt, replaced, renamed, or deleted. No EXE build script was run.

### Every-Launch Startup Security & Encrypted Vault (`vault_manager.py`, `app.py`, `config.py`)
- **Native Private-Phrase Entry + Folder Picker:** Every launch opens a single masked `tkinter` password dialog (`Unlock` / `Cancel`; no create-new-phrase screen, no skip, no bypass, no remember-me), followed by the native folder picker selecting the parent folder for `ND WhatsApp Gateway`.
- **Real Cryptography (`scrypt` + `AES-256-GCM`):** Added `cryptography>=42.0.0` in `requirements.txt`. Master key derived via `hashlib.scrypt` with unique random 32-byte salt; encrypted verification record (`verifier_b64`) prevents storing any plaintext phrase or reusable hash.
- **Atomic Encrypted Vault Storage:** Stores `vault.db.enc`, `wa_session.tar.enc`, `artifacts.tar.enc`, and `vault_backups/*.db.enc` atomically (temp file → fsync → decrypt verification → `os.replace`). Wrong phrase or corrupted metadata fails safely without overwriting existing vault files.
- **Restricted Temp Working Runtime & Crash Cleanup:** Working copies run inside a restricted OS temp directory (`nd_vaultrun_*`), re-encrypt cleanly on shutdown/lock, zero the in-memory `bytearray` key buffer, and clean dead-PID leftovers on subsequent launches.
- **Non-Secret Folder Preference Only:** Saves only `last_parent_folder` in `ui_prefs.json` — never the phrase, salt, key, or hash.
- **No Repo `data/` Creation on Import:** `config.py` no longer creates `source/data` on import; runtime paths are configured strictly after unlock.
- **Hosted/Cloud Mode Isolation:** Cloud mode (`ND_MODE=cloud`) uses server-side `ND_DATA_DIR` + `ND_VAULT_PASSPHRASE` without opening Windows dialogs.

### Removal of Legacy Auth & Trusted-Device Bypass
- **Removed `trusted_devices`, `access_codes`, `admin_sessions`, and `admins` tables** from `database.py` (automatically dropped during V29 migration).
- **Disabled `device_auth.py`:** No `.device_auth.dat` or `.device_seal.key` creation/restoration.
- **Removed legacy HTTP routes** in `server.py` (all return `410 Gone`): `/api/admin/auth/access-setup`, `/setup`, `/login`, `/unlock`, `/revoke-device`, `/change-password`, `/devices*`, `/api/admin/access-codes*`, `/github/*`.
- **Ephemeral In-Memory Sessions Only:** Session-only cookie (no `Max-Age`), cleared completely on lock/exit.
- **Removed legacy UI forms** from `static/index.html` and `static/app.js`; added **Vault Locked** notice, **Lock & Exit Vault** button, **Encrypted Vault Status** card, **Save Encrypted Snapshot** button, and encrypted `.enc` backup download.

### Safe V29 → V30 Migration
- Added `EncryptedVault.migrate_legacy_v29()`: creates an encrypted pre-migration backup, copies SQLite DB via backup API, drops obsolete auth tables, verifies `PRAGMA integrity_check`, copies `wa_session/` and `training_logs/`, encrypts and verifies decryption of written vault blobs, and only then removes legacy plaintext files.

### WhatsApp & API Continuity
- Preserved real WhatsApp Web QR/pairing flow (no aggressive auto-reload during scan), diagnostic screenshots redirected inside unlocked temp runtime `logs/`, REST API v1 (`multipart/form-data`, `request_id`, idempotency, honest `sent_unconfirmed`), API key regeneration/revocation/connection test, Inbox, and signed Webhooks.

## V29 (2.9.0) — 2026-12-29 — Source-Only Update (V28 EXE Untouched)

### Non-Negotiable Scope
- **V28 EXE untouched:** `exe/NDWhatsAppGateway_v28.exe` was NOT modified, rebuilt, replaced, renamed, or deleted. All changes are source-only.

### Access-Code Startup Restored & GitHub Login Removed
- **Restored Access-Code Startup (`database.py`, `server.py`, `static/index.html`, `static/app.js`)**:
  - Added `access_codes` table (salted SHA-256 hashed codes, optional expiry, revocation, usage tracking).
  - First-run setup form (`POST /api/admin/auth/access-setup`) creates an owner access code when no env hash or DB code exists yet.
  - Subsequent unlock via `POST /api/admin/auth/unlock` validates against `ND_UNLOCK_CODE_HASH` and DB `access_codes`, rejecting invalid, expired, or revoked codes.
  - Trusted-device persistence restores sessions cleanly across restarts; **Lock / Reauthorize** revokes the trusted device and forces re-entry.
  - Added Access Codes management card in **Settings** (`GET/POST/DELETE /api/admin/access-codes`, `POST /api/admin/access-codes/<id>/revoke`).
- **Removed GitHub Login Completely from Normal App Usage (`config.py`, `server.py`, `app.py`, `static/index.html`, `static/app.js`)**:
  - Removed GitHub login buttons, SVG, redirects, and OAuth checks from the UI and normal startup.
  - `/api/admin/auth/github/start` and `/api/admin/auth/github/callback` now return HTTP `410 Gone` (`github_login_removed`).

### API Key, Base URL & Multipart Uploads
- **API Key Regeneration (`database.py`, `server.py`, `static/app.js`)**: Added `POST /api/admin/keys/<id>/regenerate` rotating keys securely (old key immediately invalidated, new key shown once).
- **Server-Side API Connection Test (`server.py`, `static/app.js`)**: Added `POST /api/admin/api-test` verifying Base URL & API key without storing keys in browser storage or logging secrets.
- **Request IDs & Rate-Limit Headers (`server.py`, `security.py`)**: Every `/api/v1/*` response now includes `request_id` plus `X-Request-ID` and `X-RateLimit-Remaining` headers.
- **Multipart/Form-Data Uploads (`server.py`, `static/app.js`)**: Pure-stdlib `_parse_multipart_form_data()` enables real `multipart/form-data` uploads on both `POST /api/v1/documents/send` and `POST /api/admin/documents/send`, plus live XHR upload progress bar on the dashboard.

### WhatsApp Session Stability
- **Removed Aggressive Auto-Reload During Authentication (`whatsapp_service.py`)**: Removed the automatic `page.reload()` at 35s while `authenticating` that could interrupt valid QR scans; keeps the session alive and logs a gentle notice after 90s recommending Manual Reconnect if truly stuck.
- **Status-Transition & Incoming Message Callbacks (`whatsapp_service.py`, `app.py`)**: Emits real status changes to webhooks and polls visible unread chats every 10s when `connected` (deduped via SHA-256) into the Inbox.

### Real Inbox & Signed Webhooks
- **Inbox & Conversations (`database.py`, `server.py`, `app.py`, `static/app.js`)**: Added `inbox_messages` table plus `GET /api/admin/inbox/conversations` and `GET /api/admin/inbox/messages` with search/direction filters and zero fake sample data.
- **Webhooks & Events (`database.py`, `security.py`, `server.py`, `app.py`, `static/app.js`)**:
  - Added `webhooks` and `webhook_events` tables with HMAC-SHA256 signing (`X-ND-Signature-256`), `X-ND-Event`, `X-ND-Event-Id`, duplicate-event protection, and redacted error logging.
  - Added `POST /api/v1/webhooks/inbound` for signature-verified inbound events.
  - Added admin CRUD, test dispatch, and event-log viewer (`GET/POST/PUT/DELETE /api/admin/webhooks`, `POST /api/admin/webhooks/<id>/test`, `GET /api/admin/webhooks/events`).

### Security & Version Consistency
- Added `redact_secrets()`, `generate_request_id()`, `generate_webhook_secret()`, `sign_webhook_payload()`, `verify_webhook_signature()` in `security.py`.
- Masked `webhook_inbound_secret` out of `GET/PUT /api/admin/settings` responses.
- Updated `VERSION` to `2.9.0`, `.env.example`, `README.md`, `.github/workflows/ci.yml`, and replaced `tests/test_v28.py` with `tests/test_v29.py`.

## V28 (2.8.0) — 2026-12-28 — Complete Repair Release

### Live-Tested QR State Machine & Source/Cloud Parity Fix
- **Fixed False Pre-QR `authenticating` Bug (`whatsapp_service.py`)**: Live Playwright testing caught that WhatsApp Web's initial loading `<progress>` bar triggered `is_syncing_post_scan()` before any QR appeared (at `5.6s`). Added `qr_ever_shown` guard (reset on `close_browser()`) so pre-QR loading accurately stays `loading_whatsapp`. Verified live sequence: `starting` (`0.0s`) → `loading_whatsapp` (`2.1s`) → `qr_ready` (`19.75s`, real 7,842-byte PNG).
- **Granular Connection States & 90s Sync Deadline (`whatsapp_service.py`, `static/app.js`)**: Added `starting`, `browser_ready`, `loading_whatsapp` states, clean navigation error reporting, and a 90s `authenticating` deadline (auto-reloads once at 35s, surfaces retryable error at 90s).
- **Async HTTP `202` Connect Endpoint (`server.py`, `static/app.js`)**: `POST /api/admin/whatsapp/connect` calls `connect(wait=False)` and responds immediately with HTTP `202`; frontend polls every `1.2s` during active transitions.
- **No GitHub Button When Disabled (`static/app.js`, `app.py`)**: Fixed `showAuth()` so it never displays the GitHub login button unless `githubOnly && githubOauthEnabled`. Added `Operating Mode` and `GitHub OAuth` startup banners in `app.py`.
- **Persistent Offline Banner (`static/index.html`, `static/app.js`)**: Shows an honest offline notice when internet connectivity drops.

### Source/Cloud Parity & Async Connection Repair
- **Async Non-Blocking `connect()` (`whatsapp_service.py`)**: `connect(wait=False)` now enqueues browser launch onto the dedicated Playwright worker thread and returns immediately instead of blocking HTTP requests for up to 35s.
- **Frontend Auth Timeout & Recovery (`static/app.js`)**: Added `AbortController` timeouts to `api()` (12s on boot auth check, 110s on attachment uploads), single-flight `_bootInFlight` guard, clear loading text, and a Retry button on timeout/network failure so the app never hangs indefinitely on authentication.
- **Offline/Online Awareness (`static/app.js`)**: Displays honest toast notifications when connectivity drops or returns (WhatsApp delivery requires internet).
- **Explicit Local / Cloud Operating Mode (`config.py`, `server.py`)**: Auto-detects `cloud` (Render/Docker/VPS) vs `local` (Windows EXE/source) and exposes `mode` and `github_required: false` in `/api/health` and auth responses.
- **No Mandatory GitHub Login (`server.py`)**: Source and cloud modes match the EXE — GitHub OAuth is completely optional and disabled unless credentials are explicitly configured.
- **Render/Linux Chromium & Fast Post-Scan Detection (`whatsapp_service.py`, `Dockerfile`, `render.yaml`)**: Added `/ms-playwright` detection, stale lock cleanup, fast JS `is_authenticated()` / `is_syncing_post_scan()`, 1.0s active polling, and a 35s stuck-sync auto-reload safeguard.

### Attachment Preview Patch (Post-Screenshot Diagnosis)
- **Fixed WhatsApp Web 2026 Media Preview Detection (`whatsapp_service.py`)**:
  - Live diagnostic screenshot (`last_doc_error.png`) proved `2616650.jpg` uploaded and opened the full image editor with the green Send button visible, yet `has_active_preview_overlay()` returned `False` (causing 30s timeout: `"Media preview did not appear"`).
  - Replaced with `detect_preview_overlay()` supporting modern WhatsApp Web non-dialog right-pane previews (`wds-ic-send-filled`, `send-filled`, `Crop`/`Rotate`/`HD` toolbar controls, right-pane `Close`/`Cancel`, and bottom-right green Send FAB fallback).
- **Enhanced 3-Layer Send Click (`whatsapp_service.py`)**: Added `wds-ic-send-filled`, `send-filled`, case-insensitive `aria-label*="Send"`, right-pane coordinate filtering, and green circular Send FAB JS fallback.
- **Added `.doc` (OLE2) Validation (`file_validation.py`, `static/app.js`)**: Verified `\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1` header and added `.doc` to the file input `accept` list.
- **Frontend Duplicate-Send Guard (`static/app.js`)**: Added per-submit `Idempotency-Key` and `mime_type` on manual attachment sends.
- **Diagnostic Stage Logging (`whatsapp_service.py`, `server.py`)**: Logs staged filename/size/MIME/kind, attach menu open, hidden input / file chooser method, matched preview selector, Send click layer, and final truthful status (never logs secrets or file contents).

### Critical Repairs
- **Playwright Lifecycle & Thread Safety (`whatsapp_service.py`)**:
  - Removed premature `pw.stop()` inside `connect()` that killed the browser/page mid-session.
  - Moved all Playwright operations onto a single dedicated worker thread with a thread-safe command queue (`queue.Queue`) to eliminate greenlet/thread-affinity crashes.
  - Switched to `launch_persistent_context(user_data_dir=session_dir)` with Chrome → Edge → bundled Chromium fallback.
  - Added clean `shutdown()` method called on exit.
- **Connection Status Accuracy (`whatsapp_service.py`)**:
  - Removed false-positive check treating historical outgoing message bubbles (`_count_outgoing_messages() > 0`) as evidence of live authentication.
  - Implemented strict live session markers (`#pane-side`, `[data-testid="chat-list"]`, `[aria-label="Chat list"]`, `span[data-icon="chat"]`) and honest states (`disconnected`, `launching`, `qr_ready`, `pairing_ready`, `authenticating`, `connected`, `reconnecting`, `session_expired`, `error`).
- **Genuine QR Login (`whatsapp_service.py`)**:
  - Captures real WhatsApp Web QR canvas PNG as `qr_data_url` with expiration detection and refresh. Never generates fake QR codes.
- **Phone-Number Pairing Code Rebuild (`whatsapp_service.py`)**:
  - Replaced placeholder that returned `ok: True` with an empty code.
  - Implemented genuine "Link with phone number" DOM flow reading the real 8-character code from WhatsApp Web. Never returns `ok: True` with an empty code.
- **Attachment Sending Engine Repair (`whatsapp_service.py`)**:
  - Fixed bug where `send_document()` ignored `to_digits` and `caption`.
  - Fixed `btn.bbox()` `AttributeError` → `bounding_box()`.
  - Fixed `_select_file()` to handle hidden `<input type="file">` elements and register `page.expect_file_chooser()` BEFORE clicking the Attach menu option.
  - Fixed inverted `_has_media_preview()` check and millisecond `wait_for(timeout=3)` bug.
  - Unified validation through `file_validation.py` (16 MB limit, magic-byte & MIME checks).
  - Enforces outgoing message bubble delta confirmation; preview close alone returns truthful `sent_unconfirmed` (HTTP 202).
  - Matched settings key `wa_headless` (previously mismatched `wa_headless_browser`).

### Security & Authentication Repairs
- **Unauthenticated Device Revoke Fix (`server.py`)**: `POST /api/admin/auth/revoke-device` now requires a valid admin session or caller trusted-device token; only authenticated admins can revoke all devices.
- **Removed Hardcoded Default Unlock Hash (`config.py`)**: `ND_UNLOCK_CODE_HASH` is configured strictly via environment variable.
- **Per-Install Fallback Seal Key (`device_auth.py`)**: Non-Windows HMAC fallback now uses a random `.device_seal.key` file instead of a predictable string.
- **Trusted Devices API & UI (`database.py`, `server.py`, `static/app.js`)**: Added `GET /api/admin/auth/devices`, `DELETE /api/admin/auth/devices/<id>`, and Trusted Devices management panel in Settings.
- **Admin Message Idempotency & Status Parity (`server.py`)**: Added `Idempotency-Key` support and truthful `sent_unconfirmed` (HTTP 202) to `POST /api/admin/messages/send`.
- **Flat Heal Response (`server.py`)**: `POST /api/admin/whatsapp/heal` now returns a flat status dict matching frontend expectations.

### Restored Files & Infrastructure
- Restored missing `static/` (`index.html`, `styles.css`, `app.js`), `requirements.txt`, `ND_Gateway_API_Tester/`, Docker/Render/autostart files.
- Fixed single-line escaped `.gitignore`.
- Unified authoritative version `2.8.0` across `VERSION`, `config.py`, `build_exe_v28.py`, and CI.
- Added comprehensive `tests/test_v28.py` and `.github/workflows/ci.yml`.
- Added attachment file preview & remove button and `pairing_ready`/`session_expired`/`error` UI states in `static/app.js`.
- Added `build_exe_v28.py` to produce `exe/NDWhatsAppGateway_v28.exe`.
