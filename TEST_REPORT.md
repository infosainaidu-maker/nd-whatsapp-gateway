# Test Report — ND WhatsApp Gateway V34 (3.4.0)

**Date:** 2026-12-30  
**Scope:** Source-only (`V28 EXE` untouched)  
**Suites:**
- JavaScript polling regression suite: `node --test tests/test_wa_poller.js` — **6/6 PASSED** (`216ms`)
- Python regression suite: `python -m unittest discover -s tests -p "test_*.py" -v` — **11/11 PASSED** (`9.739s`)

---

## 1. JavaScript Polling Regression Tests (`tests/test_wa_poller.js`, running production `static/wa_poller.js`)
- `parseServerSeq handles missing, zero, negative, NaN, and valid values` — **PASS**
- `V34 polling executes 1st, 2nd, 3rd+ requests and never self-invalidates` — **PASS** (verified `qr_required:2` → `qr_scanned:3` → `syncing:4` → `connected:5` and next timer scheduled)
- `stale backend state_seq responses cannot overwrite newer state` — **PASS** (`staleCount == 1`, `connected:10` kept over stale `qr_required:4`)
- `backend state_epoch change resets state_seq after server restart` — **PASS** (`boot_A:42` → `boot_B:2`)
- `switching views stops polling and returning restarts cleanly without duplicates` — **PASS**
- `temporary network errors back off without stopping polling or false disconnect` — **PASS** (no warning on fails 1–2, warns at fail 3, recovers cleanly)

## 2. Python Unit Tests (`tests/test_v34.py`, no network, no browser)
- `test_01_version_render_config_and_alignment` — **PASS** (`3.4.0`, Playwright/Docker `1.66.1`, `mountPath: /data`, `healthCheckPath: /api/health`, `ND_NO_BROWSER` isolated to `app.py`)
- `test_02_single_selector_never_proves_connected` — **PASS** (all 9 single/duplicate/weak DOM combinations rejected from `connected`)
- `test_03_terminal_and_logged_out_priority` — **PASS** (`browser_error`, `network_error`, `logged_out`, `qr_required`, `qr_expired` all override strong chat DOM behind modals)
- `test_04_qr_transitions_sync_vs_connected_and_stability` — **PASS** (`qr_required`, `qr_scanned`, pre-QR `loading`, post-QR `syncing`, multi-group language-independent `connected`, transitional preservation on temporary missing selector)
- `test_05_state_seq_epoch_and_worker_crash_unblocks_queue` — **PASS** (`state_epoch`, monotonic `state_seq`, `last_status_update_at`, `_connect_inflight` cleared on worker spawn failure)

## 3. Mocked Integration Tests (Real HTTP Server + Real Encrypted Vault + Fake WA Service)
- `test_06_concurrent_logins_and_concurrent_api_key_updates` — **PASS** (4 concurrent logins + 4 concurrent API key creations serialized cleanly and survived simulated restart)
- `test_07_login_during_logout_and_pending_revocation_never_resurrects` — **PASS** (failed logout returns `503`, blocks token in memory, queues pending revocation, flushes on next save, never resurrects after restart)
- `test_08_api_key_rollback_on_failed_persistence` — **PASS** (exact pre-mutation SQLite row rollback on `PUT`, `revoke`, and `DELETE` when durable write fails)
- `test_09_interrupted_snapshot_temp_file_cleanup_on_restart` — **PASS** (orphaned `.tmp_nd_*` removed on reopen while `vault.db.enc` remains intact)
- `test_10_diagnostics_redaction_and_text_image_pdf_apis` — **PASS** (diagnostics fields present & non-secret; `/api/v1/messages/send` text, `/api/v1/documents/send` PNG & PDF, empty-file rejection)

## 4. Real Live Browser Tests
- `test_11_real_chromium_persistent_launch_and_cleanup` — **PASS** (persistent Chromium context launched via Playwright on local `data:text/html` page using host browser channel and closed cleanly).
- **Live HTTP loop against `https://web.whatsapp.com` (Windows host, Chrome headless, prior to 2-line `sigs["has_qr_canvas"] = True` metadata sync):** **PASS** — `POST /api/admin/auth/cloud-login` → `POST /api/admin/whatsapp/connect` (`202 starting`) → `GET /api/admin/whatsapp/status` returned real `qr_ready` / `qr_required` / `WAITING_FOR_SCAN` with valid `6708`-byte PNG QR (`qr_len=8966`) in `19s` and `GET /api/admin/whatsapp/preview` returned valid `71716`-byte live PNG screenshot. (Separate Linux `HeadlessChrome/146.0.0.0` UA test also reached `canvases: 1, data_ref: 1` in `17s`.)

## 5. NOT VERIFIED (No Environment / Credentials Available)
- **Genuine live WhatsApp Web mobile QR scan & real message/media delivery:** `NOT VERIFIED` (no authorized mobile WhatsApp account connected).
- **Live Render deployment & persistent disk runtime logs:** `NOT VERIFIED` (no Render CLI/dashboard access).
