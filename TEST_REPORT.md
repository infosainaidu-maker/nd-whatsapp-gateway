# ND WhatsApp Gateway CRM — V28 Test Report

**Version:** `2.8.0` (V28)  
**Date:** 2026-12-28  
**Environment:** Windows 10 (10.0.19045), Python 3.12.5, Playwright 1.48+, Chrome & Edge detected  

## 1. Source vs EXE Compatibility Checklist

| Area | Source Mode (`python app.py`) | EXE Mode (`NDWhatsAppGateway_v28.exe`) | Cloud Mode (Render / Docker) |
|---|---|---|---|
| Version source | `VERSION` (`2.8.0`) | Bundled `VERSION` (`2.8.0`) | `VERSION` (`2.8.0`) |
| Mandatory GitHub login | **NO** (disabled by default) | **NO** (disabled by default) | **NO** (optional env vars) |
| Local unlock code | Optional (`ND_UNLOCK_CODE_HASH`) | Optional (`ND_UNLOCK_CODE_HASH`) | Optional (`ND_UNLOCK_CODE_HASH`) |
| Operating mode (`mode`) | `"local"` | `"local"` | `"cloud"` |
| Async non-blocking `connect()` | **YES** (`0.0s` return, HTTP `202`) | **YES** (`0.0s` return, HTTP `202`) | **YES** (`0.0s` return, HTTP `202`) |
| Persistent browser & DB | `source/data/` (or `ND_DATA_DIR`) | `exe/nd_gateway_data/` | `/data` Render disk |
| Frontend auth timeout & Retry | `AbortController` (`12s` boot) | `AbortController` (`12s` boot) | `AbortController` (`12s` boot) |
| Offline banner | **YES** (`#offline-banner`) | **YES** (`#offline-banner`) | **YES** (`#offline-banner`) |

## 2. Live Playwright Async QR Generation Verification (Temp Session)

- Command: `WhatsAppWebService.connect(wait=False)` in isolated temp dir (user's live `wa_session` untouched).
- **Bug found & fixed during live test:** WhatsApp Web's initial pre-QR `<progress>` bar falsely triggered `is_syncing_post_scan()` → `authenticating` at `5.6s` before any QR appeared. Fixed via `qr_ever_shown` guard so pre-QR loading stays `loading_whatsapp`.
- **Verified post-fix output:**
  - `CONNECT_RETURNED_IN: 0.0 s status= starting`
  - `STATE_AT 0.5 s: starting`
  - `STATE_AT 2.1 s: loading_whatsapp`
  - `STATE_AT 19.8 s: qr_ready`
  - `QR_CAPTURED_IN: 19.75 s png_len= 7842`
  - `STATES_SEQUENCE: starting -> loading_whatsapp -> qr_ready`
- **Status:** **PASS** (genuine WhatsApp Web QR PNG captured in **19.75s** with zero false `authenticating` state).

## 3. Automated Unit, Security, API & Parity Tests (`tests/test_v28.py`)

Command: `python -m unittest discover -s tests -p "test_v28.py" -v`  
Result: **28 / 28 PASSED** (0 failures, 0 errors)

Covers: version consistency, required frontend/config files, no hardcoded default unlock hash, async non-blocking `connect()`, `qr_ever_shown` regression guard, honest disconnected state & pairing errors, 2026 WhatsApp preview/Send selectors, `.pdf`/`.png`/`.jpg`/`.doc`/`.docx`/`.xlsx`/`.csv`/`.txt` validation & magic-byte checks, Excel dual-number bulk template, Invoice PDF generation, `/api/health` (`mode`, `github_required: false`, `version: "2.8.0"`), source login without GitHub credentials, unauthenticated `revoke-device` blocked (`401`), trusted-device persistence & revocation, image-vs-document routing & `Idempotency-Key`, truthful `sent_unconfirmed` (`202`), flat heal status, and `ND_Gateway_API_Tester` stage classifier.

## 4. Real-World / Cloud Integration Tests (Honestly Marked)

| Workflow | Status | Reason |
|---|---|---|
| Live mobile QR scan & authentication | **BLOCKED** | Requires human scanning QR with an authorized WhatsApp mobile device |
| Live phone-number pairing completion | **BLOCKED** | Requires authorized phone number & mobile code entry |
| Live manual & API text/PDF/image delivery | **BLOCKED** | Requires active authenticated WhatsApp session & authorized recipient |
| Render cloud redeploy & `/data` restart persistence | **BLOCKED** | Requires Render dashboard deployment & live verification on your hosted service |
| GitHub Actions run status check | **BLOCKED** | Local `gh` plugin is not signed in; push to `main` verified via `git push` |
