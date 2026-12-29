# ND WhatsApp Gateway CRM — V29 Test Report (Source-Only)

**Version:** `2.9.0` (V29)  
**Date:** 2026-12-29  
**Environment:** Windows 10, Python 3.12, Node.js (`node --check`), Git  
**Scope:** Source-only update — `exe/NDWhatsAppGateway_v28.exe` was **NOT touched**.

## 1. V28 EXE Untouched Verification

| Check | Baseline (Before V29) | After V29 | Status |
|---|---|---|---|
| Path | `exe/NDWhatsAppGateway_v28.exe` | `exe/NDWhatsAppGateway_v28.exe` | UNTOUCHED |
| Size | `76265790` bytes | `76265790` bytes | MATCH |
| Last Write UTC | `2026-12-29T16:41:25.2732653Z` | `2026-12-29T16:41:25.2732653Z` | MATCH |
| SHA-256 | `18A84693CF9BD3BFAC3DCBE06D6E4D59645BFF29C285068C37124BAA4D9183C7` | `18A84693CF9BD3BFAC3DCBE06D6E4D59645BFF29C285068C37124BAA4D9183C7` | MATCH |

## 2. Automated Checks Performed

| Check | Command | Result |
|---|---|---|
| Python Syntax | `python -m py_compile app.py config.py database.py device_auth.py doc_utils.py file_validation.py security.py server.py whatsapp_service.py tests\test_v29.py` | **PASS** (`PY_COMPILE_OK`) |
| JavaScript Syntax | `node --check static\app.js` | **PASS** (`EXIT=0`) |
| V29 Test Suite | `python -m unittest discover -s tests -p "test_*.py" -v` | **PASS** (`12/12` in `7.297s`) |
| Fresh `app.py` Smoke Test | Isolated `ND_DATA_DIR`, port `18799`, `ND_NO_BROWSER=1` | **PASS** (`version=2.9.0`, `github_required=False`, `mode=local`, `needs_access_code=True`, `needs_setup=True`, `has_access_setup=True`, `has_github_btn=False`) |

## 3. Feature Verification Matrix

| # | Test Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Fresh application startup | **PASS** | Live `app.py` smoke test on temp `ND_DATA_DIR` returned HTTP 200 |
| 2 | Access-code screen appears | **PASS** | `/api/admin/auth/state` returns `needs_access_code: true`, `needs_access_setup: true`; HTML contains `#access-setup-form` and `#unlock-form` |
| 3 | Valid access code works | **PASS** | `test_access_code_lifecycle_and_trusted_device` |
| 4 | Invalid, expired & revoked access codes rejected | **PASS** | `test_access_code_lifecycle_and_trusted_device` (`403` for wrong, revoked, and expired codes; `400` for weak setup code) |
| 5 | Trusted device remains authorized after restart | **PASS** | `test_access_code_lifecycle_and_trusted_device` (fresh cookie jar restored via local device token) |
| 6 | No GitHub login popup, button, or redirect | **PASS** | `test_github_login_removed_from_ui_and_config` + `/api/admin/auth/github/start` & `/callback` return `410 Gone` |
| 7 | API key generation, validation & regeneration | **PASS** | `test_api_key_regenerate_test_and_request_id` (old key returns `401`, new key returns `200`, `request_id` + `X-Request-ID` present) |
| 8 | Invalid API key rejected | **PASS** | `test_api_key_regenerate_test_and_request_id` (`401`) |
| 9 | Base URL & API connection test work | **PASS** | `POST /api/admin/api-test` verified in `test_api_key_regenerate_test_and_request_id` |
| 10 | Async QR connect endpoint starts cleanly | **PASS** | `test_async_connect_returns_202_quickly` (`202`, `accepted: true`) |
| 11 | No aggressive auto-reload during auth | **PASS** | `test_no_aggressive_reload_in_whatsapp_service` |
| 12 | Real WhatsApp QR scan & session persistence | **MANUAL / BLOCKED** | Requires scanning live QR with an authorized WhatsApp mobile account |
| 13 | Manual text sending (live WhatsApp) | **MANUAL / BLOCKED** | Requires active authenticated WhatsApp session & authorized recipient |
| 14 | API text sending (live WhatsApp) | **MANUAL / BLOCKED** | Requires active authenticated WhatsApp session & authorized recipient |
| 15 | Manual attachment upload UI (progress bar + multipart) | **PASS (syntax/backend)** / **LIVE MANUAL** | Frontend XHR multipart upload & progress bar syntax-checked; live WhatsApp send requires active mobile session |
| 16 | API multipart attachment upload & idempotency | **PASS (mocked WA)** | `test_multipart_api_upload_and_idempotency_and_inbox` (multipart PDF `200`, duplicate prevented, truthful `sent_unconfirmed` `202`) |
| 17 | Incoming/outgoing inbox (zero fake conversations) | **PASS (DB/API)** / **LIVE MANUAL** | Empty on fresh DB; outgoing messages recorded cleanly; live incoming polling requires active WhatsApp session |
| 18 | Accurate/honest message statuses | **PASS** | `sent_unconfirmed` returns HTTP `202` and `ok: false`; never claims delivered without confirmation |
| 19 | Webhooks & signed inbound events + dedup | **PASS** | `test_signed_inbound_webhook_and_admin_crud` (invalid signature `401`, valid HMAC `200`, duplicate replay prevented, secret omitted from list) |
| 20 | Extended real-world stability soak test | **MANUAL / BLOCKED** | Requires long-running live WhatsApp session on user's machine |

## 4. Secret Redaction Check

- `security.redact_secrets()` verified in `test_security_helpers_and_redaction`.
- No `.env`, `*.db`, `wa_session/`, `.device_auth.dat`, real API keys, or real access codes are committed to Git.
