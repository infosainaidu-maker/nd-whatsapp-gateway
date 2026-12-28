# ND WhatsApp Gateway CRM — V28 Test Report

**Version:** `2.8.0` (V28)  
**Date:** 2026-12-28  
**Environment:** Windows 10 (10.0.19045), Python 3.12.5, Playwright 1.48+, Chrome & Edge detected  

## 1. Automated Unit, Security, API & Asset Tests (`tests/test_v28.py`)

Command: `python -m unittest discover -s tests -p "test_v28.py" -v`  
Result: **25 / 25 PASSED** (0 failures, 0 errors, 7.66s)

| # | Test Name | Status | Verification Summary |
|---|---|---|---|
| 1 | `test_version_consistency` | **PASS** | `VERSION` (`2.8.0`) matches `config.APP_VERSION` (`2.8.0`) |
| 2 | `test_required_frontend_files_present` | **PASS** | `static/index.html`, `static/styles.css`, `static/app.js`, `requirements.txt`, `.gitignore`, `.env.example` all present & non-empty |
| 3 | `test_no_hardcoded_default_unlock_hash` | **PASS** | `_DEFAULT_UNLOCK_HASH` removed from `config.py` |
| 4 | `test_initial_status_is_honestly_disconnected` | **PASS** | Initial state reports `disconnected`, `connected: False`, no fake QR or pairing code |
| 5 | `test_pairing_fails_honestly_when_disconnected` | **PASS** | Returns `ok: False`, `pairing_code: ""`, `error: "no_active_session"` |
| 6 | `test_pairing_rejects_invalid_phone` | **PASS** | Rejects short/invalid phone numbers |
| 7 | `test_send_message_and_doc_fail_when_disconnected` | **PASS** | Honest `whatsapp_not_connected` on both text & document sends |
| 8 | `test_no_historical_bubble_false_positive_in_source` | **PASS** | Verified no `btn.bbox()`, no `wa_headless_browser`, has `expect_file_chooser`, `def shutdown(`, `launch_persistent_context` |
| 9 | `test_valid_formats_and_media_kind` | **PASS** | `.pdf`, `.png`, `.jpg`, `.docx`, `.xlsx`, `.csv`, `.txt` validate & route `image` vs `document` |
| 10 | `test_rejects_unsupported_extension_without_renaming` | **PASS** | Rejects `.exe` with `unsupported_extension` |
| 11 | `test_rejects_invalid_magic_bytes` | **PASS** | Rejects non-PDF bytes claiming `.pdf` |
| 12 | `test_rejects_mime_mismatch` | **PASS** | Rejects `image/png` MIME for `.pdf` |
| 13 | `test_rejects_oversized_and_empty` | **PASS** | Rejects empty and oversized files |
| 14 | `test_decode_base64_invalid` | **PASS** | Rejects invalid Base64 cleanly |
| 15 | `test_bulk_template_and_dual_numbers` | **PASS** | Generates `.xlsx` template and parses dual-number cells (`From \| To \| Content`) |
| 16 | `test_invoice_pdf_generation` | **PASS** | Generates valid `%PDF-` invoice bytes |
| 17 | `test_health_version_v28` | **PASS** | `/api/health` returns `200` and `version: "2.8.0"` |
| 18 | `test_static_frontend_served` | **PASS** | `/`, `/styles.css`, `/app.js` return `200` |
| 19 | `test_api_auth_and_validation_errors` | **PASS** | Rejects missing/bad API keys (`401`), bad phone (`400`), `.exe` (`400`) |
| 20 | `test_unauthenticated_revoke_device_blocked` | **PASS** | **Critical V28 security fix**: unauthenticated `POST /api/admin/auth/revoke-device` returns `401` |
| 21 | `test_image_vs_document_routing_and_idempotency` | **PASS** | PNG routes as `image`; duplicate `Idempotency-Key` prevented without re-invoking WhatsApp |
| 22 | `test_sent_unconfirmed_not_reported_as_sent` | **PASS** | Unconfirmed attachment returns HTTP `202`, `ok: False`, `status: "sent_unconfirmed"` |
| 23 | `test_device_persistence_and_revocation` | **PASS** | Trusted device auto-restores session; revocation blocks subsequent auto-restore |
| 24 | `test_admin_heal_returns_flat_status` | **PASS** | `/api/admin/whatsapp/heal` returns flat status object |
| 25 | `test_stage_classification` | **PASS** | `ND_Gateway_API_Tester` classifies `200`/`202`/`401` correctly |

## 2. Python Syntax Checks (`py_compile`)

Result: **PASS** — all 10 core Python files compiled with 0 errors.

## 3. Compiled Windows EXE Smoke Test (`NDWhatsAppGateway_v28.exe`)

| Check | Status | Actual Output |
|---|---|---|
| EXE Launch | **PASS** | Started in isolated temp `ND_DATA_DIR` on `127.0.0.1:18788` |
| `GET /api/health` | **PASS** | `{"ok":true,"version":"2.8.0","whatsapp_status":"disconnected"}` |
| Static Bundle (`/`, `/styles.css`, `/app.js`) | **PASS** | HTTP `200` (`7055B`, `19862B`, `105903B`) |
| `GET /api/admin/auth/state` | **PASS** | `authenticated=True`, `version=2.8.0` |
| `GET /api/admin/whatsapp/status` | **PASS** | `status=disconnected`, `browser_ready=True`, `browsers=chrome,msedge` |
| SQLite DB Persistence | **PASS** | `nd_gateway.db` created inside `ND_DATA_DIR` |

## 4. Real-World / Live WhatsApp Integration Tests

These require a live user-authorized WhatsApp mobile account, real QR scan / pairing code entry, and authorized recipient numbers. Per V28 honest-reporting rules, they are marked **BLOCKED** rather than faked:

| Workflow | Status | Reason |
|---|---|---|
| Live WhatsApp QR scan & authentication | **BLOCKED** | Requires human scanning the live QR code with an authorized WhatsApp mobile device |
| Live Phone-number 8-char pairing completion | **BLOCKED** | Requires authorized phone number and entering code on mobile WhatsApp |
| Live manual & API text delivery | **BLOCKED** | Requires active authenticated WhatsApp session and user-authorized recipient |
| Live manual & API PDF/image attachment delivery | **BLOCKED** | Requires active authenticated WhatsApp session and user-authorized recipient |
| Live GitHub OAuth round-trip | **BLOCKED** | Requires user's `ND_GITHUB_CLIENT_ID` / `ND_GITHUB_CLIENT_SECRET` OAuth app credentials |
