# ND WhatsApp Gateway — V26 Test Report

**Version:** `2.0.6` (V26)  
**Date:** 2026-12-27  
**Test Suite:** `tests/test_v26.py`

## 1. Automated & Mocked Backend Tests (`python -m unittest tests\test_v26.py -v`)

All **12/12** automated unit and HTTP integration tests passed (`Ran 12 tests in 3.164s — OK`).  
*Note: HTTP API tests use a real `ThreadingHTTPServer` and SQLite WAL database with a mocked `WhatsAppWebService` transport (`_MockWhatsAppService`).*

| Feature | Test Type | Result | Details |
|---|---|---|---|
| File validation (PDF, PNG, JPG, DOCX, XLSX, CSV, TXT) | Automated Unit | **Pass** | Verified `media_kind` (`image` vs `document`), magic-byte checks, MIME matching, and 16 MB/0-byte limits. |
| Reject unsupported extension / invalid Base64 / bad MIME | Automated Unit | **Pass** | `.exe` rejected with `unsupported_extension` without renaming to `.pdf`. |
| API health & version (`2.0.6`) | Automated HTTP | **Pass** | `GET /api/health` returned HTTP 200 with `"version": "2.0.6"`. |
| API authentication & validation errors | Automated HTTP | **Pass** | Missing/bad API key returns 401; bad phone returns `400 invalid_phone`; `.exe` returns `400 unsupported_extension`. |
| Image vs Document routing & Idempotency-Key | Automated HTTP (Mocked WA) | **Pass** | `.png` routed with `media_kind="image"`; duplicate `Idempotency-Key` prevented second send (`duplicate_prevented: true`). |
| Uncertain send (`sent_unconfirmed`) handling | Automated HTTP (Mocked WA) | **Pass** | Preview-closed-without-bubble returns HTTP 202 with `ok: false`, `status: "sent_unconfirmed"`. |
| Device persistence & revocation | Automated HTTP + DB | **Pass** | `.device_auth.dat` + `trusted_devices` restored session across requests; `/api/admin/auth/revoke-device` revoked access. |
| API Tester stage classifier | Automated Unit | **Pass** | Correctly distinguishes `WHATSAPP_SEND_CONFIRMED`, `WHATSAPP_SEND_UNCERTAIN`, and `AUTH_FAILED`. |

## 2. Live WhatsApp Web & Desktop UI Tests

Live WhatsApp Web browser automation requires an active WhatsApp Mobile QR scan and consenting recipient chat.

| Feature | Test Type | Result | Details |
|---|---|---|---|
| Text message (live WA Web) | Real WhatsApp | **NOT TESTED** | Requires live linked WhatsApp Web session. |
| PDF attachment (live WA Web) | Real WhatsApp | **NOT TESTED** | Requires live linked WhatsApp Web session. |
| Image attachment (live WA Web) | Real WhatsApp | **NOT TESTED** | Requires live linked WhatsApp Web session. |
| DOCX / XLSX / CSV / TXT (live WA Web) | Real WhatsApp | **NOT TESTED** | Requires live linked WhatsApp Web session. |
| Dashboard upload (live WA Web) | Real Browser UI | **NOT TESTED** | Code updated in `static/app.js`; requires live session verification. |
| GitHub OAuth live callback | Real OAuth | **NOT TESTED** | Requires configured `ND_GITHUB_CLIENT_ID` / `ND_GITHUB_CLIENT_SECRET`. |
| Windows EXE (`NDWhatsAppGateway_v26.exe`) | Windows Runtime | **Pass (Startup/Health)** | Built 72.69 MB EXE from V26 source; launched on port 18787 and verified `GET /api/health` returned `version: "2.0.6"`. Live WA sending via EXE requires linked session. |
| Standalone API Tester (`ND_Gateway_API_Tester/api_tester.py`) | Desktop GUI | **Pass (Compile + Classifier)** | `py_compile` passed and `classify_delivery_stage` unit tests passed; interactive GUI tested by user against live gateway. |

## 3. Known Limitations & Notes
- WhatsApp Web is unofficial browser automation; WhatsApp Web does not always expose immediate recipient delivery ticks on newly sent attachments, so V26 distinguishes `sent` (new outgoing bubble confirmed in chat) from `sent_unconfirmed` (preview closed after Send click without bubble confirmation).
- Live end-to-end WhatsApp Web attachment tests must be executed with your own linked WhatsApp account using `NDWhatsAppGateway_v26.exe` and `ND_Gateway_API_Tester/api_tester.py`.
