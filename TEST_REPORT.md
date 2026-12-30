# ND WhatsApp Gateway CRM — V31 Test Report (Source-Only)

**Version:** `3.1.0` (V31)  
**Date:** 2026-12-30  
**Environment:** Windows 10, Python 3.12.5, Playwright 1.66.1, `cryptography 51.0.1`, Node.js (`node --check`), Git  
**Scope:** Source-only update — `exe/NDWhatsAppGateway_v28.exe` was **NOT touched**.

## 1. Automated Verification Summary

| Check | Command | Result |
|---|---|---|
| Python Syntax | `python -m py_compile app.py config.py database.py device_auth.py doc_utils.py file_validation.py security.py server.py vault_manager.py whatsapp_service.py tests\test_v31.py` | **PASS** (`PY_COMPILE_OK`) |
| JavaScript Syntax | `node --check static\app.js` | **PASS** (`NODE_CHECK_OK`) |
| V31 Automated Suite | `python -m unittest discover -s tests -p "test_*.py" -v` | **PASS** (`13/13` in `13.871s`) |
| Real Playwright Browser Launch | `test_real_playwright_browser_launch_and_cleanup` | **PASS** (real Chromium/Chrome launched, navigated to `data:text/html`, verified DOM, closed cleanly) |

## 2. Test Coverage Breakdown

| Category | Test | Result | Notes |
|---|---|---|---|
| Version & Config | `test_version_is_3_1_0` | **PASS** | `VERSION == config.APP_VERSION == "3.1.0"` |
| Auth & UX Guards | `test_legacy_auth_removed_and_v31_ux_guards_present` | **PASS** | Verifies no legacy forms, `_cloudLoginInFlight`, toast dedup, `_activeModalTimer`, `_connectReqBusy`, `401` vs `423`, `.onrender.com` hint, `last_error_category` |
| Browser Honesty | `test_no_fake_user_agent_or_stealth_flag` | **PASS** | No hardcoded `Chrome/131.0.0.0`, no `AutomationControlled`, live `SingletonLock` PID check, binary detection |
| Binary Detection | `test_binary_detection_rejects_empty_chromium_dir` | **PASS** | Rejects empty `chromium-*` folder; finds actual executable |
| Device Auth Removed | `test_deprecated_device_auth_disabled` | **PASS** | `save_local_device_token()` raises `RuntimeError`; loader returns `None` |
| Security & Files | `test_security_redaction_and_file_validation` | **PASS** | Redacts Bearer tokens/API keys; PDF/EXE validation; Invoice PDF |
| Vault & Crypto | `test_vault_encrypt_reopen_no_phrase_and_wrong_phrase_safe` | **PASS** | No phrase or SHA-256(phrase) on disk; wrong phrase rejected safely without modifying files |
| Vault Safety | `test_damaged_vault_never_overwritten` | **PASS** | Corrupt `vault_meta.json` never overwritten |
| V29 Migration | `test_safe_v29_migration` | **PASS** | Drops legacy `admins`/`trusted_devices`; preserves app & session |
| Cloud Fail-Closed | `test_cloud_missing_and_wrong_secret_fail_closed` | **PASS** | Missing or wrong `ND_VAULT_PASSPHRASE` stops safely without modifying existing vault |
| Cloud Sessions & Restart | `test_cloud_session_survives_restart_and_logout_is_isolated` | **PASS** | `HttpOnly; SameSite=Lax; Secure; Max-Age=` behind `X-Forwarded-Proto: https`; hashed in encrypted `cloud_sessions` table; survives restart; Browser A logout leaves Browser B & shared vault online; `/api/admin/auth/lock` blocked (`403`); `/api/diagnostics` returns non-secret fields |
| Locked API v1 & Messaging | `test_locked_api_v1_423_and_multipart_idempotency_and_webhooks` | **PASS** | `/api/v1/account/status` returns `423` when locked; multipart PDF `200`; duplicate `Idempotency-Key` prevented; signed inbound webhook `200` |
| Real Browser Engine | `test_real_playwright_browser_launch_and_cleanup` | **PASS** | Real Playwright persistent context launched and shut down cleanly |

## 3. Not Verified Locally (Honest Disclosure)

- **Live WhatsApp Web QR scan, pairing code, real text/attachment sending, and incoming chat polling:** **NOT VERIFIED** — requires an authorized WhatsApp mobile account.
- **Live Render container deployment & runtime logs:** **NOT VERIFIED** — requires redeploying `main` on Render with `ND_VAULT_PASSPHRASE` set and persistent disk mounted at `/data`.
- **GitHub Actions workflow status:** Local `gh` plugin is not authenticated; CI configuration is updated in `.github/workflows/ci.yml`.

## 4. V28 EXE Protection

- `exe/NDWhatsAppGateway_v28.exe` — Size `76265790` bytes, SHA-256 `18A84693CF9BD3BFAC3DCBE06D6E4D59645BFF29C285068C37124BAA4D9183C7` (unchanged).
