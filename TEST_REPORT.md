# ND WhatsApp Gateway CRM — V30 Test Report (Source-Only)

**Version:** `3.0.0` (V30)  
**Date:** 2026-12-29  
**Environment:** Windows 10, Python 3.12, `cryptography 51.0.1`, `hashlib.scrypt`, `tkinter`, Node.js (`node --check`), Git  
**Scope:** Source-only update — `exe/NDWhatsAppGateway_v28.exe` was **NOT touched**.

## 1. V28 EXE Untouched Verification

| Check | Baseline (Before V30) | After V30 | Status |
|---|---|---|---|
| Path | `exe/NDWhatsAppGateway_v28.exe` | `exe/NDWhatsAppGateway_v28.exe` | UNTOUCHED |
| Size | `76265790` bytes | `76265790` bytes | MATCH |
| SHA-256 | `18A84693CF9BD3BFAC3DCBE06D6E4D59645BFF29C285068C37124BAA4D9183C7` | `18A84693CF9BD3BFAC3DCBE06D6E4D59645BFF29C285068C37124BAA4D9183C7` | MATCH |

## 2. Automated Verification Commands

| Check | Command | Result |
|---|---|---|
| Python Syntax | `python -m py_compile app.py config.py database.py device_auth.py doc_utils.py file_validation.py security.py server.py vault_manager.py whatsapp_service.py tests\test_v30.py` | **PASS** (`PY_COMPILE_OK`) |
| JavaScript Syntax | `node --check static\app.js` | **PASS** (`EXIT=0`) |
| CI Static Security Check | `VERSION == config.APP_VERSION == '3.0.0'` & legacy HTML elements removed | **PASS** (`CI_STATIC_CHECK_OK: 3.0.0`) |
| V30 Automated Test Suite | `python -m unittest discover -s tests -p "test_*.py" -v` | **PASS** (`13/13` in `4.439s`) |

## 3. Feature & Security Test Matrix (20 Checks)

| # | Requirement | Status | Evidence |
|---|---|---|---|
| 1 | Application starts locked | **PASS** | `test_locked_by_default_and_legacy_routes_410` (`vault_locked: true`, `authenticated: false`, `/api/admin/dashboard` returns `423`) |
| 2 | No dashboard appears before unlocking | **PASS** | Backend returns `423`; frontend renders `#auth-screen` (`showLocked`) with no bypass |
| 3 | Correct phrase decrypts existing vault | **PASS** | `test_vault_create_folder_encrypt_reopen_and_no_phrase_stored` |
| 4 | Incorrect phrase fails | **PASS** | `VaultUnlockError` raised via AES-256-GCM tag verification |
| 5 | Phrase never written to files or logs | **PASS** | Scanned all vault files + `ui_prefs.json` + `/api/admin/vault/status` |
| 6 | No plaintext phrase or reusable hash in SQLite/vault | **PASS** | Confirmed raw phrase and SHA-256(phrase) absent; `admins`/`admin_sessions`/`access_codes`/`trusted_devices` absent |
| 7 | No persistent trusted-device token restores access | **PASS** | `test_deprecated_device_auth_cannot_persist`; cookie has no `Max-Age` |
| 8 | Restart always requires unlocking again | **PASS** | Ephemeral in-memory session cleared on lock/exit; `startup_dialog` runs on every launch |
| 9 | Folder picker selects parent folder (mocked in CI) | **PASS** | `test_startup_dialog_and_last_folder_preference` + cancel test |
| 10 | `ND WhatsApp Gateway` folder created correctly | **PASS** | `test_vault_create_folder_encrypt_reopen_and_no_phrase_stored` |
| 11 | Database & session encrypted at rest | **PASS** | Ciphertext check verifies plaintext markers absent from `vault.db.enc` & `wa_session.tar.enc`; backup download is not plaintext SQLite |
| 12 | Existing V29 data migrates without loss | **PASS** | `test_safe_v29_migration_purges_old_auth_and_preserves_data` (encrypted backup created, legacy auth tables dropped, app & session preserved) |
| 13 | Damaged/orphaned vault is never overwritten | **PASS** | `test_damaged_vault_is_never_overwritten` |
| 14 | WhatsApp QR connection preserved (no forced reload) | **PASS (static)** / **MANUAL LIVE** | `test_whatsapp_no_aggressive_reload`; real phone scan requires authorized account |
| 15 | WhatsApp session survives normal restart inside vault | **PASS (vault)** / **MANUAL LIVE** | Session file round-tripped through `wa_session.tar.enc`; live mobile session requires manual check |
| 16 | Manual & API text sending | **PASS (route)** / **MANUAL LIVE** | Live send requires authenticated WhatsApp Web session |
| 17 | Manual & API multipart attachment sending | **PASS (mocked WA)** | `test_full_unlocked_api_keys_multipart_inbox_webhooks_and_lock` (PDF `200`, duplicate prevented) |
| 18 | API key validation & regeneration | **PASS** | Old key returns `401` immediately after regeneration |
| 19 | Inbox & history | **PASS (DB/API)** / **MANUAL LIVE** | Real outgoing record saved in Inbox; live incoming polling requires active WhatsApp session |
| 20 | Clean shutdown & vault lock | **PASS** | `v.lock(save=True)` removes temp runtime dir; `/api/admin/auth/lock` clears memory sessions & returns `423` on next call |

## 4. Honest Security & Operational Limitations

- Python immutable `str`/`bytes` objects may briefly remain in process memory before garbage collection; the master key itself is stored in a mutable `bytearray` and zeroed on lock/shutdown.
- SQLite and Chromium require working files on disk while running. A restricted temporary directory (`nd_vaultrun_*`) is used and cleaned on clean exit (plus dead-PID cleanup on next launch), but unexpected power loss or SSD wear-leveling prevents guaranteeing physical erasure.
- Live WhatsApp QR scan, pairing code, real text/attachment sending, and GitHub Actions run status (`gh` plugin not authenticated locally) require manual verification.
