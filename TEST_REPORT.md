# ND WhatsApp Gateway CRM — V32 Test Report (Source-Only)

**Version:** `3.2.0` (V32)  
**Date:** 2026-12-30  
**Environment:** Windows 10, Python 3.12.5, Playwright 1.66.1, `cryptography 51.0.1`, Node.js (`node --check`), Git  
**Scope:** Source-only update — `exe/NDWhatsAppGateway_v28.exe` was **NOT touched**.

## 1. Automated Verification Summary

| Check | Command | Result |
|---|---|---|
| Python Syntax | `python -m py_compile app.py config.py database.py device_auth.py doc_utils.py file_validation.py security.py server.py vault_manager.py whatsapp_service.py tests\test_v32.py` | **PASS** (`PY_COMPILE_OK`) |
| JavaScript Syntax | `node --check static\app.js` | **PASS** (`NODE_CHECK_OK`) |
| V32 Test Suite | `python -m unittest discover -s tests -p "test_*.py" -v` | **PASS** (`9/9` in `8.927s`) |
| Real Playwright Launch | `test_real_playwright_browser_launch_and_cleanup` | **PASS** (real Chromium/Chrome launched, loaded `data:text/html`, closed cleanly) |

## 2. Test Matrix

| Test | Result | Evidence |
|---|---|---|
| `test_version_and_playwright_docker_exact_alignment` | **PASS** | `VERSION == 3.2.0`, `requirements.txt` `playwright==1.66.1` == `Dockerfile` `v1.66.1-noble`, CI `docker-browser-check` present |
| `test_no_fake_ua_and_safe_auto_solver` | **PASS** | No hardcoded `Chrome/131.0.0.0`, no `AutomationControlled`, safe Auto-Solver skip, DNS/TCP probe & RAM check present |
| `test_legacy_auth_removed_and_frontend_guards` | **PASS** | No legacy HTML auth forms; `_cloudLoginInFlight`, toast dedup, `_activeModalTimer`, `network_unavailable`, `whatsapp_load_timeout` present |
| `test_binary_detection_and_security_helpers` | **PASS** | Empty `chromium-*` rejected; real binary matched; `device_auth` disabled; redaction, PDF validation, Invoice PDF ok |
| `test_cloud_session_immediately_durable_on_sudden_crash` | **PASS** | Two browsers signed in (`Secure; HttpOnly; SameSite=Lax; Max-Age=` behind `X-Forwarded-Proto: https`), sudden crash (`save=False`) right after sign-in → BOTH survived; Browser A logout + second crash (`save=False`) → A stayed revoked while B stayed active; all 10 diagnostic stages `A–J` present with zero secrets |
| `test_heal_does_not_reload_healthy_session` | **PASS** | `heal_session()` does NOT dispatch reload when `connected` or `authenticating` |
| `test_vault_wrong_secret_and_damaged_meta_never_overwrite` | **PASS** | Wrong secret fails closed without modifying `vault_meta.json`; no phrase or SHA-256(phrase) stored |
| `test_locked_api_v1_423_and_multipart_idempotency_and_webhooks` | **PASS** | `/api/v1/account/status` returns `423` when locked; multipart PDF `200`; duplicate prevented; signed inbound webhook `200` |
| `test_real_playwright_browser_launch_and_cleanup` | **PASS** | Genuine Chromium/Chrome persistent context launched, navigated, closed cleanly |

## 3. Not Verified Locally (Honest Disclosure)

- **Local Docker image build (`docker build`):** `docker` CLI is not installed on this Windows host. A full `docker-browser-check` job is configured in `.github/workflows/ci.yml` to build `Dockerfile` (`v1.66.1-noble`) and launch Chromium inside the container on GitHub Actions.
- **Live Render deployment, logs, and `/data` mount:** No Render API/dashboard access from this environment. Redeploy `main` on Render and verify `/api/diagnostics?probe=1`.
- **Live GitHub Actions run status:** Local `gh` plugin is not authenticated.
- **Live WhatsApp Web QR scan, pairing code, real text/attachment sending, and incoming polling:** Requires an authorized WhatsApp mobile account (`NOT VERIFIED`).

## 4. V28 EXE Protection

- `exe/NDWhatsAppGateway_v28.exe` — Size `76265790` bytes, SHA-256 `18A84693CF9BD3BFAC3DCBE06D6E4D59645BFF29C285068C37124BAA4D9183C7` (unchanged).
