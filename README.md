# ND WhatsApp Gateway — Naidu Digital (V30 / v3.0.0 Source-Only)

Independent local & cloud-ready WhatsApp integration gateway featuring **every-launch private-phrase unlock**, **AES-256-GCM + scrypt encrypted vault storage** inside a user-selected `ND WhatsApp Gateway` folder, **zero persistent trusted-device bypasses**, **zero GitHub login requirements**, safe **V29 → V30 migration**, API key management (generate, regenerate, revoke, server-side connection test), **multipart/form-data** attachment uploads, real **Inbox & Conversations**, **HMAC-SHA256 signed Webhooks & Events**, bulk Excel sending, PDF invoice generation, OTP send/verify, and real QR-based WhatsApp Web session management.

> **Important Scope & Security Notices:**
> - **V28 Windows EXE is untouched:** V30 is strictly a **source-code update**. The working `exe/NDWhatsAppGateway_v28.exe` remains completely separate and unmodified.
> - **Every-Launch Unlock (Zero Bypass):** There is no create-phrase web screen, no skip/guest button, no remember-me, no 10-year auth cookie, and no trusted-device token restoration. Every launch prompts for the private phrase in a native masked dialog and then opens the native folder picker.
> - **Phrase Never Stored:** The literal private phrase is never written to source code, SQLite, `.env`, JSON, browser storage, logs, or Git. It derives a 256-bit key in memory using `hashlib.scrypt` with a random 32-byte salt; vault verification uses an **AES-256-GCM encrypted verification record** (never a plaintext phrase or reusable hash).
> - **Temporary Working Runtime Limitation (Honest Disclosure):** SQLite and Chromium require normal filesystem paths while actively running. When unlocked, V30 decrypts working copies into a restricted OS temporary directory (`nd_vaultrun_*`, user-only ACL/chmod `0700` best-effort), re-encrypts them atomically on clean lock/shutdown, and removes leftover dead-PID temp directories on the next launch. However, unexpected power loss, hard crashes, Python immutable RAM copies, and SSD wear-leveling prevent guaranteeing physical erasure after an abnormal shutdown.
> - **No Meta Cloud API required.** Real WhatsApp Web QR authentication uses Playwright + Chrome/Edge/Chromium for authorized testing only.

## V30 Startup Flow (Local Windows Source Mode)

1. Run `python app.py` (do **not** run any EXE build script).
2. Stale temporary runtime directories from dead processes are cleaned up.
3. **Step 1 — Native Private Phrase Dialog:** Enter your private phrase in the single masked input (`Unlock`). Canceling exits immediately without starting any service.
4. **Step 2 — Native Folder Picker:** Select the parent folder. The app creates/opens `<parent>/ND WhatsApp Gateway`. Canceling exits cleanly without creating a folder.
5. **Step 3 — Decrypt or Initialize Encrypted Vault:**
   - Existing vault: decrypted and verified via `scrypt` + `AES-256-GCM`. Wrong phrase or corrupted vault shows a generic error and **never overwrites** existing files.
   - New folder: initializes `vault_meta.json` (non-secret KDF metadata + random salt + encrypted verifier record).
   - Non-secret `ui_prefs.json` stores only the last selected parent folder path — never the phrase or key.
6. **Step 4 — Safe V29 Migration (if legacy `source/data` exists and vault is new):** Backs up legacy DB (encrypted), imports DB + WhatsApp session, drops obsolete credential/trusted-device tables, verifies `PRAGMA integrity_check` and encrypted read-back, then removes legacy plaintext duplicates.
7. **Step 5 — Services Start:** Only after successful unlock do SQLite, WhatsApp Web worker, HTTP server, and dashboard start.
8. **Shutdown / Lock & Exit Vault:** Closes browser and SQLite, atomically re-encrypts DB + `wa_session` + artifacts, zeros the in-memory key `bytearray`, and removes the temporary working folder.

## Hosted / Cloud Mode

Set `ND_MODE=cloud`, `ND_DATA_DIR`, and `ND_VAULT_PASSPHRASE` strictly in server-side secret environment variables. Hosted mode never opens Windows dialogs/folder pickers and never receives the owner's local phrase.

## Encrypted Vault Layout (`<parent>/ND WhatsApp Gateway/`)

- `vault_meta.json` — Non-secret KDF metadata (`scrypt` params, random salt) + AES-256-GCM encrypted verification record.
- `vault.db.enc` — AES-256-GCM encrypted SQLite database.
- `wa_session.tar.enc` — AES-256-GCM encrypted WhatsApp Web browser profile.
- `artifacts.tar.enc` — AES-256-GCM encrypted attachments, logs, and training logs.
- `vault_backups/` — Encrypted database backup snapshots (`*.db.enc`).

## Repository Structure

```text
nd-whatsapp-gateway/
├── app.py                   # Mandatory V30 unlock -> folder picker -> vault -> services entry point
├── vault_manager.py         # scrypt + AES-256-GCM vault, atomic writes, migration & native dialogs
├── config.py                # Authoritative VERSION (3.0.0); no plaintext data dir created on import
├── database.py              # SQLite WAL layer (no admins/sessions/access_codes/trusted_devices tables)
├── device_auth.py           # Deprecated stub (trusted-device bypass permanently removed in V30)
├── doc_utils.py             # Excel/CSV bulk parser & Invoice PDF generator
├── file_validation.py       # Extension, MIME, size (16MB), and magic-byte checks
├── security.py              # API keys, OTP hashing, HMAC webhooks, redaction, request IDs
├── server.py                # REST API v1 + vault-locked admin router (ephemeral in-memory sessions)
├── whatsapp_service.py      # Dedicated-thread Playwright manager (no forced reload during scan)
├── requirements.txt         # Includes cryptography>=42.0.0
├── VERSION                  # Single authoritative version (3.0.0)
├── CHANGELOG.md             # Release history
├── TEST_REPORT.md           # V30 test report & manual verification matrix
├── .env.example             # Environment variable placeholders (never commit secrets)
├── .github/workflows/ci.yml # Automated CI syntax, security, and test workflow
├── static/                  # Navy, Cream & Gold SPA (no legacy login/setup forms)
└── tests/
    └── test_v30.py          # Automated V30 security, vault, migration, and API test suite
```

## Running Tests

```powershell
pip install -r requirements.txt
python -m unittest discover -s tests -p "test_*.py" -v
```

## REST API v1 Reference

Authenticate external requests via `Authorization: Bearer ndwhatsapp_...` or `X-API-Key: ndwhatsapp_...`.  
Note: REST API keys are separate from the private vault phrase.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Service health & version (`3.0.0`) |
| `POST` | `/api/v1/messages/send` | Send real text message via connected WhatsApp Web session |
| `POST` | `/api/v1/documents/send` | Send validated image/PDF/document (`multipart/form-data`, Base64 JSON, or Invoice PDF) |
| `POST` | `/api/v1/otp/send` | Generate hashed OTP and deliver via WhatsApp |
| `POST` | `/api/v1/otp/verify` | Verify OTP code (constant-time, expiry, attempt limit) |
| `POST` | `/api/v1/webhooks/inbound` | Receive HMAC-SHA256 signed inbound events with dedup |
| `GET` | `/api/v1/account/status` | Real WhatsApp connection/session status & app metadata |
| `GET` | `/api/v1/usage` | Request counts, message/OTP totals, quota & rate limit |
