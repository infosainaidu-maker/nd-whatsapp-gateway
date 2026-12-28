# ND WhatsApp Gateway — Naidu Digital (V28 / v2.8.0)

Web-based WhatsApp integration gateway with independent API key management, multi-application support, OTP send/verify, bulk Excel sending (with dual numbers), PDF invoice generation, attachment sending (images & documents), real QR & phone-number pairing authentication, and trusted-device session persistence.

> **Important Prototype Notice:**
> - **No Meta Cloud API credentials** are required to access the dashboard, manage applications, or issue API keys.
> - Real WhatsApp QR & pairing authentication uses **Playwright + local Google Chrome / Microsoft Edge** to automate `web.whatsapp.com` for authorized testing only.
> - Unofficial WhatsApp Web sessions may expire or disconnect, and high-volume automated messaging can violate WhatsApp Terms of Service.
> - **No fake QR codes, no fake pairing codes, no fake connections, and no fake delivery statuses.**

## Repository Structure

```text
nd-whatsapp-gateway/
├── app.py                   # Main server entry point
├── config.py                # Authoritative version (from VERSION) & env config
├── database.py              # SQLite WAL persistence layer + trusted devices
├── device_auth.py           # DPAPI (Windows) / HMAC protected local device store
├── doc_utils.py             # Excel/CSV bulk parser & Invoice PDF generator
├── file_validation.py       # Extension, MIME, size (16MB), and magic-byte checks
├── security.py              # PBKDF2 passwords, SHA-256 API keys & OTP hashing
├── server.py                # Multi-threaded HTTP server & REST API v1/admin router
├── whatsapp_service.py      # Dedicated-thread Playwright WhatsApp Web manager
├── build_exe_v28.py         # PyInstaller build script -> ../exe/NDWhatsAppGateway_v28.exe
├── requirements.txt         # Python dependencies
├── VERSION                  # Single authoritative version (2.8.0)
├── CHANGELOG.md             # Release history
├── .env.example             # Environment variable placeholders (never commit secrets)
├── .github/workflows/ci.yml # Automated CI test workflow
├── static/                  # Responsive Navy, Cream & Gold SPA
│   ├── index.html
│   ├── styles.css
│   └── app.js
└── tests/
    └── test_v28.py          # Automated unit, security, API, and safety test suite
```

## Running from Source

```powershell
pip install -r requirements.txt
python app.py
```

Open **http://localhost:8787** in your browser.

## Running Automated Tests

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

## REST API v1 Reference

Authenticate every request from your **secure backend** using either:
- `Authorization: Bearer ndwhatsapp_...`
- `X-API-Key: ndwhatsapp_...`

Optional deduplication header on send endpoints: `Idempotency-Key: <unique-id>`.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Service health & version (`2.8.0`) |
| `POST` | `/api/v1/messages/send` | Send real text message via connected WhatsApp Web session |
| `POST` | `/api/v1/documents/send` | Send validated image/PDF/document (Base64) or generated invoice PDF |
| `POST` | `/api/v1/otp/send` | Generate hashed OTP and deliver via WhatsApp |
| `POST` | `/api/v1/otp/verify` | Verify OTP code (constant-time, expiry, attempt limit) |
| `GET` | `/api/v1/account/status` | Real WhatsApp connection/session status & app metadata |
| `GET` | `/api/v1/usage` | Request counts, message/OTP totals, quota & rate limit |

## Environment Configuration

Copy `.env.example` to `.env`. Never commit `.env`, API keys, OAuth secrets, `wa_session/`, or `*.db` files.

Optional security settings:
- `ND_UNLOCK_CODE_HASH`: SHA-256 hex digest of your device unlock code (no default hardcoded).
- `ND_GITHUB_CLIENT_ID`, `ND_GITHUB_CLIENT_SECRET`, `ND_ALLOWED_GITHUB_LOGIN`: Owner-only GitHub OAuth 2.0.
- `ND_SESSION_TTL_HOURS`: Admin session lifetime (default `720` = 30 days; trusted devices persist across restarts).

## Building the V28 Windows Executable

```powershell
python build_exe_v28.py
```

Produces `../exe/NDWhatsAppGateway_v28.exe` bundling `static/`, `VERSION`, and all Python modules.
