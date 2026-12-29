# ND WhatsApp Gateway — Naidu Digital (V29 / v2.9.0 Source-Only)

Independent local & cloud-ready WhatsApp integration gateway with **restored Access-Code startup**, **zero GitHub login popups/redirects**, API key management (generate, revoke, edit, **regenerate**, live connection test), **multipart/form-data** attachment uploads, real **Inbox & Conversations**, **HMAC-SHA256 signed Webhooks & Events**, bulk Excel sending (with dual numbers), PDF invoice generation, OTP send/verify, and real QR-based WhatsApp Web session management.

> **Important Notes:**
> - **V28 Windows EXE is untouched:** This V29 release is strictly a **source-code update**. The working `exe/NDWhatsAppGateway_v28.exe` remains completely separate and unmodified.
> - **No GitHub Login Required:** GitHub is used only for source-code hosting. Normal app usage uses **Access-Code authentication + trusted-device persistence**.
> - **No Meta Cloud API required.** Real WhatsApp QR authentication uses **Playwright + local Chrome/Edge/Chromium** to automate `web.whatsapp.com` for authorized testing only.
> - **Honest States:** No fake QR codes, no fake sample inbox conversations, no fake delivery statuses.

## Repository Structure

```text
nd-whatsapp-gateway/
├── app.py                   # Main server entry point (wires Inbox & Webhook callbacks)
├── config.py                # Authoritative version (VERSION = 2.9.0) & env config
├── database.py              # SQLite WAL persistence (access_codes, inbox_messages, webhooks, api_keys)
├── device_auth.py           # DPAPI (Windows) / HMAC protected local trusted-device store
├── doc_utils.py             # Excel/CSV bulk parser & Invoice PDF generator
├── file_validation.py       # Extension, MIME, size (16MB), and magic-byte checks
├── security.py              # PBKDF2 passwords, SHA-256 API keys, HMAC webhooks, redaction, request IDs
├── server.py                # Multi-threaded HTTP server & REST API v1/admin router
├── whatsapp_service.py      # Dedicated-thread Playwright manager (no aggressive auto-reload)
├── requirements.txt         # Python dependencies
├── VERSION                  # Single authoritative version (2.9.0)
├── CHANGELOG.md             # Release history
├── TEST_REPORT.md           # V29 test report & manual verification matrix
├── .env.example             # Environment variable placeholders (never commit secrets)
├── .github/workflows/ci.yml # Automated CI test workflow
├── static/                  # Responsive Navy, Cream & Gold SPA (no GitHub login UI)
│   ├── index.html
│   ├── styles.css
│   └── app.js
└── tests/
    └── test_v29.py          # Automated V29 test suite
```

## Running from Source

```powershell
pip install -r requirements.txt
python app.py
```

Open **http://localhost:8787** in your browser.
- On a fresh database (and when `ND_UNLOCK_CODE_HASH` is not set), the app displays **First-Run Access-Code Setup**. Create an owner access code (6+ chars).
- On subsequent visits from the same trusted device, the session restores automatically without repeatedly asking for your code.
- Use **Lock / Reauthorize** in the sidebar footer to revoke the trusted device and require the access code again.

## Running Automated Tests

```powershell
python -m unittest discover -s tests -p "test_*.py" -v
```

## REST API v1 Reference

Authenticate every request from your **secure backend** using either:
- `Authorization: Bearer ndwhatsapp_...`
- `X-API-Key: ndwhatsapp_...`

Every `/api/v1/*` response includes `request_id` (body) and headers `X-Request-ID` and `X-RateLimit-Remaining`.  
Optional deduplication header on send endpoints: `Idempotency-Key: <unique-id>`.

| Method | Endpoint | Purpose |
|---|---|---|
| `GET` | `/api/health` | Service health & version (`2.9.0`) |
| `POST` | `/api/v1/messages/send` | Send real text message via connected WhatsApp Web session |
| `POST` | `/api/v1/documents/send` | Send validated image/PDF/document via **multipart/form-data**, Base64 JSON, or generated Invoice PDF |
| `POST` | `/api/v1/otp/send` | Generate hashed OTP and deliver via WhatsApp |
| `POST` | `/api/v1/otp/verify` | Verify OTP code (constant-time, expiry, attempt limit) |
| `POST` | `/api/v1/webhooks/inbound` | Receive HMAC-SHA256 signed inbound events (`X-ND-Signature-256`) with duplicate-event protection |
| `GET` | `/api/v1/account/status` | Real WhatsApp connection/session status & app metadata |
| `GET` | `/api/v1/usage` | Request counts, message/OTP totals, quota & rate limit |

### Multipart Upload Example (`cURL`)

```bash
curl -X POST "http://localhost:8787/api/v1/documents/send" \
  -H "X-API-Key: ndwhatsapp_YOUR_KEY" \
  -H "Idempotency-Key: inv-1001" \
  -F "to=+919876543210" \
  -F "caption=Invoice attached" \
  -F "file=@invoice.pdf"
```

## Webhooks & Events

Supported outbound events (signed with HMAC-SHA256 in header `X-ND-Signature-256`):
- `message.incoming`
- `message.status`
- `connection.status`
- `automation.event`

Headers sent: `X-ND-Event`, `X-ND-Event-Id`, `X-ND-Signature-256`.

## Environment Configuration

Copy `.env.example` to `.env`. Never commit `.env`, API keys, access codes, `wa_session/`, or `*.db` files.

- `ND_UNLOCK_CODE_HASH`: Optional SHA-256 hex digest of your startup access code (no hardcoded default).
- `ND_WEBHOOK_SECRET`: Optional HMAC-SHA256 secret for inbound/outbound webhook verification.
- `ND_WEBHOOK_TIMEOUT_SECONDS`: Outbound webhook timeout (default `8`).
- `ND_SESSION_TTL_HOURS`: Admin session lifetime (default `720` = 30 days).
