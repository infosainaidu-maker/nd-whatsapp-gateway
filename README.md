# ND WhatsApp Gateway — Naidu Digital

Web-based WhatsApp integration gateway with independent API key management, multi-application support, OTP send/verify, message history, live API documentation/tester, and a real QR-based WhatsApp Web session manager.

> **Important Prototype Notice:**
> - **No Meta Cloud API credentials** are required to access the dashboard, manage applications, or issue API keys.
> - Real WhatsApp QR authentication uses **Playwright + local Google Chrome / Microsoft Edge** to automate `web.whatsapp.com` for authorized testing only.
> - Unofficial WhatsApp Web sessions may expire or disconnect, and high-volume automated messaging can violate WhatsApp Terms of Service.
> - **No fake QR codes, no fake connections, no fake message delivery, and no hardcoded success responses.**

## Folder Structure

```
ND whatsapp CRM/
├── source/              # Complete backend + frontend source code
│   ├── app.py           # Main server entry point
│   ├── config.py        # Runtime paths & env config
│   ├── database.py      # SQLite WAL persistence layer
│   ├── security.py      # PBKDF2 passwords, SHA-256 API keys & OTP hashing
│   ├── whatsapp_service.py # Real Playwright WhatsApp Web QR manager
│   ├── server.py        # Multi-threaded HTTP server & REST API v1/admin router
│   ├── build_exe.py     # PyInstaller build script targeting ../exe/
│   ├── requirements.txt
│   ├── .env.example
│   └── static/          # Premium Navy Blue, Cream & Gold responsive SPA
│       ├── index.html
│       ├── styles.css
│       └── app.js
└── exe/                 # Standalone Windows executable
    ├── NDWhatsAppGateway.exe
    └── README_RUN.txt
```

## Running from Source

```powershell
cd "c:\Users\Sai Purna\Downloads\ND whatsapp CRM\source"
python app.py
```

Open **http://localhost:8787** in your browser. On first launch, create your secure administrator account (no hardcoded password exists).

## REST API v1 Reference

Authenticate every request from your **secure backend** using either:
- `Authorization: Bearer ND_LIVE_...`
- `X-API-Key: ND_LIVE_...`

| Method | Endpoint | Purpose |
|---|---|---|
| `POST` | `/api/v1/messages/send` | Send real text message via connected WhatsApp Web session |
| `POST` | `/api/v1/otp/send` | Generate hashed OTP and deliver via WhatsApp |
| `POST` | `/api/v1/otp/verify` | Verify OTP code (constant-time, expiry, attempt limit) |
| `GET` | `/api/v1/account/status` | Real WhatsApp connection/session status & app metadata |
| `GET` | `/api/v1/usage` | Request counts, message/OTP totals, quota & rate limit |

## External Application `.env`

```env
ND_WHATSAPP_ENABLED=true
ND_WHATSAPP_API_BASE_URL=https://YOUR-DOMAIN.com/api/v1
ND_WHATSAPP_API_KEY=PASTE_YOUR_GENERATED_KEY
```

## Rebuilding the Windows Executable

```powershell
cd "c:\Users\Sai Purna\Downloads\ND whatsapp CRM\source"
python build_exe.py
```
