# ND WhatsApp Gateway CRM — V28 Build Report

- **Application Version:** `2.8.0` (V28)
- **Authoritative Version Source:** `VERSION`
- **Build Date:** 2026-12-28
- **Platform:** Windows 10 (10.0.19045-SP0)
- **Python Version:** 3.12.5
- **PyInstaller Version:** 6.22.3
- **Build Script:** `build_exe_v28.py`
- **Build Command:** `python build_exe_v28.py`
- **Output EXE:** `C:\Users\Sai Purna\Downloads\ND whatsapp CRM\exe\NDWhatsAppGateway_v28.exe`
- **Output Size:** 72.72 MB
- **Exit Code:** `0`

## Bundled Components
- `app.py`, `config.py`, `database.py`, `device_auth.py`, `doc_utils.py`, `file_validation.py`, `security.py`, `server.py`, `whatsapp_service.py`
- `static/` (`index.html`, `styles.css`, `app.js`)
- `VERSION` (`2.8.0`)
- Hidden imports: `playwright`, `playwright.sync_api`, `dotenv`, `openpyxl`, `PIL`, `PIL.Image`, `PIL.ImageDraw`, `PIL.ImageFont`, `device_auth`, `doc_utils`, `file_validation`, `security`

## Browser Engine Verification
Detected via `detect_available_browser()`:
- Playwright installed: **Yes**
- Google Chrome: `C:\Program Files\Google\Chrome\Application\chrome.exe`
- Microsoft Edge: `C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe`
- Engine ready: **True**

## Known Limitations
1. Real WhatsApp Web automation uses Playwright with local Chrome/Edge on the host machine (unofficial automation for authorized testing only).
2. Live QR scan, phone-number pairing, and real message/attachment delivery require manual linking with a real WhatsApp mobile account.
3. GitHub OAuth requires configuring `ND_GITHUB_CLIENT_ID`, `ND_GITHUB_CLIENT_SECRET`, and `ND_ALLOWED_GITHUB_LOGIN` in `.env` (no credentials are hardcoded).
