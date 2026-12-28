# ND Gateway API Tester (V26)

Standalone Windows API testing client for **ND WhatsApp Gateway**.

## Run from Python
```powershell
python api_tester.py
```

## Features
- Base URL & masked API key configuration (never logged or exported)
- Save / load local configuration (`tester_config.json`)
- Separate API connection (`/api/health`) and API authentication (`/api/v1/account/status`) checks
- Test Text, PDF, Image (`PNG`/`JPG`/`JPEG`), and Document (`DOCX`/`XLSX`/`CSV`/`TXT`) endpoints
- Request details & formatted JSON response viewer
- Clear distinction between `WHATSAPP_SEND_CONFIRMED`, `WHATSAPP_SEND_UNCERTAIN` (`sent_unconfirmed`), and `FAILED`
- Timestamped logs & redacted test report export
