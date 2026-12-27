# Changelog

## V26 (2.0.6) — 2026-12-27

### Bug Fixes
- **Attachment Delivery Verification (`whatsapp_service.py`)**: Eliminated false-positive `sent` status when the media preview overlay closes without an outgoing message bubble appearing in the chat. Now returns truthful `sent_unconfirmed` (HTTP 202) if preview closes without bubble confirmation.
- **Duplicate Send Prevention (`whatsapp_service.py`, `database.py`, `server.py`)**: Removed rapid multi-click + unconditional `Enter` press in retry loop. Added `Idempotency-Key` header/field support and SQLite `idempotency_key` deduplication for `/api/v1/messages/send`, `/api/v1/documents/send`, `/api/admin/documents/send`, and `/api/admin/invoices/send`.
- **Image vs Document Attachment Routing (`file_validation.py`, `whatsapp_service.py`)**: Images (`PNG`, `JPG`, `JPEG`) are now routed through WhatsApp's Photos/Media input/chooser so they send as normal WhatsApp photos rather than documents; `PDF`, `DOCX`, `XLSX`, `CSV`, `TXT` use the Document flow.
- **File Validation & Cleanup (`file_validation.py`, `server.py`)**: Added extension whitelist, magic-byte content verification, MIME type checking, 16 MB size validation, and strict Base64 decoding. Unknown extensions are rejected instead of silently renamed to `.pdf`.
- **Persistent Device & GitHub Auth (`device_auth.py`, `database.py`, `server.py`)**: Added `trusted_devices` table, DPAPI/HMAC-protected local `.device_auth.dat`, automatic session restoration across restarts, and `POST /api/admin/auth/revoke-device`.
- **Dashboard & API Status Accuracy (`static/app.js`, `server.py`)**: Dashboard and API now surface `sent`, `sent_unconfirmed`, and `failed` with structured `states`, `message_id`, `filename`, and `error_code`.

### Additions
- Standalone `ND_Gateway_API_Tester/` desktop tool.
- Automated test suite in `tests/test_v26.py`.
- `V26_TEST_REPORT.md` and `VERSION` file.
