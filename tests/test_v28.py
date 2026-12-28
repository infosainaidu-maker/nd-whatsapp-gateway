"""Automated V28 comprehensive test suite for ND WhatsApp Gateway."""

from __future__ import annotations

import base64
import json
import os
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from pathlib import Path

SOURCE_DIR = Path(__file__).resolve().parent.parent
if str(SOURCE_DIR) not in sys.path:
    sys.path.insert(0, str(SOURCE_DIR))

import config  # noqa: E402
from database import Database  # noqa: E402
from device_auth import clear_local_device_token, load_local_device_token, save_local_device_token  # noqa: E402
from doc_utils import generate_bulk_template_xlsx, generate_invoice_pdf, parse_bulk_file  # noqa: E402
from file_validation import decode_base64_payload, validate_attachment  # noqa: E402
from security import generate_api_key, hash_token  # noqa: E402
from server import GatewayContext, create_server  # noqa: E402
from whatsapp_service import WhatsAppWebService  # noqa: E402
from ND_Gateway_API_Tester.api_tester import classify_delivery_stage  # noqa: E402


class _MockWhatsAppService:
    """Mocked WhatsAppWebService for deterministic backend/API tests."""

    def __init__(self) -> None:
        self.connected = True
        self.next_doc_result: dict = {
            "ok": True,
            "status": "sent",
            "sent_at": "2026-12-28T10:00:00Z",
            "states": {
                "file_selected": True,
                "file_attached": True,
                "preview_loaded": True,
                "send_attempted": True,
                "message_in_chat": True,
                "delivery_confirmed": True,
            },
        }
        self.next_msg_result: dict = {"ok": True, "status": "sent", "sent_at": "2026-12-28T10:00:00Z"}
        self.doc_calls: list[dict] = []
        self.msg_calls: list[dict] = []

    def get_status(self, include_qr: bool = True) -> dict:
        return {
            "connection_status": "connected" if self.connected else "disconnected",
            "session_status": "active" if self.connected else "inactive",
            "reconnection_status": "connected" if self.connected else "idle",
            "connected": self.connected,
            "connected_at": "2026-12-28T09:00:00Z" if self.connected else None,
            "browser_channel": "chrome",
            "last_error": None,
            "unofficial_notice": "Mocked test service",
            "events": [],
        }

    def connect(self, force_new: bool = False, wait: bool = False) -> dict:
        return {
            **self.get_status(include_qr=True),
            "connection_status": "connected" if self.connected else "starting",
        }

    def is_connected(self) -> bool:
        return self.connected

    def heal_session(self) -> dict:
        return self.get_status(include_qr=True)

    def check_training_mode_status(self) -> dict:
        return {"ok": True, "training_mode": False}

    def send_message(self, recipient_digits: str, message: str) -> dict:
        self.msg_calls.append({"recipient": recipient_digits, "message": message})
        return dict(self.next_msg_result)

    def send_document(
        self,
        recipient_digits: str,
        file_path: str,
        caption: str = "",
        filename: str = "document.pdf",
        media_kind: str = "document",
    ) -> dict:
        assert os.path.isfile(file_path), f"Temp file missing: {file_path}"
        assert os.path.getsize(file_path) > 0, f"Temp file empty: {file_path}"
        self.doc_calls.append({
            "recipient": recipient_digits,
            "file_path": file_path,
            "caption": caption,
            "filename": filename,
            "media_kind": media_kind,
        })
        return dict(self.next_doc_result)

    def shutdown(self) -> None:
        pass


class TestVersionAndAssets(unittest.TestCase):
    def test_version_consistency(self) -> None:
        ver_file = (SOURCE_DIR / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(ver_file, "2.8.0")
        self.assertEqual(config.APP_VERSION, "2.8.0")

    def test_required_frontend_files_present(self) -> None:
        for rel in ("static/index.html", "static/styles.css", "static/app.js", "requirements.txt", ".gitignore", ".env.example"):
            p = SOURCE_DIR / rel
            self.assertTrue(p.is_file(), f"Missing required file: {rel}")
            self.assertGreater(p.stat().st_size, 10, f"Empty file: {rel}")

    def test_no_hardcoded_default_unlock_hash(self) -> None:
        cfg_text = (SOURCE_DIR / "config.py").read_text(encoding="utf-8")
        self.assertNotIn("_DEFAULT_UNLOCK_HASH", cfg_text)


class TestWhatsAppServiceSafety(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.wa = WhatsAppWebService(session_dir=self.tmp_dir.name)

    def tearDown(self) -> None:
        self.wa.shutdown()
        self.tmp_dir.cleanup()

    def test_initial_status_is_honestly_disconnected(self) -> None:
        st = self.wa.get_status(include_qr=True)
        self.assertEqual(st["connection_status"], "disconnected")
        self.assertFalse(st["connected"])
        self.assertIsNone(st["qr_data_url"])
        self.assertIsNone(st["pairing_code"])

    def test_pairing_fails_honestly_when_disconnected(self) -> None:
        res = self.wa.request_pairing_code("+919876543210")
        self.assertFalse(res["ok"])
        self.assertEqual(res["pairing_code"], "")
        self.assertEqual(res["error"], "no_active_session")

    def test_pairing_rejects_invalid_phone(self) -> None:
        res = self.wa.request_pairing_code("123")
        self.assertFalse(res["ok"])
        self.assertEqual(res["error"], "invalid_phone")

    def test_send_message_and_doc_fail_when_disconnected(self) -> None:
        m = self.wa.send_message("919876543210", "hello")
        self.assertFalse(m["ok"])
        self.assertEqual(m["error_code"], "whatsapp_not_connected")

        d = self.wa.send_document("919876543210", str(Path(self.tmp_dir.name) / "missing.pdf"))
        self.assertFalse(d["ok"])
        self.assertEqual(d["error_code"], "whatsapp_not_connected")

    def test_no_historical_bubble_false_positive_in_source(self) -> None:
        src = (SOURCE_DIR / "whatsapp_service.py").read_text(encoding="utf-8")
        self.assertNotIn("btn.bbox()", src)
        self.assertNotIn("wa_headless_browser", src)
        self.assertIn("expect_file_chooser", src)
        self.assertIn("def shutdown(", src)
        self.assertIn("launch_persistent_context", src)
        self.assertIn('"browser_ready"', src)
        self.assertIn('"loading_whatsapp"', src)
        self.assertIn("qr_ever_shown", src)
        self.assertIn("90.0", src)

    def test_async_connect_http_202(self) -> None:
        import time as _time
        tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        wa = WhatsAppWebService(session_dir=tmp.name)
        try:
            t0 = _time.monotonic()
            # Directly verify connect(wait=False) returns immediately without blocking on browser launch
            st = wa.connect(wait=False)
            elapsed = _time.monotonic() - t0
            self.assertLess(elapsed, 2.0, f"connect() blocked for {elapsed:.2f}s!")
            self.assertIn(st["connection_status"], ("starting", "browser_ready", "loading_whatsapp", "error"))
        finally:
            wa.shutdown()
            tmp.cleanup()


class TestFileValidation(unittest.TestCase):
    def test_valid_formats_and_media_kind(self) -> None:
        samples = [
            ("inv.pdf", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n", "application/pdf", "document"),
            ("pic.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "image/png", "image"),
            ("photo.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF", "image/jpeg", "image"),
            ("doc.docx", b"PK\x03\x04dummy_docx", None, "document"),
            ("legacy.doc", b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1dummy_doc", "application/msword", "document"),
            ("My Invoice (2026) #1.pdf", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n", "application/pdf", "document"),
            ("sheet.xlsx", b"PK\x03\x04dummy_xlsx", None, "document"),
            ("data.csv", b"name,phone\nA,919999999999\n", "text/csv", "document"),
            ("note.txt", b"Hello WhatsApp", "text/plain", "document"),
        ]
        for name, data, mime, expected_kind in samples:
            val, err_code, err_msg = validate_attachment(name, data, declared_mime=mime)
            self.assertIsNone(err_code, f"{name} failed: {err_msg}")
            assert val is not None
            self.assertEqual(val.media_kind, expected_kind)
            self.assertTrue(val.filename.endswith(Path(name).suffix.lower()))

    def test_v28_2026_whatsapp_preview_selectors_present(self) -> None:
        src = (SOURCE_DIR / "whatsapp_service.py").read_text(encoding="utf-8")
        self.assertIn("wds-ic-send-filled", src)
        self.assertIn("send-filled", src)
        self.assertIn("detect_preview_overlay", src)
        self.assertIn("green_fab", src)
        self.assertIn('button[aria-label*="Crop" i]', src)

    def test_rejects_unsupported_extension_without_renaming(self) -> None:
        val, err_code, _ = validate_attachment("malware.exe", b"MZ\x90\x00")
        self.assertIsNone(val)
        self.assertEqual(err_code, "unsupported_extension")

    def test_rejects_invalid_magic_bytes(self) -> None:
        val, err_code, _ = validate_attachment("fake.pdf", b"NOT_A_PDF")
        self.assertIsNone(val)
        self.assertEqual(err_code, "invalid_file_content")

    def test_rejects_mime_mismatch(self) -> None:
        val, err_code, _ = validate_attachment("test.pdf", b"%PDF-1.4\n", declared_mime="image/png")
        self.assertIsNone(val)
        self.assertEqual(err_code, "invalid_mime_type")

    def test_rejects_oversized_and_empty(self) -> None:
        val, err_code, _ = validate_attachment("empty.txt", b"")
        self.assertIsNone(val)
        self.assertEqual(err_code, "empty_file")

        val2, err_code2, _ = validate_attachment("big.txt", b"a" * 1024, max_bytes=512)
        self.assertIsNone(val2)
        self.assertEqual(err_code2, "file_too_large")

    def test_decode_base64_invalid(self) -> None:
        raw, _, err = decode_base64_payload("!!!not_valid_base64!!!")
        self.assertIsNone(raw)
        self.assertIsNotNone(err)

    def test_bulk_template_and_dual_numbers(self) -> None:
        xlsx = generate_bulk_template_xlsx()
        parsed = parse_bulk_file("template.xlsx", xlsx)
        self.assertGreaterEqual(parsed["total_rows"], 3)
        self.assertGreaterEqual(parsed["dual_rows"], 1)
        self.assertGreaterEqual(parsed["valid_recipients"], 4)

    def test_invoice_pdf_generation(self) -> None:
        pdf_bytes, fname = generate_invoice_pdf(
            {"business_name": "Naidu Digital", "category": "shop"},
            {"invoice_number": "INV-28", "items": [{"name": "Test Item", "qty": 2, "price": 100}]},
        )
        self.assertTrue(pdf_bytes.startswith(b"%PDF-"))
        self.assertTrue(fname.endswith(".pdf"))


class TestGatewayAPIAndSecurity(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.orig_runtime = config.RUNTIME_DIR
        self.orig_unlock_enabled = None
        import server as srv_mod
        self.srv_mod = srv_mod
        self.orig_unlock_enabled = srv_mod.DEVICE_UNLOCK_ENABLED
        srv_mod.DEVICE_UNLOCK_ENABLED = True
        config.RUNTIME_DIR = Path(self.tmp_dir.name)
        srv_mod.RUNTIME_DIR = Path(self.tmp_dir.name)

        self.db = Database(Path(self.tmp_dir.name) / "test.db")
        self.wa = _MockWhatsAppService()
        self.ctx = GatewayContext(db=self.db, wa=self.wa)
        self.server = create_server("127.0.0.1", 0, self.ctx)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

        app = self.db.create_application("TestApp")
        self.app_id = app["id"]
        self.full_key, key_hash, key_prefix, last4 = generate_api_key()
        self.key_rec = self.db.create_api_key(app["id"], "TestKey", key_prefix, last4, key_hash)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.db._conn.close()
        clear_local_device_token(Path(self.tmp_dir.name))
        config.RUNTIME_DIR = self.orig_runtime
        self.srv_mod.RUNTIME_DIR = self.orig_runtime
        self.srv_mod.DEVICE_UNLOCK_ENABLED = self.orig_unlock_enabled
        self.tmp_dir.cleanup()

    def _req(self, method: str, path: str, body: dict | None = None, headers: dict | None = None) -> tuple[int, dict, dict]:
        url = f"http://127.0.0.1:{self.port}{path}"
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req = urllib.request.Request(url, data=data, method=method)
        req.add_header("Content-Type", "application/json")
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, (json.loads(raw) if raw.startswith("{") else {"raw": raw}), dict(resp.headers)
        except urllib.error.HTTPError as e:
            raw = e.read().decode("utf-8")
            return e.code, (json.loads(raw) if raw.startswith("{") else {"raw": raw}), dict(e.headers)

    def test_health_version_v28(self) -> None:
        code, data, _ = self._req("GET", "/api/health")
        self.assertEqual(code, 200)
        self.assertEqual(data["version"], "2.8.0")
        self.assertIn(data["mode"], ("local", "cloud"))
        self.assertFalse(data["github_required"])

    def test_source_without_github_credentials_logs_in_locally(self) -> None:
        orig_gh = self.srv_mod.GITHUB_OAUTH_ENABLED
        orig_gh_req = self.srv_mod.GITHUB_LOGIN_REQUIRED
        orig_unlock = self.srv_mod.DEVICE_UNLOCK_ENABLED
        try:
            self.srv_mod.GITHUB_OAUTH_ENABLED = True
            self.srv_mod.GITHUB_LOGIN_REQUIRED = False
            self.srv_mod.DEVICE_UNLOCK_ENABLED = False
            code, state, _ = self._req("GET", "/api/admin/auth/state")
            self.assertEqual(code, 200)
            self.assertTrue(state["authenticated"])
            self.assertFalse(state["github_only"])
            self.assertFalse(state["github_required"])
        finally:
            self.srv_mod.GITHUB_OAUTH_ENABLED = orig_gh
            self.srv_mod.GITHUB_LOGIN_REQUIRED = orig_gh_req
            self.srv_mod.DEVICE_UNLOCK_ENABLED = orig_unlock

    def test_static_frontend_served(self) -> None:
        for path in ("/", "/styles.css", "/app.js"):
            url = f"http://127.0.0.1:{self.port}{path}"
            with urllib.request.urlopen(url, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                self.assertGreater(len(resp.read()), 100)

    def test_api_auth_and_validation_errors(self) -> None:
        code, _, _ = self._req("POST", "/api/v1/messages/send", {"to": "+916300805905", "message": "hi"})
        self.assertEqual(code, 401)

        code, _, _ = self._req("POST", "/api/v1/messages/send", {"to": "+916300805905", "message": "hi"}, {"X-API-Key": "bad"})
        self.assertEqual(code, 401)

        code, data, _ = self._req("POST", "/api/v1/documents/send", {"to": "123", "filename": "a.pdf", "file_base64": "JVBERi0="}, {"X-API-Key": self.full_key})
        self.assertEqual(code, 400)
        self.assertEqual(data["error"], "invalid_phone")

        code, data, _ = self._req("POST", "/api/v1/documents/send", {"to": "+916300805905", "filename": "a.exe", "file_base64": base64.b64encode(b"MZ").decode()}, {"X-API-Key": self.full_key})
        self.assertEqual(code, 400)
        self.assertEqual(data["error"], "unsupported_extension")

    def test_unauthenticated_revoke_device_blocked(self) -> None:
        """Critical V28 security fix: unauthenticated callers MUST NOT wipe devices/sessions."""
        code, _, _ = self._req("POST", "/api/admin/auth/revoke-device", {})
        self.assertEqual(code, 401)

    def test_image_vs_document_routing_and_idempotency(self) -> None:
        png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").decode()
        hdr = {"X-API-Key": self.full_key, "Idempotency-Key": "idem-img-1"}
        code, data, _ = self._req("POST", "/api/v1/documents/send", {"to": "+916300805905", "filename": "photo.png", "file_base64": png_b64, "caption": "test"}, hdr)
        self.assertEqual(code, 200)
        self.assertEqual(data["status"], "sent")
        self.assertEqual(data["media_type"], "image")
        self.assertEqual(self.wa.doc_calls[-1]["media_kind"], "image")

        code2, data2, _ = self._req("POST", "/api/v1/documents/send", {"to": "+916300805905", "filename": "photo.png", "file_base64": png_b64, "caption": "test"}, hdr)
        self.assertEqual(code2, 200)
        self.assertTrue(data2.get("duplicate_prevented"))
        self.assertEqual(len(self.wa.doc_calls), 1)

    def test_sent_unconfirmed_not_reported_as_sent(self) -> None:
        self.wa.next_doc_result = {
            "ok": False,
            "uncertain": True,
            "status": "sent_unconfirmed",
            "error_code": "sent_unconfirmed",
            "error": "Preview closed without chat bubble confirmation.",
            "states": {"file_selected": True, "file_attached": True, "preview_loaded": True, "send_attempted": True, "message_in_chat": False, "delivery_confirmed": False},
        }
        pdf_b64 = base64.b64encode(b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n").decode()
        code, data, _ = self._req("POST", "/api/v1/documents/send", {"to": "+916300805905", "filename": "inv.pdf", "file_base64": pdf_b64}, {"X-API-Key": self.full_key})
        self.assertEqual(code, 202)
        self.assertFalse(data["ok"])
        self.assertEqual(data["status"], "sent_unconfirmed")

    def test_device_persistence_and_revocation(self) -> None:
        self.db.create_admin("naidudigital", "Owner", "hash")
        save_local_device_token("dev-tok-123", github_login="naidudigital", runtime_dir=Path(self.tmp_dir.name))
        self.db.create_trusted_device(hash_token("dev-tok-123"), device_name="TestPC", github_login="naidudigital")

        code, state, hdrs = self._req("GET", "/api/admin/auth/state")
        self.assertEqual(code, 200)
        self.assertTrue(state["authenticated"])
        self.assertTrue(state.get("device_restored"))

        # Revoke using valid session cookie (should succeed)
        set_cookie = hdrs.get("Set-Cookie", "").split(";")[0]
        code, rev, _ = self._req("POST", "/api/admin/auth/revoke-device", {}, {"Cookie": set_cookie})
        self.assertEqual(code, 200)
        self.assertTrue(rev["device_revoked"])
        self.assertIsNone(load_local_device_token(Path(self.tmp_dir.name)))

        code, state2, _ = self._req("GET", "/api/admin/auth/state")
        self.assertEqual(code, 200)
        self.assertFalse(state2["authenticated"])
        self.assertTrue(state2["needs_device_unlock"])

    def test_admin_heal_returns_flat_status(self) -> None:
        self.db.create_admin("naidudigital", "Owner", "hash")
        save_local_device_token("dev-tok-heal", github_login="naidudigital", runtime_dir=Path(self.tmp_dir.name))
        self.db.create_trusted_device(hash_token("dev-tok-heal"), device_name="TestPC", github_login="naidudigital")
        _, _, hdrs = self._req("GET", "/api/admin/auth/state")
        set_cookie = hdrs.get("Set-Cookie", "").split(";")[0]
        code, res, _ = self._req("POST", "/api/admin/whatsapp/heal", {}, {"Cookie": set_cookie})
        self.assertEqual(code, 200)
        self.assertEqual(res["whatsapp"]["connection_status"], "connected")

    def test_http11_keepalive_drains_unread_post_body(self) -> None:
        """Regression: POST with '{}' body on routes that don't call _read_json must not corrupt next request."""
        import http.client
        self.db.create_admin("naidudigital", "Owner", "hash")
        save_local_device_token("dev-tok-ka", github_login="naidudigital", runtime_dir=Path(self.tmp_dir.name))
        self.db.create_trusted_device(hash_token("dev-tok-ka"), device_name="TestPC", github_login="naidudigital")
        _, _, hdrs = self._req("GET", "/api/admin/auth/state")
        set_cookie = hdrs.get("Set-Cookie", "").split(";")[0]
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("POST", "/api/admin/whatsapp/connect", body="{}", headers={"Content-Type": "application/json", "Cookie": set_cookie})
            r1 = conn.getresponse()
            r1.read()
            self.assertIn(r1.status, (200, 202))
            conn.request("GET", "/api/health")
            r2 = conn.getresponse()
            body2 = json.loads(r2.read().decode("utf-8"))
            self.assertEqual(r2.status, 200)
            self.assertTrue(body2["ok"])
        finally:
            conn.close()


class TestAPITesterClassifier(unittest.TestCase):
    def test_stage_classification(self) -> None:
        self.assertEqual(classify_delivery_stage(200, {"ok": True, "status": "sent"})[0], "WHATSAPP_SEND_CONFIRMED")
        self.assertEqual(classify_delivery_stage(202, {"ok": False, "status": "sent_unconfirmed"})[0], "WHATSAPP_SEND_UNCERTAIN")
        self.assertEqual(classify_delivery_stage(401, {"ok": False, "error": "invalid_api_key"})[0], "AUTH_FAILED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
