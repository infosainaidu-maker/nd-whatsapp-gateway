"""Automated V26 test suite for ND WhatsApp Gateway (unit + HTTP API + auth + tester)."""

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
from file_validation import decode_base64_payload, validate_attachment  # noqa: E402
from security import generate_api_key, hash_token  # noqa: E402
from server import GatewayContext, create_server  # noqa: E402
from ND_Gateway_API_Tester.api_tester import classify_delivery_stage  # noqa: E402


class _MockWhatsAppService:
    """Mocked WhatsAppWebService for deterministic backend/API tests."""

    def __init__(self) -> None:
        self.connected = True
        self.next_doc_result: dict = {
            "ok": True,
            "status": "sent",
            "sent_at": "2026-12-27T03:00:00Z",
            "states": {
                "file_selected": True,
                "file_attached": True,
                "preview_loaded": True,
                "send_attempted": True,
                "message_in_chat": True,
                "delivery_confirmed": True,
            },
        }
        self.next_msg_result: dict = {"ok": True, "sent_at": "2026-12-27T03:00:00Z"}
        self.doc_calls: list[dict] = []
        self.msg_calls: list[dict] = []

    def get_status(self, include_qr: bool = True) -> dict:
        return {
            "connection_status": "connected" if self.connected else "disconnected",
            "session_status": "active" if self.connected else "inactive",
            "reconnection_status": "connected" if self.connected else "idle",
            "connected_at": "2026-12-27T02:00:00Z",
            "browser_channel": "chrome",
            "last_error": None,
            "unofficial_notice": "Mocked test service",
            "events": [],
        }

    def is_connected(self) -> bool:
        return self.connected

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
        # Verify temp file exists and is non-empty when WhatsApp service receives it
        assert os.path.isfile(file_path), f"Temp file missing: {file_path}"
        assert os.path.getsize(file_path) > 0, f"Temp file empty: {file_path}"
        self.doc_calls.append(
            {
                "recipient": recipient_digits,
                "file_path": file_path,
                "caption": caption,
                "filename": filename,
                "media_kind": media_kind,
            }
        )
        return dict(self.next_doc_result)

    def shutdown(self) -> None:
        pass


class TestFileValidation(unittest.TestCase):
    def test_valid_formats_and_media_kind(self) -> None:
        samples = [
            ("inv.pdf", b"%PDF-1.4\n1 0 obj\n<<>>\nendobj\n", "application/pdf", "document"),
            ("pic.png", b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR", "image/png", "image"),
            ("photo.jpg", b"\xff\xd8\xff\xe0\x00\x10JFIF", "image/jpeg", "image"),
            ("doc.docx", b"PK\x03\x04dummy_docx", None, "document"),
            ("sheet.xlsx", b"PK\x03\x04dummy_xlsx", None, "document"),
            ("data.csv", b"name,phone\nA,919999999999\n", "text/csv", "document"),
            ("note.txt", b"Hello WhatsApp", "text/plain", "document"),
        ]
        for name, data, mime, expected_kind in samples:
            val, err_code, err_msg = validate_attachment(name, data, declared_mime=mime)
            self.assertIsNone(err_code, f"{name} failed: {err_msg}")
            assert val is not None
            self.assertEqual(val.media_kind, expected_kind)
            self.assertEqual(val.filename, name)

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


class TestGatewayAPIAndAuth(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp_dir = tempfile.TemporaryDirectory()
        self.orig_runtime = config.RUNTIME_DIR
        import server as srv_mod
        self.srv_mod = srv_mod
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
        self.full_key, key_hash, key_prefix, last4 = generate_api_key()
        self.db.create_api_key(app["id"], "TestKey", key_prefix, last4, key_hash)

    def tearDown(self) -> None:
        self.server.shutdown()
        self.server.server_close()
        self.db._conn.close()
        clear_local_device_token(Path(self.tmp_dir.name))
        config.RUNTIME_DIR = self.orig_runtime
        self.srv_mod.RUNTIME_DIR = self.orig_runtime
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
                return resp.status, json.loads(resp.read().decode("utf-8")), dict(resp.headers)
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8")), dict(e.headers)

    def test_health_version_v26(self) -> None:
        code, data, _ = self._req("GET", "/api/health")
        self.assertEqual(code, 200)
        self.assertEqual(data["version"], "2.0.6")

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

    def test_image_vs_document_routing_and_idempotency(self) -> None:
        png_b64 = base64.b64encode(b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR").decode()
        hdr = {"X-API-Key": self.full_key, "Idempotency-Key": "idem-img-1"}
        code, data, _ = self._req("POST", "/api/v1/documents/send", {"to": "+916300805905", "filename": "photo.png", "file_base64": png_b64, "caption": "test"}, hdr)
        self.assertEqual(code, 200)
        self.assertEqual(data["status"], "sent")
        self.assertEqual(data["media_type"], "image")
        self.assertEqual(self.wa.doc_calls[-1]["media_kind"], "image")

        # Duplicate request with same Idempotency-Key must NOT call wa.send_document again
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
        # Unlock with default test code ("nd2026" or skip if hash differs: test DB/device_auth directly + state endpoint)
        self.db.create_admin("naidudigital", "Owner", "hash")
        save_local_device_token("dev-tok-123", github_login="naidudigital", runtime_dir=Path(self.tmp_dir.name))
        self.db.create_trusted_device(hash_token("dev-tok-123"), device_name="TestPC", github_login="naidudigital")

        code, state, _ = self._req("GET", "/api/admin/auth/state")
        self.assertEqual(code, 200)
        self.assertTrue(state["authenticated"])
        self.assertTrue(state.get("device_restored"))

        # Revoke device
        code, rev, _ = self._req("POST", "/api/admin/auth/revoke-device", {})
        self.assertEqual(code, 200)
        self.assertTrue(rev["device_revoked"])
        self.assertIsNone(load_local_device_token(Path(self.tmp_dir.name)))

        code, state2, _ = self._req("GET", "/api/admin/auth/state")
        self.assertEqual(code, 200)
        self.assertFalse(state2["authenticated"])
        self.assertTrue(state2["needs_device_unlock"])


class TestAPITesterClassifier(unittest.TestCase):
    def test_stage_classification(self) -> None:
        self.assertEqual(classify_delivery_stage(200, {"ok": True, "status": "sent"})[0], "WHATSAPP_SEND_CONFIRMED")
        self.assertEqual(classify_delivery_stage(202, {"ok": False, "status": "sent_unconfirmed"})[0], "WHATSAPP_SEND_UNCERTAIN")
        self.assertEqual(classify_delivery_stage(401, {"ok": False, "error": "invalid_api_key"})[0], "AUTH_FAILED")


if __name__ == "__main__":
    unittest.main(verbosity=2)
