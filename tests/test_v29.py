"""Comprehensive automated test suite for ND WhatsApp Gateway V29 (2.9.0, source-only)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import pathlib
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.cookiejar import CookieJar
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import config  # noqa: E402
import database  # noqa: E402
import device_auth  # noqa: E402
import doc_utils  # noqa: E402
import file_validation  # noqa: E402
import security  # noqa: E402
import server  # noqa: E402
import whatsapp_service  # noqa: E402


def _build_multipart(fields: dict[str, str], files: dict[str, tuple[str, str, bytes]]) -> tuple[bytes, str]:
    boundary = "----NDV29Boundary7MA4YWxkTrZu0gW"
    parts: list[bytes] = []
    for k, v in fields.items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{k}"\r\n\r\n'
            f"{v}\r\n".encode("utf-8")
        )
    for field_name, (filename, content_type, data) in files.items():
        parts.append(
            f"--{boundary}\r\n"
            f'Content-Disposition: form-data; name="{field_name}"; filename="{filename}"\r\n'
            f"Content-Type: {content_type}\r\n\r\n".encode("utf-8")
            + data
            + b"\r\n"
        )
    parts.append(f"--{boundary}--\r\n".encode("utf-8"))
    return b"".join(parts), f"multipart/form-data; boundary={boundary}"


def _http_json(
    url: str,
    method: str = "GET",
    body: dict | None = None,
    headers: dict[str, str] | None = None,
    opener=None,
) -> tuple[int, dict, dict[str, str]]:
    hdrs = {"Content-Type": "application/json"}
    if headers:
        hdrs.update(headers)
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    fn = opener.open if opener else urllib.request.urlopen
    try:
        with fn(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            return resp.status, (json.loads(raw) if raw else {}), dict(resp.headers)
    except urllib.error.HTTPError as he:
        raw = he.read().decode("utf-8", errors="replace")
        try:
            parsed = json.loads(raw) if raw else {}
        except Exception:
            parsed = {"raw": raw}
        return he.code, parsed, dict(he.headers)


class TestV29StaticAndConfig(unittest.TestCase):
    def test_version_consistency(self) -> None:
        ver = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(ver, "2.9.0")
        self.assertEqual(config.APP_VERSION, "2.9.0")

    def test_required_files_present(self) -> None:
        for rel in [
            "app.py",
            "config.py",
            "database.py",
            "device_auth.py",
            "doc_utils.py",
            "file_validation.py",
            "security.py",
            "server.py",
            "whatsapp_service.py",
            "requirements.txt",
            ".env.example",
            "static/index.html",
            "static/styles.css",
            "static/app.js",
            ".github/workflows/ci.yml",
        ]:
            self.assertTrue((ROOT / rel).is_file(), f"Missing {rel}")

    def test_github_login_removed_from_ui_and_config(self) -> None:
        self.assertFalse(config.GITHUB_OAUTH_ENABLED)
        self.assertFalse(config.GITHUB_LOGIN_REQUIRED)
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        self.assertNotIn("github-login-btn", html)
        self.assertNotIn("Continue with GitHub", html)
        self.assertNotIn("github-auth-wrap", html)
        self.assertIn("access-setup-form", html)
        self.assertIn("unlock-form", html)
        self.assertIn("lock-device-btn", html)
        self.assertNotIn("/api/admin/auth/github/start", js)
        self.assertNotIn("githubOauthEnabled", js)
        self.assertNotIn("unauthorized_github_account", js)
        self.assertIn("renderInbox", js)
        self.assertIn("renderWebhooks", js)

    def test_no_aggressive_reload_in_whatsapp_service(self) -> None:
        src = (ROOT / "whatsapp_service.py").read_text(encoding="utf-8")
        self.assertNotIn("auto-reloading", src.lower())
        self.assertNotIn("reloaded_sync", src)
        self.assertIn("never aggressively reload", src.lower())
        self.assertIn("no forced reload", src.lower())
        self.assertIn("poll_incoming_chats", src)

    def test_security_helpers_and_redaction(self) -> None:
        req_id = security.generate_request_id()
        self.assertTrue(req_id.startswith("req_"))
        sec = security.generate_webhook_secret()
        payload = b'{"event":"message.status"}'
        sig = security.sign_webhook_payload(sec, payload)
        self.assertTrue(security.verify_webhook_signature(sec, payload, sig))
        self.assertFalse(security.verify_webhook_signature(sec, payload, "sha256=bad"))
        self.assertFalse(security.verify_webhook_signature("other", payload, sig))
        leaked = "Error with Authorization: Bearer ndwhatsapp_ABCDEF1234567890 and X-API-Key: ndwhatsapp_SECRET999"
        red = security.redact_secrets(leaked)
        self.assertNotIn("ABCDEF1234567890", red)
        self.assertNotIn("SECRET999", red)

    def test_file_validation_and_doc_utils(self) -> None:
        pdf = b"%PDF-1.4\n%test\n%%EOF"
        v, err, _ = file_validation.validate_attachment("Invoice Test.pdf", pdf, "application/pdf")
        self.assertIsNone(err)
        self.assertIsNotNone(v)
        self.assertEqual(v.media_kind, "document")

        png = b"\x89PNG\r\n\x1a\n" + b"\x00" * 32
        v2, err2, _ = file_validation.validate_attachment("photo.png", png, "image/png")
        self.assertIsNone(err2)
        self.assertEqual(v2.media_kind, "image")

        _, err_bad, _ = file_validation.validate_attachment("malware.exe", b"MZ\x90\x00", "application/octet-stream")
        self.assertIsNotNone(err_bad)

        _, err_empty, _ = file_validation.validate_attachment("empty.pdf", b"", "application/pdf")
        self.assertIsNotNone(err_empty)

        xlsx = doc_utils.generate_bulk_template_xlsx()
        self.assertTrue(xlsx.startswith(b"PK"))

        inv_pdf, inv_name = doc_utils.generate_invoice_pdf(
            {"business_name": "Demo Clinic", "category": "Hospital"},
            {"customer_name": "Patient A", "items": [{"name": "Consult", "qty": 1, "price": 500}]},
        )
        self.assertTrue(inv_pdf.startswith(b"%PDF"))
        self.assertTrue(inv_name.endswith(".pdf"))


class TestV29EndToEndServer(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.runtime_dir = pathlib.Path(self.tmp.name)
        self.db_path = self.runtime_dir / "test_v29.db"
        self.wa_dir = self.runtime_dir / "wa_session"
        self.wa_dir.mkdir(parents=True, exist_ok=True)

        self.db = database.Database(self.db_path)
        self.wa = whatsapp_service.WhatsAppWebService(
            session_dir=self.wa_dir,
            get_setting=self.db.get_setting,
            set_setting=self.db.set_settings,
        )
        self.ctx = server.GatewayContext(db=self.db, wa=self.wa)
        self.httpd = server.create_server("127.0.0.1", 0, self.ctx)
        self.port = self.httpd.server_address[1]
        self.base = f"http://127.0.0.1:{self.port}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()

        self.p_runtime = patch.object(server, "RUNTIME_DIR", self.runtime_dir)
        self.p_unlock = patch.object(server, "UNLOCK_CODE_HASH", "")
        self.p_unlock_en = patch.object(server, "DEVICE_UNLOCK_ENABLED", False)
        self.p_wh_sec = patch.object(server, "WEBHOOK_DEFAULT_SECRET", "test-webhook-secret-v29")
        self.p_runtime.start()
        self.p_unlock.start()
        self.p_unlock_en.start()
        self.p_wh_sec.start()

        self.cj = CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cj))

    def tearDown(self) -> None:
        self.p_wh_sec.stop()
        self.p_unlock_en.stop()
        self.p_unlock.stop()
        self.p_runtime.stop()
        self.wa.shutdown()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.tmp.cleanup()

    def _setup_owner_code(self, code: str = "MyV29Code!") -> None:
        st, data, _ = _http_json(
            f"{self.base}/api/admin/auth/access-setup",
            method="POST",
            body={"code": code, "label": "Owner"},
            opener=self.opener,
        )
        self.assertEqual(st, 201, data)
        self.assertTrue(data["ok"])

    def test_health_and_github_endpoints_removed(self) -> None:
        st, h, _ = _http_json(f"{self.base}/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(h["version"], "2.9.0")
        self.assertFalse(h["github_required"])

        for ep in ("/api/admin/auth/github/start", "/api/admin/auth/github/callback"):
            st_gh, body_gh, _ = _http_json(f"{self.base}{ep}")
            self.assertEqual(st_gh, 410)
            self.assertEqual(body_gh["error"], "github_login_removed")

    def test_access_code_lifecycle_and_trusted_device(self) -> None:
        # Fresh startup requires first-run access-code setup
        st, state0, _ = _http_json(f"{self.base}/api/admin/auth/state", opener=self.opener)
        self.assertEqual(st, 200)
        self.assertFalse(state0["authenticated"])
        self.assertTrue(state0["needs_access_code"])
        self.assertTrue(state0["needs_access_setup"])

        # Weak code rejected
        st_w, _, _ = _http_json(
            f"{self.base}/api/admin/auth/access-setup",
            method="POST",
            body={"code": "123"},
            opener=self.opener,
        )
        self.assertEqual(st_w, 400)

        # Valid setup succeeds & trusts device
        self._setup_owner_code("OwnerPass99")

        # Duplicate setup blocked
        st_dup, _, _ = _http_json(
            f"{self.base}/api/admin/auth/access-setup",
            method="POST",
            body={"code": "AnotherCode"},
            opener=self.opener,
        )
        self.assertEqual(st_dup, 403)

        # Create an expiring code & a revokable code
        st_c1, c1, _ = _http_json(
            f"{self.base}/api/admin/access-codes",
            method="POST",
            body={"label": "Temp Revoked", "code": "RevokeMe123"},
            opener=self.opener,
        )
        self.assertEqual(st_c1, 201)
        st_rev, _, _ = _http_json(
            f"{self.base}/api/admin/access-codes/{c1['access_code']['id']}/revoke",
            method="POST",
            body={},
            opener=self.opener,
        )
        self.assertEqual(st_rev, 200)

        # Insert an already-expired code directly
        exp_hash, exp_salt = security.hash_otp("Expired999")
        past_iso = (datetime.now(timezone.utc) - timedelta(days=1)).replace(microsecond=0).isoformat()
        self.db.create_access_code("Expired", exp_hash, exp_salt, expires_at=past_iso)

        # Lock / revoke trusted device
        st_lock, lock_body, _ = _http_json(
            f"{self.base}/api/admin/auth/logout",
            method="POST",
            body={"revoke_device": True},
            opener=self.opener,
        )
        self.assertEqual(st_lock, 200)
        self.assertTrue(lock_body["device_revoked"])

        # Now state asks for unlock (NOT setup, NOT auto-login)
        st_s1, s1, _ = _http_json(f"{self.base}/api/admin/auth/state", opener=self.opener)
        self.assertEqual(st_s1, 200)
        self.assertFalse(s1["authenticated"])
        self.assertTrue(s1["needs_device_unlock"])
        self.assertFalse(s1["needs_access_setup"])

        # Reject invalid, revoked, and expired codes
        for bad_code in ("WrongCode!", "RevokeMe123", "Expired999"):
            st_bad, _, _ = _http_json(
                f"{self.base}/api/admin/auth/unlock",
                method="POST",
                body={"code": bad_code},
                opener=self.opener,
            )
            self.assertEqual(st_bad, 403, f"Expected 403 for {bad_code}")

        # Valid code unlocks and restores across a simulated fresh cookie jar (local device token)
        st_ok, ok_body, _ = _http_json(
            f"{self.base}/api/admin/auth/unlock",
            method="POST",
            body={"code": "OwnerPass99"},
            opener=self.opener,
        )
        self.assertEqual(st_ok, 200)
        self.assertTrue(ok_body["authenticated"])

        fresh_opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        st_r, restored, _ = _http_json(f"{self.base}/api/admin/auth/state", opener=fresh_opener)
        self.assertEqual(st_r, 200)
        self.assertTrue(restored["authenticated"])
        self.assertTrue(restored.get("device_restored"))

    def test_api_key_regenerate_test_and_request_id(self) -> None:
        self._setup_owner_code("OwnerKey123")
        st_app, app_res, _ = _http_json(
            f"{self.base}/api/admin/applications",
            method="POST",
            body={"name": "V29 Test App"},
            opener=self.opener,
        )
        self.assertEqual(st_app, 201)
        app_id = app_res["application"]["id"]

        st_k, k_res, _ = _http_json(
            f"{self.base}/api/admin/keys",
            method="POST",
            body={"app_id": app_id, "name": "Primary"},
            opener=self.opener,
        )
        self.assertEqual(st_k, 201)
        key1 = k_res["plain_api_key"]
        key_id = k_res["key"]["id"]

        # Valid key works and includes request_id + headers
        st_acc, acc, hdrs = _http_json(
            f"{self.base}/api/v1/account/status",
            headers={"Authorization": f"Bearer {key1}"},
        )
        self.assertEqual(st_acc, 200)
        self.assertIn("request_id", acc)
        self.assertTrue(hdrs.get("X-Request-ID") or hdrs.get("x-request-id"))

        # Server-side API connection test endpoint
        st_t, t_res, _ = _http_json(
            f"{self.base}/api/admin/api-test",
            method="POST",
            body={"base_url": f"{self.base}/api/v1", "api_key": key1},
            opener=self.opener,
        )
        self.assertEqual(st_t, 200)
        self.assertTrue(t_res["ok"])

        # Regenerate key: old key fails 401, new key succeeds 200
        st_rg, rg_res, _ = _http_json(
            f"{self.base}/api/admin/keys/{key_id}/regenerate",
            method="POST",
            body={},
            opener=self.opener,
        )
        self.assertEqual(st_rg, 200)
        key2 = rg_res["plain_api_key"]
        self.assertNotEqual(key1, key2)

        st_old, _, _ = _http_json(f"{self.base}/api/v1/account/status", headers={"X-API-Key": key1})
        self.assertEqual(st_old, 401)
        st_new, _, _ = _http_json(f"{self.base}/api/v1/account/status", headers={"X-API-Key": key2})
        self.assertEqual(st_new, 200)

    def test_async_connect_returns_202_quickly(self) -> None:
        self._setup_owner_code("OwnerConn123")
        with patch.object(self.wa, "connect", return_value={"connection_status": "starting", "session_status": "inactive", "reconnection_status": "idle"}):
            st, body, _ = _http_json(
                f"{self.base}/api/admin/whatsapp/connect",
                method="POST",
                body={},
                opener=self.opener,
            )
            self.assertEqual(st, 202)
            self.assertTrue(body["accepted"])

    def test_multipart_api_upload_and_idempotency_and_inbox(self) -> None:
        self._setup_owner_code("OwnerDoc123")
        _, app_res, _ = _http_json(
            f"{self.base}/api/admin/applications",
            method="POST",
            body={"name": "Multipart App"},
            opener=self.opener,
        )
        _, k_res, _ = _http_json(
            f"{self.base}/api/admin/keys",
            method="POST",
            body={"app_id": app_res["application"]["id"], "name": "Doc Key"},
            opener=self.opener,
        )
        api_key = k_res["plain_api_key"]

        # Inbox starts strictly empty (no fake conversations)
        st_ib0, ib0, _ = _http_json(f"{self.base}/api/admin/inbox/conversations", opener=self.opener)
        self.assertEqual(st_ib0, 200)
        self.assertEqual(ib0["conversations"], [])

        pdf_bytes = b"%PDF-1.4\n%ND V29 test PDF\n%%EOF"
        mp_body, mp_ct = _build_multipart(
            {"to": "+919876543210", "caption": "Test PDF", "idempotency_key": "idem-mp-1"},
            {"file": ("sample.pdf", "application/pdf", pdf_bytes)},
        )
        fake_sent = {
            "ok": True,
            "status": "sent",
            "sent_at": "2026-12-29T12:00:00+00:00",
            "states": {"preview_detected": True, "send_clicked": True, "outgoing_confirmed": True},
        }
        with patch.object(self.wa, "send_document", return_value=fake_sent) as mock_doc:
            req = urllib.request.Request(
                f"{self.base}/api/v1/documents/send",
                data=mp_body,
                headers={"Content-Type": mp_ct, "X-API-Key": api_key},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
                parsed = json.loads(resp.read().decode("utf-8"))
                self.assertTrue(parsed["ok"])
                self.assertEqual(parsed["status"], "sent")
                self.assertEqual(parsed["filename"], "sample.pdf")
                self.assertIn("request_id", parsed)

            # Retry same idempotency_key must NOT invoke send_document a second time
            req2 = urllib.request.Request(
                f"{self.base}/api/v1/documents/send",
                data=mp_body,
                headers={"Content-Type": mp_ct, "X-API-Key": api_key},
                method="POST",
            )
            with urllib.request.urlopen(req2, timeout=10) as resp2:
                self.assertEqual(resp2.status, 200)
                parsed2 = json.loads(resp2.read().decode("utf-8"))
                self.assertTrue(parsed2.get("duplicate_prevented"))
            self.assertEqual(mock_doc.call_count, 1)

        # Truthful sent_unconfirmed check
        mp_body2, mp_ct2 = _build_multipart(
            {"to": "+919876543210", "caption": "Uncertain PDF"},
            {"file": ("uncertain.pdf", "application/pdf", pdf_bytes)},
        )
        with patch.object(self.wa, "send_document", return_value={"ok": False, "status": "sent_unconfirmed", "error": "Bubble not verified"}):
            req3 = urllib.request.Request(
                f"{self.base}/api/v1/documents/send",
                data=mp_body2,
                headers={"Content-Type": mp_ct2, "X-API-Key": api_key},
                method="POST",
            )
            with urllib.request.urlopen(req3, timeout=10) as resp3:
                self.assertEqual(resp3.status, 202)
                parsed3 = json.loads(resp3.read().decode("utf-8"))
                self.assertFalse(parsed3["ok"])
                self.assertEqual(parsed3["status"], "sent_unconfirmed")

        # Outgoing messages now appear in real Inbox
        st_ib1, ib1, _ = _http_json(f"{self.base}/api/admin/inbox/conversations", opener=self.opener)
        self.assertEqual(st_ib1, 200)
        self.assertEqual(len(ib1["conversations"]), 1)
        self.assertEqual(ib1["conversations"][0]["phone"], "+919876543210")

    def test_signed_inbound_webhook_and_admin_crud(self) -> None:
        self._setup_owner_code("OwnerWh123")

        # Admin CRUD
        st_c, created, _ = _http_json(
            f"{self.base}/api/admin/webhooks",
            method="POST",
            body={"name": "My CRM", "url": "https://example.com/hook", "events": ["message.incoming", "message.status"]},
            opener=self.opener,
        )
        self.assertEqual(st_c, 201)
        wh_id = created["webhook"]["id"]
        self.assertIn("signing_secret", created)

        st_l, listed, _ = _http_json(f"{self.base}/api/admin/webhooks", opener=self.opener)
        self.assertEqual(st_l, 200)
        self.assertEqual(len(listed["webhooks"]), 1)
        self.assertNotIn("secret", listed["webhooks"][0])

        # Inbound webhook rejects invalid signature
        raw_evt = json.dumps({"event_id": "evt_test_001", "event": "automation.event", "data": {"hello": "world"}}).encode("utf-8")
        req_bad = urllib.request.Request(
            f"{self.base}/api/v1/webhooks/inbound",
            data=raw_evt,
            headers={"Content-Type": "application/json", "X-ND-Signature-256": "sha256=deadbeef"},
            method="POST",
        )
        with self.assertRaises(urllib.error.HTTPError) as ctx_err:
            urllib.request.urlopen(req_bad, timeout=5)
        self.assertEqual(ctx_err.exception.code, 401)

        # Valid HMAC-SHA256 signature accepted once, duplicate prevented on replay
        good_sig = security.sign_webhook_payload("test-webhook-secret-v29", raw_evt)
        req_ok = urllib.request.Request(
            f"{self.base}/api/v1/webhooks/inbound",
            data=raw_evt,
            headers={"Content-Type": "application/json", "X-ND-Signature-256": good_sig},
            method="POST",
        )
        with urllib.request.urlopen(req_ok, timeout=5) as r1:
            self.assertEqual(r1.status, 200)
            b1 = json.loads(r1.read().decode("utf-8"))
            self.assertTrue(b1["ok"])
            self.assertFalse(b1.get("duplicate_prevented", False))

        req_dup = urllib.request.Request(
            f"{self.base}/api/v1/webhooks/inbound",
            data=raw_evt,
            headers={"Content-Type": "application/json", "X-ND-Signature-256": good_sig},
            method="POST",
        )
        with urllib.request.urlopen(req_dup, timeout=5) as r2:
            self.assertEqual(r2.status, 200)
            b2 = json.loads(r2.read().decode("utf-8"))
            self.assertTrue(b2.get("duplicate_prevented"))

        # Event visible in admin webhook event log
        st_ev, evs, _ = _http_json(f"{self.base}/api/admin/webhooks/events", opener=self.opener)
        self.assertEqual(st_ev, 200)
        self.assertTrue(any(e["event_id"] == "evt_test_001" for e in evs["events"]))

        # Delete webhook
        st_d, _, _ = _http_json(f"{self.base}/api/admin/webhooks/{wh_id}", method="DELETE", opener=self.opener)
        self.assertEqual(st_d, 200)


if __name__ == "__main__":
    unittest.main()
