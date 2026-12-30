"""Comprehensive automated test suite for ND WhatsApp Gateway V32 (3.2.0, source-only)."""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
import re
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from contextlib import redirect_stdout
from http.cookiejar import CookieJar
from unittest.mock import patch

ROOT = pathlib.Path(__file__).resolve().parent.parent
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import app as app_entry  # noqa: E402
import config  # noqa: E402
import database  # noqa: E402
import device_auth  # noqa: E402
import doc_utils  # noqa: E402
import file_validation  # noqa: E402
import security  # noqa: E402
import server  # noqa: E402
import vault_manager  # noqa: E402
import whatsapp_service  # noqa: E402

_FAKE_PHRASE = "SyntheticV32TestPhrase_NotReal_#88!"
_WRONG_PHRASE = "WrongSyntheticPhrase_#00!"


def _build_multipart(fields: dict[str, str], files: dict[str, tuple[str, str, bytes]]) -> tuple[bytes, str]:
    boundary = "----NDV32Boundary7MA4YWxkTrZu0gW"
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


class TestV32StaticAlignmentAndSecurity(unittest.TestCase):
    def test_version_and_playwright_docker_exact_alignment(self) -> None:
        ver = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(ver, "3.2.0")
        self.assertEqual(config.APP_VERSION, "3.2.0")

        req = (ROOT / "requirements.txt").read_text(encoding="utf-8")
        df = (ROOT / "Dockerfile").read_text(encoding="utf-8")
        m_req = re.search(r"^playwright==([0-9.]+)", req, re.M)
        m_df = re.search(r"mcr\.microsoft\.com/playwright/python:v([0-9.]+)-", df)
        self.assertIsNotNone(m_req)
        self.assertIsNotNone(m_df)
        self.assertEqual(m_req.group(1), m_df.group(1), "Playwright pip version must match Dockerfile image tag")
        self.assertEqual(m_req.group(1), "1.66.1")

        ci = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
        self.assertIn("docker-browser-check", ci)
        self.assertIn("docker build", ci)

    def test_no_fake_ua_and_safe_auto_solver(self) -> None:
        src = (ROOT / "whatsapp_service.py").read_text(encoding="utf-8")
        self.assertNotIn("Chrome/131.0.0.0", src)
        self.assertNotIn("AutomationControlled", src)
        self.assertIn("Auto-Solver skipped reload", src)
        self.assertIn("_probe_whatsapp_network", src)
        self.assertIn("_available_ram_mb", src)

    def test_legacy_auth_removed_and_frontend_guards(self) -> None:
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        for banned in ("github-login-btn", "access-setup-form", "unlock-form", "lock-device-btn"):
            self.assertNotIn(banned, html)
        self.assertIn("cloud-login-form", html)
        self.assertIn("_cloudLoginInFlight", js)
        self.assertIn("_lastToastKey", js)
        self.assertIn("_activeModalTimer", js)
        self.assertIn("network_unavailable", js)
        self.assertIn("whatsapp_load_timeout", js)

    def test_binary_detection_and_security_helpers(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            empty_dir = pathlib.Path(td) / "chromium-9999"
            empty_dir.mkdir(parents=True)
            self.assertIsNone(whatsapp_service._find_playwright_chromium_binary(pathlib.Path(td)))
            exe = empty_dir / "chrome-linux" / "chrome"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"bin")
            self.assertEqual(whatsapp_service._find_playwright_chromium_binary(pathlib.Path(td)), exe)
            with self.assertRaises(RuntimeError):
                device_auth.save_local_device_token("tok", runtime_dir=pathlib.Path(td))
            self.assertIsNone(device_auth.load_local_device_token(runtime_dir=pathlib.Path(td)))

        self.assertNotIn("SECRET", security.redact_secrets("Bearer ndwhatsapp_1234567890SECRET"))
        v, err, _ = file_validation.validate_attachment("Doc.pdf", b"%PDF-1.4\n%ok\n%%EOF", "application/pdf")
        self.assertIsNone(err)
        self.assertEqual(v.media_kind, "document")
        inv_pdf, _ = doc_utils.generate_invoice_pdf({"business_name": "Clinic"}, {"items": [{"name": "Fee", "qty": 1, "price": 100}]})
        self.assertTrue(inv_pdf.startswith(b"%PDF"))


class TestV32DurableCloudSessionsAndDiagnostics(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.hosted_dir = pathlib.Path(self.tmp.name) / "render_data"
        self.hosted_dir.mkdir(parents=True, exist_ok=True)
        self.lock_calls = 0

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_cloud_session_immediately_durable_on_sudden_crash(self) -> None:
        """Simulates sudden Render crash RIGHT AFTER cloud-login without calling vault.lock(save=True)."""
        v1 = vault_manager.EncryptedVault.open_or_init(self.hosted_dir, _FAKE_PHRASE)
        db1 = database.Database(v1.db_path)
        wa1 = whatsapp_service.WhatsAppWebService(session_dir=v1.wa_session_dir, get_setting=db1.get_setting, set_setting=db1.set_settings)
        ctx1 = server.GatewayContext(db=db1, wa=wa1, vault=v1, vault_unlocked=True, on_lock=lambda: setattr(self, "lock_calls", self.lock_calls + 1), operating_mode="cloud")
        srv1 = server.create_server("127.0.0.1", 0, ctx1)
        base1 = f"http://127.0.0.1:{srv1.server_address[1]}"
        threading.Thread(target=srv1.serve_forever, daemon=True).start()
        try:
            # Verify 10-stage diagnostics (A-J) expose NO secrets
            st_dg, dg, _ = _http_json(f"{base1}/api/diagnostics")
            self.assertEqual(st_dg, 200)
            self.assertEqual(dg["version"], "3.2.0")
            stages = dg["whatsapp"]["stages"]
            for key in whatsapp_service._DIAG_STAGE_KEYS:
                self.assertIn(key, stages)
                self.assertIn("state", stages[key])
                self.assertIn("error_category", stages[key])
                self.assertIn("retryable", stages[key])
            self.assertNotIn(_FAKE_PHRASE, json.dumps(dg))

            # Sign in Browser A and Browser B behind simulated Render HTTPS proxy
            st_a, _, hdrs_a = _http_json(
                f"{base1}/api/admin/auth/cloud-login",
                method="POST",
                body={"passphrase": _FAKE_PHRASE},
                headers={"X-Forwarded-Proto": "https"},
            )
            self.assertEqual(st_a, 200)
            sc_a = hdrs_a.get("Set-Cookie") or hdrs_a.get("set-cookie") or ""
            self.assertIn("Secure", sc_a)
            self.assertIn("HttpOnly", sc_a)
            self.assertIn("SameSite=Lax", sc_a)
            self.assertIn("Max-Age=", sc_a)
            tok_a = sc_a.split("nd_wa_session=", 1)[1].split(";", 1)[0]

            st_b, _, hdrs_b = _http_json(
                f"{base1}/api/admin/auth/cloud-login",
                method="POST",
                body={"passphrase": _FAKE_PHRASE},
            )
            self.assertEqual(st_b, 200)
            sc_b = hdrs_b.get("Set-Cookie") or hdrs_b.get("set-cookie") or ""
            tok_b = sc_b.split("nd_wa_session=", 1)[1].split(";", 1)[0]

            # SIMULATE SUDDEN CRASH: Do NOT call v1.lock(save=True) or v1.save_encrypted()!
            wa1.shutdown()
            srv1.shutdown()
            srv1.server_close()
            db1.close()
            v1.lock(save=False)
        except Exception:
            wa1.shutdown()
            srv1.shutdown()
            srv1.server_close()
            db1.close()
            v1.lock(save=False)
            raise

        # Reopen vault from disk -> BOTH sessions MUST already be durably encrypted in vault.db.enc!
        v2 = vault_manager.EncryptedVault.open_or_init(self.hosted_dir, _FAKE_PHRASE)
        db2 = database.Database(v2.db_path)
        wa2 = whatsapp_service.WhatsAppWebService(session_dir=v2.wa_session_dir, get_setting=db2.get_setting, set_setting=db2.set_settings)
        ctx2 = server.GatewayContext(db=db2, wa=wa2, vault=v2, vault_unlocked=True, operating_mode="cloud")
        srv2 = server.create_server("127.0.0.1", 0, ctx2)
        base2 = f"http://127.0.0.1:{srv2.server_address[1]}"
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        try:
            st_a2, a2, _ = _http_json(f"{base2}/api/admin/auth/state", headers={"Cookie": f"nd_wa_session={tok_a}"})
            self.assertEqual(st_a2, 200)
            self.assertTrue(a2["authenticated"], "Session A must survive crash immediately after login")

            # Logout Browser A -> immediately flushed to encrypted vault DB; Browser B stays active!
            st_lo, _, _ = _http_json(f"{base2}/api/admin/auth/logout", method="POST", body={}, headers={"Cookie": f"nd_wa_session={tok_a}"})
            self.assertEqual(st_lo, 200)

            # Simulate ANOTHER sudden crash without save=True to verify revocation is ALSO immediately durable!
            wa2.shutdown()
            srv2.shutdown()
            srv2.server_close()
            db2.close()
            v2.lock(save=False)
        except Exception:
            wa2.shutdown()
            srv2.shutdown()
            srv2.server_close()
            db2.close()
            v2.lock(save=False)
            raise

        v3 = vault_manager.EncryptedVault.open_or_init(self.hosted_dir, _FAKE_PHRASE)
        db3 = database.Database(v3.db_path)
        wa3 = whatsapp_service.WhatsAppWebService(session_dir=v3.wa_session_dir, get_setting=db3.get_setting, set_setting=db3.set_settings)
        ctx3 = server.GatewayContext(db=db3, wa=wa3, vault=v3, vault_unlocked=True, operating_mode="cloud")
        srv3 = server.create_server("127.0.0.1", 0, ctx3)
        base3 = f"http://127.0.0.1:{srv3.server_address[1]}"
        threading.Thread(target=srv3.serve_forever, daemon=True).start()
        try:
            # Browser A stays revoked; Browser B stays authenticated!
            _, a3, _ = _http_json(f"{base3}/api/admin/auth/state", headers={"Cookie": f"nd_wa_session={tok_a}"})
            self.assertFalse(a3["authenticated"])
            self.assertTrue(a3["requires_cloud_signin"])
            _, b3, _ = _http_json(f"{base3}/api/admin/auth/state", headers={"Cookie": f"nd_wa_session={tok_b}"})
            self.assertTrue(b3["authenticated"])
            self.assertEqual(self.lock_calls, 0)
        finally:
            wa3.shutdown()
            srv3.shutdown()
            srv3.server_close()
            db3.close()
            v3.lock(save=True)

    def test_heal_does_not_reload_healthy_session(self) -> None:
        v = vault_manager.EncryptedVault.open_or_init(self.hosted_dir, _FAKE_PHRASE)
        wa = whatsapp_service.WhatsAppWebService(session_dir=v.wa_session_dir)
        wa._set_state(connection_status="connected", session_status="active")
        with patch.object(wa, "_dispatch", side_effect=AssertionError("Must NOT dispatch reload when connected")):
            st = wa.heal_session()
            self.assertEqual(st["connection_status"], "connected")
        wa._set_state(connection_status="authenticating", session_status="pending_qr")
        with patch.object(wa, "_dispatch", side_effect=AssertionError("Must NOT dispatch reload when authenticating")):
            st = wa.heal_session()
            self.assertEqual(st["connection_status"], "authenticating")
        wa.shutdown()
        v.lock(save=False)

    def test_vault_wrong_secret_and_damaged_meta_never_overwrite(self) -> None:
        with patch.object(app_entry, "OPERATING_MODE", "cloud"), \
             patch.dict(os.environ, {"ND_DATA_DIR": str(self.hosted_dir), "ND_VAULT_PASSPHRASE": _FAKE_PHRASE}, clear=False):
            v = app_entry._unlock_startup_vault()
            self.assertIsNotNone(v)
            v.lock(save=True)
        meta_path = self.hosted_dir / vault_manager.VAULT_FOLDER_NAME / vault_manager.VAULT_META_FILE
        meta_before = meta_path.read_bytes()
        with patch.object(app_entry, "OPERATING_MODE", "cloud"), \
             patch.dict(os.environ, {"ND_DATA_DIR": str(self.hosted_dir), "ND_VAULT_PASSPHRASE": _WRONG_PHRASE}, clear=False):
            self.assertIsNone(app_entry._unlock_startup_vault())
        self.assertEqual(meta_path.read_bytes(), meta_before)
        phrase_hash = hashlib.sha256(_FAKE_PHRASE.encode("utf-8")).hexdigest().encode("utf-8")
        self.assertNotIn(_FAKE_PHRASE.encode("utf-8"), meta_before)
        self.assertNotIn(phrase_hash, meta_before)

    def test_locked_api_v1_423_and_multipart_idempotency_and_webhooks(self) -> None:
        v = vault_manager.EncryptedVault.open_or_init(self.hosted_dir, _FAKE_PHRASE)
        db = database.Database(v.db_path)
        wa = whatsapp_service.WhatsAppWebService(session_dir=v.wa_session_dir, get_setting=db.get_setting, set_setting=db.set_settings)
        ctx = server.GatewayContext(db=db, wa=wa, vault=v, vault_unlocked=False, operating_mode="local")
        srv = server.create_server("127.0.0.1", 0, ctx)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        p_wh = patch.object(server, "WEBHOOK_DEFAULT_SECRET", "v32-test-wh")
        p_wh.start()
        try:
            st_l, b_l, _ = _http_json(f"{base}/api/v1/account/status")
            self.assertEqual(st_l, 423)
            self.assertEqual(b_l["error"], "vault_locked")

            ctx.vault_unlocked = True
            _http_json(f"{base}/api/admin/auth/state", opener=opener)
            _, app_res, _ = _http_json(f"{base}/api/admin/applications", method="POST", body={"name": "V32 App"}, opener=opener)
            _, k_res, _ = _http_json(f"{base}/api/admin/keys", method="POST", body={"app_id": app_res["application"]["id"], "name": "K1"}, opener=opener)
            key = k_res["plain_api_key"]

            pdf_bytes = b"%PDF-1.4\n%V32\n%%EOF"
            mp_body, mp_ct = _build_multipart(
                {"to": "+919876543210", "caption": "V32 PDF", "idempotency_key": "v32-idem-1"},
                {"file": ("report.pdf", "application/pdf", pdf_bytes)},
            )
            with patch.object(wa, "send_document", return_value={"ok": True, "status": "sent", "sent_at": "2026-12-30T07:00:00Z", "states": {"send_clicked": True}}) as mock_doc:
                r1 = urllib.request.Request(f"{base}/api/v1/documents/send", data=mp_body, headers={"Content-Type": mp_ct, "X-API-Key": key}, method="POST")
                with urllib.request.urlopen(r1, timeout=10) as resp1:
                    self.assertEqual(resp1.status, 200)
                r2 = urllib.request.Request(f"{base}/api/v1/documents/send", data=mp_body, headers={"Content-Type": mp_ct, "X-API-Key": key}, method="POST")
                with urllib.request.urlopen(r2, timeout=10) as resp2:
                    self.assertEqual(resp2.status, 200)
                    self.assertTrue(json.loads(resp2.read().decode("utf-8")).get("duplicate_prevented"))
                self.assertEqual(mock_doc.call_count, 1)

            raw_evt = json.dumps({"event_id": "evt_v32_1", "event": "automation.event"}).encode("utf-8")
            sig = security.sign_webhook_payload("v32-test-wh", raw_evt)
            req_wh = urllib.request.Request(f"{base}/api/v1/webhooks/inbound", data=raw_evt, headers={"Content-Type": "application/json", "X-ND-Signature-256": sig}, method="POST")
            with urllib.request.urlopen(req_wh, timeout=5) as rw:
                self.assertEqual(rw.status, 200)
        finally:
            p_wh.stop()
            wa.shutdown()
            srv.shutdown()
            srv.server_close()
            db.close()
            v.lock(save=True)

    def test_real_playwright_browser_launch_and_cleanup(self) -> None:
        env = whatsapp_service.detect_available_browser()
        if not env["ready"]:
            self.skipTest("No real browser binary available on this host.")
        from playwright.sync_api import sync_playwright
        channel = env["browsers"][0]["channel"]
        prof = pathlib.Path(self.tmp.name) / "pw_smoke_v32"
        prof.mkdir(parents=True, exist_ok=True)
        kwargs = {"user_data_dir": str(prof), "headless": True, "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
        if channel in ("chrome", "msedge"):
            kwargs["channel"] = channel
        with sync_playwright() as pw:
            ctx = pw.chromium.launch_persistent_context(**kwargs)
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            page.goto("data:text/html,<h1>V32_OK</h1>", wait_until="domcontentloaded", timeout=15000)
            txt = page.locator("h1").inner_text()
            ctx.close()
        self.assertEqual(txt, "V32_OK")


if __name__ == "__main__":
    unittest.main()
