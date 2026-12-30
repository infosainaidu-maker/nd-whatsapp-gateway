"""Comprehensive automated test suite for ND WhatsApp Gateway V31 (3.1.0, source-only).

Uses ONLY synthetic fake phrases inside isolated temp directories.
Never modifies the protected V28 EXE or real user data.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import pathlib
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

_FAKE_PHRASE = "SyntheticV31TestPhrase_NotReal_#42!"
_WRONG_PHRASE = "WrongSyntheticPhrase_#00!"


def _build_multipart(fields: dict[str, str], files: dict[str, tuple[str, str, bytes]]) -> tuple[bytes, str]:
    boundary = "----NDV31Boundary7MA4YWxkTrZu0gW"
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


class TestV31StaticAndSecurity(unittest.TestCase):
    def test_version_is_3_1_0(self) -> None:
        ver = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(ver, "3.1.0")
        self.assertEqual(config.APP_VERSION, "3.1.0")

    def test_legacy_auth_removed_and_v31_ux_guards_present(self) -> None:
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        for banned in ("github-login-btn", "access-setup-form", "unlock-form", "lock-device-btn"):
            self.assertNotIn(banned, html)
        self.assertNotIn("native startup dialog", html.lower())
        self.assertIn("cloud-login-form", html)
        self.assertIn("_cloudLoginInFlight", js)
        self.assertIn("_lastToastKey", js)
        self.assertIn("_activeModalTimer", js)
        self.assertIn("_connectReqBusy", js)
        self.assertIn("else if (res.status === 401", js)
        self.assertIn(".onrender\\.com", js)
        self.assertIn("last_error_category", js)

    def test_no_fake_user_agent_or_stealth_flag(self) -> None:
        src = (ROOT / "whatsapp_service.py").read_text(encoding="utf-8")
        self.assertNotIn("Chrome/131.0.0.0", src)
        self.assertNotIn("AutomationControlled", src)
        self.assertIn("never aggressively reload", src.lower())
        self.assertIn("_is_singleton_lock_active", src)
        self.assertIn("_find_playwright_chromium_binary", src)
        self.assertIn("redact_secrets", src)

    def test_binary_detection_rejects_empty_chromium_dir(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            empty_dir = pathlib.Path(td) / "chromium-1234"
            empty_dir.mkdir(parents=True)
            self.assertIsNone(whatsapp_service._find_playwright_chromium_binary(pathlib.Path(td)))
            # Create a real dummy executable file
            exe = empty_dir / "chrome-linux" / "chrome"
            exe.parent.mkdir(parents=True)
            exe.write_bytes(b"bin")
            self.assertEqual(whatsapp_service._find_playwright_chromium_binary(pathlib.Path(td)), exe)

    def test_deprecated_device_auth_disabled(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            p = pathlib.Path(td)
            with self.assertRaises(RuntimeError):
                device_auth.save_local_device_token("tok", runtime_dir=p)
            self.assertIsNone(device_auth.load_local_device_token(runtime_dir=p))

    def test_security_redaction_and_file_validation(self) -> None:
        red = security.redact_secrets("Bearer ndwhatsapp_1234567890SECRET")
        self.assertNotIn("SECRET", red)
        v, err, _ = file_validation.validate_attachment("Doc.pdf", b"%PDF-1.4\n%ok\n%%EOF", "application/pdf")
        self.assertIsNone(err)
        self.assertEqual(v.media_kind, "document")
        _, err_bad, _ = file_validation.validate_attachment("bad.exe", b"MZ\x00\x00", "application/octet-stream")
        self.assertIsNotNone(err_bad)
        inv_pdf, _ = doc_utils.generate_invoice_pdf({"business_name": "Clinic"}, {"items": [{"name": "Fee", "qty": 1, "price": 100}]})
        self.assertTrue(inv_pdf.startswith(b"%PDF"))


class TestV31VaultAndMigration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.parent = pathlib.Path(self.tmp.name) / "owner_parent"
        self.parent.mkdir(parents=True, exist_ok=True)
        self.legacy_dir = pathlib.Path(self.tmp.name) / "legacy_v29"
        self.legacy_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_vault_encrypt_reopen_no_phrase_and_wrong_phrase_safe(self) -> None:
        v = vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        db = database.Database(v.db_path)
        app_rec = db.create_application("V31 Vault App")
        db.record_message("+919876543210", "Secret V31 payload", "sent")
        (v.wa_session_dir / "session_marker.txt").write_text("wa-session-v31", encoding="utf-8")
        db.close()
        rt = v.runtime_dir
        v.lock(save=True)
        self.assertFalse(rt.exists())

        vdir = self.parent / vault_manager.VAULT_FOLDER_NAME
        enc_db = vdir / vault_manager.VAULT_DB_FILE
        meta_path = vdir / vault_manager.VAULT_META_FILE
        self.assertNotIn(b"Secret V31 payload", enc_db.read_bytes())

        phrase_hash = hashlib.sha256(_FAKE_PHRASE.encode("utf-8")).hexdigest().encode("utf-8")
        for f in vdir.rglob("*"):
            if f.is_file():
                blob = f.read_bytes()
                self.assertNotIn(_FAKE_PHRASE.encode("utf-8"), blob)
                self.assertNotIn(phrase_hash, blob)

        meta_before = meta_path.read_bytes()
        with self.assertRaises(vault_manager.VaultUnlockError):
            vault_manager.EncryptedVault.open_or_init(self.parent, _WRONG_PHRASE)
        self.assertEqual(meta_path.read_bytes(), meta_before)

        v2 = vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        self.assertTrue((v2.wa_session_dir / "session_marker.txt").is_file())
        db2 = database.Database(v2.db_path)
        self.assertEqual(db2.get_application(app_rec["id"])["name"], "V31 Vault App")
        db2.close()
        v2.lock(save=True)

    def test_damaged_vault_never_overwritten(self) -> None:
        vdir = self.parent / vault_manager.VAULT_FOLDER_NAME
        vdir.mkdir(parents=True, exist_ok=True)
        meta = vdir / vault_manager.VAULT_META_FILE
        meta.write_text("{broken", encoding="utf-8")
        with self.assertRaises(vault_manager.VaultCorruptedError):
            vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        self.assertEqual(meta.read_text(encoding="utf-8"), "{broken")

    def test_safe_v29_migration(self) -> None:
        legacy_db = self.legacy_dir / "nd_gateway.db"
        conn = sqlite3.connect(str(legacy_db))
        conn.executescript(
            """
            CREATE TABLE applications (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT DEFAULT '', environment TEXT DEFAULT 'production', webhook_url TEXT DEFAULT '', daily_limit INT DEFAULT 1000, rate_limit_per_min INT DEFAULT 60, is_active INT DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
            CREATE TABLE trusted_devices (id TEXT PRIMARY KEY, device_token_hash TEXT);
            INSERT INTO applications (id, name, created_at, updated_at) VALUES ('app_m1', 'Migrated App', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
            INSERT INTO admins (username, password_hash) VALUES ('a', 'h');
            INSERT INTO trusted_devices (id, device_token_hash) VALUES ('d', 'h');
            """
        )
        conn.commit()
        conn.close()
        (self.legacy_dir / "wa_session").mkdir()
        (self.legacy_dir / "wa_session" / "p.dat").write_text("wa", encoding="utf-8")

        v = vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        rep = v.migrate_legacy_v29(self.legacy_dir, remove_legacy_after_verify=True)
        self.assertTrue(rep["migrated"])
        self.assertIn("admins", rep["purged_tables"])
        self.assertIn("trusted_devices", rep["purged_tables"])
        db = database.Database(v.db_path)
        self.assertEqual(db.get_application("app_m1")["name"], "Migrated App")
        db.close()
        v.lock(save=True)

    def test_cloud_missing_and_wrong_secret_fail_closed(self) -> None:
        buf = io.StringIO()
        with patch.object(app_entry, "OPERATING_MODE", "cloud"), \
             patch.object(app_entry, "HOSTED_VAULT_PASSPHRASE", ""), \
             patch.dict(os.environ, {"ND_DATA_DIR": str(self.parent)}, clear=False), \
             redirect_stdout(buf):
            os.environ.pop("ND_VAULT_PASSPHRASE", None)
            self.assertIsNone(app_entry._unlock_startup_vault())
        self.assertIn("ND_VAULT_PASSPHRASE", buf.getvalue())

        # Create vault then fail with wrong secret without modifying metadata
        with patch.object(app_entry, "OPERATING_MODE", "cloud"), \
             patch.dict(os.environ, {"ND_DATA_DIR": str(self.parent), "ND_VAULT_PASSPHRASE": _FAKE_PHRASE}, clear=False):
            v = app_entry._unlock_startup_vault()
            self.assertIsNotNone(v)
            v.lock(save=True)
        meta_path = self.parent / vault_manager.VAULT_FOLDER_NAME / vault_manager.VAULT_META_FILE
        meta_before = meta_path.read_bytes()
        with patch.object(app_entry, "OPERATING_MODE", "cloud"), \
             patch.dict(os.environ, {"ND_DATA_DIR": str(self.parent), "ND_VAULT_PASSPHRASE": _WRONG_PHRASE}, clear=False):
            self.assertIsNone(app_entry._unlock_startup_vault())
        self.assertEqual(meta_path.read_bytes(), meta_before)


class TestV31CloudAuthDiagnosticsAndMessaging(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.hosted_dir = pathlib.Path(self.tmp.name) / "render_data"
        self.hosted_dir.mkdir(parents=True, exist_ok=True)
        self.lock_calls = 0

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_cloud_session_survives_restart_and_logout_is_isolated(self) -> None:
        # Process #1: boot cloud server, sign in Browser A and Browser B
        v1 = vault_manager.EncryptedVault.open_or_init(self.hosted_dir, _FAKE_PHRASE)
        db1 = database.Database(v1.db_path)
        wa1 = whatsapp_service.WhatsAppWebService(session_dir=v1.wa_session_dir, get_setting=db1.get_setting, set_setting=db1.set_settings)
        ctx1 = server.GatewayContext(db=db1, wa=wa1, vault=v1, vault_unlocked=True, on_lock=lambda: setattr(self, "lock_calls", self.lock_calls + 1), operating_mode="cloud")
        srv1 = server.create_server("127.0.0.1", 0, ctx1)
        base1 = f"http://127.0.0.1:{srv1.server_address[1]}"
        threading.Thread(target=srv1.serve_forever, daemon=True).start()
        cj_a = CookieJar()
        cj_b = CookieJar()
        opener_a = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj_a))
        opener_b = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(cj_b))
        try:
            # Diagnostics endpoint exposes non-secret fields only
            st_dg, dg, _ = _http_json(f"{base1}/api/diagnostics")
            self.assertEqual(st_dg, 200)
            self.assertEqual(dg["version"], "3.1.0")
            self.assertEqual(dg["operating_mode"], "cloud")
            self.assertIn("whatsapp", dg)
            self.assertIn("browser_launch_state", dg["whatsapp"])
            self.assertNotIn(_FAKE_PHRASE, json.dumps(dg))

            # Sign in behind simulated Render HTTPS proxy -> verify Secure, HttpOnly, SameSite, Max-Age
            st_la, la, hdrs_a = _http_json(
                f"{base1}/api/admin/auth/cloud-login",
                method="POST",
                body={"passphrase": _FAKE_PHRASE},
                headers={"X-Forwarded-Proto": "https"},
                opener=opener_a,
            )
            self.assertEqual(st_la, 200)
            sc = hdrs_a.get("Set-Cookie") or hdrs_a.get("set-cookie") or ""
            self.assertIn("HttpOnly", sc)
            self.assertIn("SameSite=Lax", sc)
            self.assertIn("Secure", sc)
            self.assertIn("Max-Age=", sc)

            # Extract raw token for simulating cookie replay over local HTTP after restart
            raw_tok = sc.split("nd_wa_session=", 1)[1].split(";", 1)[0]

            # Sign in Browser B over plain HTTP cookie jar
            st_lb, _, _ = _http_json(f"{base1}/api/admin/auth/cloud-login", method="POST", body={"passphrase": _FAKE_PHRASE}, opener=opener_b)
            self.assertEqual(st_lb, 200)

            # Lock endpoint blocked in cloud mode
            st_lk, lk_body, _ = _http_json(f"{base1}/api/admin/auth/lock", method="POST", body={}, opener=opener_b)
            self.assertEqual(st_lk, 403)
            self.assertEqual(lk_body["error"], "cloud_lock_disabled")
            self.assertEqual(self.lock_calls, 0)

            # Verify cloud_sessions table stores ONLY SHA-256 hash, never raw token or phrase
            rows = db1.query_all("SELECT token_hash FROM cloud_sessions")
            self.assertEqual(len(rows), 2)
            for r in rows:
                self.assertNotEqual(r["token_hash"], raw_tok)
                self.assertNotIn(_FAKE_PHRASE, r["token_hash"])

            # Save and simulate Render restart
            wa1.shutdown()
            srv1.shutdown()
            srv1.server_close()
            db1.close()
            v1.lock(save=True)
        except Exception:
            wa1.shutdown()
            srv1.shutdown()
            srv1.server_close()
            db1.close()
            v1.lock(save=True)
            raise

        # Process #2: reopen vault from encrypted disk — Browser A's hashed session survives!
        v2 = vault_manager.EncryptedVault.open_or_init(self.hosted_dir, _FAKE_PHRASE)
        db2 = database.Database(v2.db_path)
        wa2 = whatsapp_service.WhatsAppWebService(session_dir=v2.wa_session_dir, get_setting=db2.get_setting, set_setting=db2.set_settings)
        ctx2 = server.GatewayContext(db=db2, wa=wa2, vault=v2, vault_unlocked=True, operating_mode="cloud")
        srv2 = server.create_server("127.0.0.1", 0, ctx2)
        base2 = f"http://127.0.0.1:{srv2.server_address[1]}"
        threading.Thread(target=srv2.serve_forever, daemon=True).start()
        try:
            st_a_after, a_after, _ = _http_json(
                f"{base2}/api/admin/auth/state",
                headers={"Cookie": f"nd_wa_session={raw_tok}"},
            )
            self.assertEqual(st_a_after, 200)
            self.assertTrue(a_after["authenticated"], "Hashed cloud session must survive Render restart")

            # Logout revokes ONLY Browser A's token; Browser B remains authenticated
            st_lo, _, _ = _http_json(
                f"{base2}/api/admin/auth/logout",
                method="POST",
                body={},
                headers={"Cookie": f"nd_wa_session={raw_tok}"},
            )
            self.assertEqual(st_lo, 200)
            st_a_rev, a_rev, _ = _http_json(
                f"{base2}/api/admin/auth/state",
                headers={"Cookie": f"nd_wa_session={raw_tok}"},
            )
            self.assertEqual(st_a_rev, 200)
            self.assertFalse(a_rev["authenticated"])
            self.assertTrue(a_rev["requires_cloud_signin"])

            st_b_still, b_still, _ = _http_json(f"{base2}/api/admin/auth/state", opener=opener_b)
            self.assertEqual(st_b_still, 200)
            self.assertTrue(b_still["authenticated"])
        finally:
            wa2.shutdown()
            srv2.shutdown()
            srv2.server_close()
            db2.close()
            v2.lock(save=True)

    def test_locked_api_v1_423_and_multipart_idempotency_and_webhooks(self) -> None:
        v = vault_manager.EncryptedVault.open_or_init(self.hosted_dir, _FAKE_PHRASE)
        db = database.Database(v.db_path)
        wa = whatsapp_service.WhatsAppWebService(session_dir=v.wa_session_dir, get_setting=db.get_setting, set_setting=db.set_settings)
        ctx = server.GatewayContext(db=db, wa=wa, vault=v, vault_unlocked=False, operating_mode="local")
        srv = server.create_server("127.0.0.1", 0, ctx)
        base = f"http://127.0.0.1:{srv.server_address[1]}"
        threading.Thread(target=srv.serve_forever, daemon=True).start()
        opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
        p_wh = patch.object(server, "WEBHOOK_DEFAULT_SECRET", "v31-test-wh")
        p_wh.start()
        try:
            st_v1_locked, b_locked, _ = _http_json(f"{base}/api/v1/account/status")
            self.assertEqual(st_v1_locked, 423)
            self.assertEqual(b_locked["error"], "vault_locked")

            # Unlock for API tests
            ctx.vault_unlocked = True
            _http_json(f"{base}/api/admin/auth/state", opener=opener)
            _, app_res, _ = _http_json(f"{base}/api/admin/applications", method="POST", body={"name": "V31 Msg App"}, opener=opener)
            _, k_res, _ = _http_json(f"{base}/api/admin/keys", method="POST", body={"app_id": app_res["application"]["id"], "name": "K1"}, opener=opener)
            key = k_res["plain_api_key"]

            # Multipart PDF + duplicate prevention
            pdf_bytes = b"%PDF-1.4\n%V31\n%%EOF"
            mp_body, mp_ct = _build_multipart(
                {"to": "+919876543210", "caption": "V31 PDF", "idempotency_key": "v31-idem-1"},
                {"file": ("report.pdf", "application/pdf", pdf_bytes)},
            )
            with patch.object(wa, "send_document", return_value={"ok": True, "status": "sent", "sent_at": "2026-12-30T06:00:00Z", "states": {"send_clicked": True}}) as mock_doc:
                r1 = urllib.request.Request(f"{base}/api/v1/documents/send", data=mp_body, headers={"Content-Type": mp_ct, "X-API-Key": key}, method="POST")
                with urllib.request.urlopen(r1, timeout=10) as resp1:
                    self.assertEqual(resp1.status, 200)
                r2 = urllib.request.Request(f"{base}/api/v1/documents/send", data=mp_body, headers={"Content-Type": mp_ct, "X-API-Key": key}, method="POST")
                with urllib.request.urlopen(r2, timeout=10) as resp2:
                    self.assertEqual(resp2.status, 200)
                    self.assertTrue(json.loads(resp2.read().decode("utf-8")).get("duplicate_prevented"))
                self.assertEqual(mock_doc.call_count, 1)

            # Signed inbound webhook
            raw_evt = json.dumps({"event_id": "evt_v31_1", "event": "automation.event"}).encode("utf-8")
            sig = security.sign_webhook_payload("v31-test-wh", raw_evt)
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
        prof = pathlib.Path(self.tmp.name) / "pw_smoke_profile"
        prof.mkdir(parents=True, exist_ok=True)
        kwargs = {"user_data_dir": str(prof), "headless": True, "args": ["--no-sandbox", "--disable-dev-shm-usage"]}
        if channel in ("chrome", "msedge"):
            kwargs["channel"] = channel
        with sync_playwright() as pw:
            ctx = pw.chromium.launch_persistent_context(**kwargs)
            page = ctx.pages[0] if ctx.pages else ctx.new_page()
            page.goto("data:text/html,<h1>V31_OK</h1>", wait_until="domcontentloaded", timeout=15000)
            txt = page.locator("h1").inner_text()
            ctx.close()
        self.assertEqual(txt, "V31_OK")


if __name__ == "__main__":
    unittest.main()
