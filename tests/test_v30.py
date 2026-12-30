"""Comprehensive automated test suite for ND WhatsApp Gateway V30 (3.0.0, source-only).

Uses ONLY fake synthetic test phrases inside isolated temporary directories.
Native Windows dialogs are mocked cleanly for headless CI compatibility.
"""

from __future__ import annotations

import hashlib
import json
import os
import pathlib
import shutil
import sqlite3
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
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

_FAKE_PHRASE = "SyntheticUnitTestPhrase_NotReal_#99!"
_WRONG_PHRASE = "WrongSyntheticPhrase_#00!"


def _build_multipart(fields: dict[str, str], files: dict[str, tuple[str, str, bytes]]) -> tuple[bytes, str]:
    boundary = "----NDV30Boundary7MA4YWxkTrZu0gW"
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


class TestV30ConfigAndStaticSecurity(unittest.TestCase):
    def test_version_is_3_0_0(self) -> None:
        ver = (ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(ver, "3.0.0")
        self.assertEqual(config.APP_VERSION, "3.0.0")

    def test_legacy_auth_ui_and_flags_removed(self) -> None:
        self.assertFalse(config.TRUSTED_DEVICE_AUTH_ENABLED)
        self.assertFalse(config.FIRST_RUN_ACCESS_SETUP_ENABLED)
        self.assertFalse(config.GITHUB_OAUTH_ENABLED)
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        for banned in ("github-login-btn", "access-setup-form", "unlock-form", "lock-device-btn"):
            self.assertNotIn(banned, html, f"Banned element present in index.html: {banned}")
        for banned_js in ("/api/admin/auth/access-setup", "/api/admin/auth/unlock", "/api/admin/access-codes", "/api/admin/auth/devices", "/api/admin/auth/change-password"):
            self.assertNotIn(banned_js, js, f"Legacy auth endpoint referenced in app.js: {banned_js}")
        self.assertIn("lock-vault-btn", html)
        self.assertIn("/api/admin/auth/lock", js)

    def test_deprecated_device_auth_cannot_persist(self) -> None:
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as td:
            p = pathlib.Path(td)
            with self.assertRaises(RuntimeError):
                device_auth.save_local_device_token("tok", runtime_dir=p)
            self.assertIsNone(device_auth.load_local_device_token(runtime_dir=p))
            self.assertFalse((p / ".device_auth.dat").exists())

    def test_whatsapp_no_aggressive_reload(self) -> None:
        src = (ROOT / "whatsapp_service.py").read_text(encoding="utf-8")
        self.assertIn("never aggressively reload", src.lower())
        self.assertIn("poll_incoming_chats", src)

    def test_security_redaction_and_file_validation(self) -> None:
        red = security.redact_secrets("Bearer ndwhatsapp_1234567890SECRET")
        self.assertNotIn("SECRET", red)
        pdf = b"%PDF-1.4\n%test\n%%EOF"
        v, err, _ = file_validation.validate_attachment("Doc.pdf", pdf, "application/pdf")
        self.assertIsNone(err)
        self.assertEqual(v.media_kind, "document")
        _, err_bad, _ = file_validation.validate_attachment("bad.exe", b"MZ\x00\x00", "application/octet-stream")
        self.assertIsNotNone(err_bad)
        inv_pdf, _ = doc_utils.generate_invoice_pdf({"business_name": "Clinic"}, {"items": [{"name": "Fee", "qty": 1, "price": 100}]})
        self.assertTrue(inv_pdf.startswith(b"%PDF"))


class TestV30EncryptedVaultAndMigration(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.parent = pathlib.Path(self.tmp.name) / "owner_parent"
        self.parent.mkdir(parents=True, exist_ok=True)
        self.legacy_dir = pathlib.Path(self.tmp.name) / "legacy_v29_data"
        self.legacy_dir.mkdir(parents=True, exist_ok=True)

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_vault_create_folder_encrypt_reopen_and_no_phrase_stored(self) -> None:
        v = vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        expected_dir = self.parent / vault_manager.VAULT_FOLDER_NAME
        self.assertEqual(v.vault_dir.resolve(), expected_dir.resolve())
        self.assertTrue(expected_dir.is_dir())

        db = database.Database(v.db_path)
        app_rec = db.create_application("Encrypted App")
        db.record_message("+919876543210", "Top secret V30 message", "sent")
        (v.wa_session_dir / "session_marker.txt").write_text("wa-session-secret-marker", encoding="utf-8")
        db.close()

        runtime_dir = v.runtime_dir
        v.lock(save=True)
        self.assertFalse(v.unlocked)
        self.assertFalse(runtime_dir.exists(), "Temp runtime directory must be removed on lock")

        # Verify encrypted files exist and NO plaintext marker / phrase / raw phrase hash appear on disk
        enc_db = expected_dir / vault_manager.VAULT_DB_FILE
        enc_sess = expected_dir / vault_manager.VAULT_SESSION_FILE
        meta_file = expected_dir / vault_manager.VAULT_META_FILE
        self.assertTrue(enc_db.is_file())
        self.assertTrue(enc_sess.is_file())
        self.assertNotIn(b"Top secret V30 message", enc_db.read_bytes())
        self.assertNotIn(b"wa-session-secret-marker", enc_sess.read_bytes())
        self.assertFalse((expected_dir / "nd_gateway.db").exists())

        phrase_sha256 = hashlib.sha256(_FAKE_PHRASE.encode("utf-8")).hexdigest()
        for f in expected_dir.rglob("*"):
            if f.is_file():
                blob = f.read_bytes()
                self.assertNotIn(_FAKE_PHRASE.encode("utf-8"), blob, f"Phrase leaked into {f}")
                self.assertNotIn(phrase_sha256.encode("utf-8"), blob, f"Reusable SHA-256 hash leaked into {f}")

        meta_before = meta_file.read_bytes()
        enc_db_before = enc_db.read_bytes()

        # Wrong phrase must FAIL and NEVER overwrite existing vault files
        with self.assertRaises(vault_manager.VaultUnlockError):
            vault_manager.EncryptedVault.open_or_init(self.parent, _WRONG_PHRASE)
        self.assertEqual(meta_file.read_bytes(), meta_before)
        self.assertEqual(enc_db.read_bytes(), enc_db_before)

        # Correct phrase decrypts DB and WhatsApp session completely
        v2 = vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        self.assertTrue((v2.wa_session_dir / "session_marker.txt").is_file())
        self.assertEqual((v2.wa_session_dir / "session_marker.txt").read_text(encoding="utf-8"), "wa-session-secret-marker")
        db2 = database.Database(v2.db_path)
        self.assertTrue(db2.verify_integrity())
        self.assertEqual(db2.get_application(app_rec["id"])["name"], "Encrypted App")
        msgs, total = db2.list_messages()
        self.assertEqual(total, 1)
        self.assertEqual(msgs[0]["body"], "Top secret V30 message")
        # Obsolete auth tables must NOT exist in SQLite
        tbls = {r["name"] for r in db2.query_all("SELECT name FROM sqlite_master WHERE type='table'")}
        for banned_tbl in ("admins", "admin_sessions", "access_codes", "trusted_devices"):
            self.assertNotIn(banned_tbl, tbls)
        db2.close()
        v2.lock(save=True)

    def test_damaged_vault_is_never_overwritten(self) -> None:
        v_dir = self.parent / vault_manager.VAULT_FOLDER_NAME
        v_dir.mkdir(parents=True, exist_ok=True)
        meta_path = v_dir / vault_manager.VAULT_META_FILE
        meta_path.write_text("{corrupt-json", encoding="utf-8")
        with self.assertRaises(vault_manager.VaultCorruptedError):
            vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        self.assertEqual(meta_path.read_text(encoding="utf-8"), "{corrupt-json")

        # Orphaned encrypted file without metadata must also refuse overwrite
        meta_path.unlink()
        orphan = v_dir / vault_manager.VAULT_DB_FILE
        orphan.write_bytes(b"ORPHAN_CIPHERTEXT")
        with self.assertRaises(vault_manager.VaultCorruptedError):
            vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        self.assertEqual(orphan.read_bytes(), b"ORPHAN_CIPHERTEXT")

    def test_safe_v29_migration_purges_old_auth_and_preserves_data(self) -> None:
        legacy_db = self.legacy_dir / "nd_gateway.db"
        conn = sqlite3.connect(str(legacy_db))
        conn.executescript(
            """
            CREATE TABLE applications (id TEXT PRIMARY KEY, name TEXT UNIQUE NOT NULL, description TEXT DEFAULT '', environment TEXT DEFAULT 'production', webhook_url TEXT DEFAULT '', daily_limit INT DEFAULT 1000, rate_limit_per_min INT DEFAULT 60, is_active INT DEFAULT 1, created_at TEXT NOT NULL, updated_at TEXT NOT NULL);
            CREATE TABLE admins (id INTEGER PRIMARY KEY, username TEXT, password_hash TEXT);
            CREATE TABLE admin_sessions (id INTEGER PRIMARY KEY, token_hash TEXT);
            CREATE TABLE access_codes (id TEXT PRIMARY KEY, code_hash TEXT);
            CREATE TABLE trusted_devices (id TEXT PRIMARY KEY, device_token_hash TEXT);
            INSERT INTO applications (id, name, created_at, updated_at) VALUES ('app_mig1', 'Legacy Project', '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z');
            INSERT INTO admins (username, password_hash) VALUES ('old_admin', 'old_hash');
            INSERT INTO access_codes (id, code_hash) VALUES ('ac_1', 'old_code_hash');
            INSERT INTO trusted_devices (id, device_token_hash) VALUES ('dev_1', 'old_dev_hash');
            """
        )
        conn.commit()
        conn.close()
        (self.legacy_dir / ".device_auth.dat").write_text("legacy", encoding="utf-8")
        (self.legacy_dir / "wa_session").mkdir()
        (self.legacy_dir / "wa_session" / "profile.dat").write_text("legacy-wa-profile", encoding="utf-8")

        v = vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        rep = v.migrate_legacy_v29(self.legacy_dir, remove_legacy_after_verify=True)
        self.assertTrue(rep["migrated"])
        self.assertTrue(rep["db_migrated"])
        self.assertTrue(rep["legacy_removed"])
        self.assertIn("trusted_devices", rep["purged_tables"])
        self.assertIn("access_codes", rep["purged_tables"])
        self.assertIn("admins", rep["purged_tables"])
        self.assertIsNotNone(rep["backup_file"])
        self.assertFalse(legacy_db.exists())
        self.assertFalse((self.legacy_dir / ".device_auth.dat").exists())

        db = database.Database(v.db_path)
        self.assertEqual(db.get_application("app_mig1")["name"], "Legacy Project")
        tbls = {r["name"] for r in db.query_all("SELECT name FROM sqlite_master WHERE type='table'")}
        self.assertNotIn("trusted_devices", tbls)
        self.assertNotIn("access_codes", tbls)
        self.assertNotIn("admins", tbls)
        self.assertTrue((v.wa_session_dir / "profile.dat").is_file())
        db.close()
        v.lock(save=True)

    def test_startup_dialog_cancel_aborts_without_creating_vault(self) -> None:
        with patch.object(app_entry, "OPERATING_MODE", "local"), \
             patch.object(app_entry, "prompt_private_phrase", return_value=None):
            self.assertIsNone(app_entry._unlock_startup_vault())

        with patch.object(app_entry, "OPERATING_MODE", "local"), \
             patch.object(app_entry, "prompt_private_phrase", return_value=_FAKE_PHRASE), \
             patch.object(app_entry, "pick_vault_parent_folder", return_value=None):
            self.assertIsNone(app_entry._unlock_startup_vault())
        self.assertFalse((self.parent / vault_manager.VAULT_FOLDER_NAME).exists())

    def test_startup_dialog_and_last_folder_preference(self) -> None:
        prefs_file = pathlib.Path(self.tmp.name) / "ui_prefs.json"
        with patch.object(vault_manager, "_prefs_path", return_value=prefs_file), \
             patch.object(app_entry, "OPERATING_MODE", "local"), \
             patch.object(app_entry, "LEGACY_V29_DATA_DIR", pathlib.Path(self.tmp.name) / "missing_legacy"), \
             patch.object(app_entry, "prompt_private_phrase", return_value=_FAKE_PHRASE), \
             patch.object(app_entry, "pick_vault_parent_folder", return_value=str(self.parent)):
            v = app_entry._unlock_startup_vault()
            self.assertIsNotNone(v)
            v.lock(save=True)
        # Non-secret preference saves ONLY last_parent_folder, never phrase or hash
        prefs_raw = prefs_file.read_text(encoding="utf-8")
        self.assertIn("last_parent_folder", prefs_raw)
        self.assertNotIn(_FAKE_PHRASE, prefs_raw)
        self.assertNotIn(hashlib.sha256(_FAKE_PHRASE.encode("utf-8")).hexdigest(), prefs_raw)

    def test_stale_dead_pid_runtime_dir_cleanup(self) -> None:
        stale = pathlib.Path(tempfile.gettempdir()) / f"{vault_manager.TEMP_PREFIX}stale_test_v30"
        stale.mkdir(parents=True, exist_ok=True)
        (stale / vault_manager.ACTIVE_MARKER_FILE).write_text(json.dumps({"pid": 999999}), encoding="utf-8")
        cleaned = vault_manager.cleanup_stale_runtime_dirs()
        self.assertGreaterEqual(cleaned, 1)
        self.assertFalse(stale.exists())

    def test_cloud_mode_fails_closed_without_passphrase(self) -> None:
        import io
        from contextlib import redirect_stdout
        buf = io.StringIO()
        with patch.object(app_entry, "OPERATING_MODE", "cloud"), \
             patch.object(app_entry, "HOSTED_VAULT_PASSPHRASE", ""), \
             patch.dict(os.environ, {"ND_DATA_DIR": str(self.parent)}, clear=False), \
             redirect_stdout(buf):
            res = app_entry._unlock_startup_vault()
        self.assertIsNone(res)
        out = buf.getvalue()
        self.assertIn("ND_VAULT_PASSPHRASE", out)
        self.assertNotIn("ND_DATA_DIR.", out)


class TestV30ServerAndAPI(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.parent = pathlib.Path(self.tmp.name)
        self.vault = vault_manager.EncryptedVault.open_or_init(self.parent, _FAKE_PHRASE)
        self.db = database.Database(self.vault.db_path)
        self.wa = whatsapp_service.WhatsAppWebService(
            session_dir=self.vault.wa_session_dir,
            get_setting=self.db.get_setting,
            set_setting=self.db.set_settings,
        )
        self.ctx = server.GatewayContext(db=self.db, wa=self.wa, vault=self.vault, vault_unlocked=False)
        self.httpd = server.create_server("127.0.0.1", 0, self.ctx)
        self.base = f"http://127.0.0.1:{self.httpd.server_address[1]}"
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)
        self.thread.start()
        self.p_wh_sec = patch.object(server, "WEBHOOK_DEFAULT_SECRET", "v30-test-wh-secret")
        self.p_wh_sec.start()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

    def tearDown(self) -> None:
        self.p_wh_sec.stop()
        self.wa.shutdown()
        self.httpd.shutdown()
        self.httpd.server_close()
        self.db.close()
        if self.vault.unlocked:
            self.vault.lock(save=True)
        self.tmp.cleanup()

    def test_locked_by_default_and_legacy_routes_410(self) -> None:
        st, h, _ = _http_json(f"{self.base}/api/health")
        self.assertEqual(st, 200)
        self.assertEqual(h["version"], "3.0.0")

        # When vault_unlocked is False, state reports locked and dashboard endpoints return 423
        st_s, s, _ = _http_json(f"{self.base}/api/admin/auth/state", opener=self.opener)
        self.assertEqual(st_s, 200)
        self.assertTrue(s["vault_locked"])
        self.assertFalse(s["authenticated"])

        st_d, _, _ = _http_json(f"{self.base}/api/admin/dashboard", opener=self.opener)
        self.assertEqual(st_d, 423)

        st_v1, v1_body, _ = _http_json(f"{self.base}/api/v1/account/status")
        self.assertEqual(st_v1, 423)
        self.assertEqual(v1_body["error"], "vault_locked")

        # Every legacy auth/bypass route must return 410 Gone
        for ep, meth in (
            ("/api/admin/auth/access-setup", "POST"),
            ("/api/admin/auth/setup", "POST"),
            ("/api/admin/auth/login", "POST"),
            ("/api/admin/auth/unlock", "POST"),
            ("/api/admin/auth/revoke-device", "POST"),
            ("/api/admin/auth/change-password", "POST"),
            ("/api/admin/auth/devices", "GET"),
            ("/api/admin/access-codes", "GET"),
            ("/api/admin/auth/github/start", "GET"),
            ("/api/admin/auth/github/callback", "GET"),
        ):
            code, _, _ = _http_json(f"{self.base}{ep}", method=meth, body={} if meth == "POST" else None, opener=self.opener)
            self.assertEqual(code, 410, f"Expected 410 for legacy endpoint {meth} {ep}")

    def test_full_unlocked_api_keys_multipart_inbox_webhooks_and_lock(self) -> None:
        # Simulate completed native startup unlock
        self.ctx.vault_unlocked = True
        st_s, s, hdrs = _http_json(f"{self.base}/api/admin/auth/state", opener=self.opener)
        self.assertEqual(st_s, 200)
        self.assertFalse(s["vault_locked"])
        self.assertTrue(s["authenticated"])
        set_cookie = hdrs.get("Set-Cookie") or hdrs.get("set-cookie") or ""
        self.assertNotIn("Max-Age=", set_cookie, "Session cookie must be ephemeral (no Max-Age)")

        # Vault status + snapshot + encrypted backup
        st_vs, vs, _ = _http_json(f"{self.base}/api/admin/vault/status", opener=self.opener)
        self.assertEqual(st_vs, 200)
        self.assertEqual(vs["vault"]["cipher"], "AES-256-GCM")
        self.assertNotIn(_FAKE_PHRASE, json.dumps(vs))

        st_sv, sv, _ = _http_json(f"{self.base}/api/admin/vault/save", method="POST", body={}, opener=self.opener)
        self.assertEqual(st_sv, 200)
        self.assertIn(vault_manager.VAULT_DB_FILE, sv["saved_files"])

        # API Key create -> validate -> regenerate -> revoke
        _, app_res, _ = _http_json(f"{self.base}/api/admin/applications", method="POST", body={"name": "V30 App"}, opener=self.opener)
        _, k_res, _ = _http_json(f"{self.base}/api/admin/keys", method="POST", body={"app_id": app_res["application"]["id"], "name": "Key1"}, opener=self.opener)
        key1 = k_res["plain_api_key"]
        key_id = k_res["key"]["id"]

        st_ok, acc, _ = _http_json(f"{self.base}/api/v1/account/status", headers={"X-API-Key": key1})
        self.assertEqual(st_ok, 200)
        self.assertIn("request_id", acc)

        st_rg, rg, _ = _http_json(f"{self.base}/api/admin/keys/{key_id}/regenerate", method="POST", body={}, opener=self.opener)
        self.assertEqual(st_rg, 200)
        key2 = rg["plain_api_key"]
        st_old, _, _ = _http_json(f"{self.base}/api/v1/account/status", headers={"X-API-Key": key1})
        self.assertEqual(st_old, 401)

        # Multipart PDF upload & idempotency & Inbox record
        pdf_bytes = b"%PDF-1.4\n%V30 test pdf\n%%EOF"
        mp_body, mp_ct = _build_multipart(
            {"to": "+919876543210", "caption": "V30 PDF", "idempotency_key": "v30-mp-1"},
            {"file": ("v30.pdf", "application/pdf", pdf_bytes)},
        )
        with patch.object(self.wa, "send_document", return_value={"ok": True, "status": "sent", "sent_at": "2026-12-29T18:00:00Z", "states": {"send_clicked": True}}) as mock_doc:
            req = urllib.request.Request(f"{self.base}/api/v1/documents/send", data=mp_body, headers={"Content-Type": mp_ct, "X-API-Key": key2}, method="POST")
            with urllib.request.urlopen(req, timeout=10) as resp:
                self.assertEqual(resp.status, 200)
            req2 = urllib.request.Request(f"{self.base}/api/v1/documents/send", data=mp_body, headers={"Content-Type": mp_ct, "X-API-Key": key2}, method="POST")
            with urllib.request.urlopen(req2, timeout=10) as resp2:
                self.assertEqual(resp2.status, 200)
                self.assertTrue(json.loads(resp2.read().decode("utf-8")).get("duplicate_prevented"))
            self.assertEqual(mock_doc.call_count, 1)

        st_ib, ib, _ = _http_json(f"{self.base}/api/admin/inbox/conversations", opener=self.opener)
        self.assertEqual(st_ib, 200)
        self.assertEqual(len(ib["conversations"]), 1)

        # Signed inbound webhook check
        raw_evt = json.dumps({"event_id": "evt_v30_1", "event": "automation.event"}).encode("utf-8")
        good_sig = security.sign_webhook_payload("v30-test-wh-secret", raw_evt)
        req_wh = urllib.request.Request(f"{self.base}/api/v1/webhooks/inbound", data=raw_evt, headers={"Content-Type": "application/json", "X-ND-Signature-256": good_sig}, method="POST")
        with urllib.request.urlopen(req_wh, timeout=5) as rwh:
            self.assertEqual(rwh.status, 200)

        # Encrypted backup download must be ciphertext (not plaintext SQLite header)
        req_bkp = urllib.request.Request(f"{self.base}/api/admin/backup", method="GET")
        with self.opener.open(req_bkp, timeout=10) as rb:
            bkp_bytes = rb.read()
            self.assertFalse(bkp_bytes.startswith(b"SQLite format 3"))
            self.assertGreater(len(bkp_bytes), 32)

        # Lock endpoint clears in-memory session & locks vault immediately
        st_lk, lk, _ = _http_json(f"{self.base}/api/admin/auth/lock", method="POST", body={}, opener=self.opener)
        self.assertEqual(st_lk, 200)
        self.assertTrue(lk["vault_locked"])
        st_after, _, _ = _http_json(f"{self.base}/api/admin/dashboard", opener=self.opener)
        self.assertEqual(st_after, 423)


class TestV30CloudAndRenderStartup(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.hosted_dir = pathlib.Path(self.tmp.name) / "render_data"
        self.hosted_dir.mkdir(parents=True, exist_ok=True)
        self.lock_calls = 0

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_render_mode_detection(self) -> None:
        with patch.dict(os.environ, {"RENDER": "true"}, clear=False):
            os.environ.pop("ND_MODE", None)
            self.assertEqual(config._detect_operating_mode(), "cloud")

    def test_cloud_init_reopen_wrong_secret_preserves_vault(self) -> None:
        # First startup creates new encrypted vault (no Windows dialog called)
        with patch.object(app_entry, "OPERATING_MODE", "cloud"), \
             patch.object(app_entry, "prompt_private_phrase", side_effect=AssertionError("Must not open desktop dialog")), \
             patch.object(app_entry, "pick_vault_parent_folder", side_effect=AssertionError("Must not open folder picker")), \
             patch.dict(os.environ, {"ND_DATA_DIR": str(self.hosted_dir), "ND_VAULT_PASSPHRASE": _FAKE_PHRASE}, clear=False):
            v1 = app_entry._unlock_startup_vault()
            self.assertIsNotNone(v1)
            db = database.Database(v1.db_path)
            db.create_application("Hosted Render App")
            db.close()
            v1.lock(save=True)

        meta_path = self.hosted_dir / vault_manager.VAULT_FOLDER_NAME / vault_manager.VAULT_META_FILE
        meta_before = meta_path.read_bytes()

        # Wrong secret fails closed and NEVER overwrites existing vault
        with patch.object(app_entry, "OPERATING_MODE", "cloud"), \
             patch.dict(os.environ, {"ND_DATA_DIR": str(self.hosted_dir), "ND_VAULT_PASSPHRASE": _WRONG_PHRASE}, clear=False):
            self.assertIsNone(app_entry._unlock_startup_vault())
        self.assertEqual(meta_path.read_bytes(), meta_before)

        # Correct secret reopens existing vault intact
        with patch.object(app_entry, "OPERATING_MODE", "cloud"), \
             patch.dict(os.environ, {"ND_DATA_DIR": str(self.hosted_dir), "ND_VAULT_PASSPHRASE": _FAKE_PHRASE}, clear=False):
            v2 = app_entry._unlock_startup_vault()
            self.assertIsNotNone(v2)
            db2 = database.Database(v2.db_path)
            apps = db2.list_applications()
            self.assertEqual(len(apps), 1)
            self.assertEqual(apps[0]["name"], "Hosted Render App")
            db2.close()
            v2.lock(save=True)

    def test_cloud_auth_signin_logout_and_lock_protection(self) -> None:
        vault = vault_manager.EncryptedVault.open_or_init(self.hosted_dir, _FAKE_PHRASE)
        db = database.Database(vault.db_path)
        wa = whatsapp_service.WhatsAppWebService(
            session_dir=vault.wa_session_dir,
            get_setting=db.get_setting,
            set_setting=db.set_settings,
        )

        def _fake_on_lock() -> None:
            self.lock_calls += 1

        ctx = server.GatewayContext(
            db=db,
            wa=wa,
            vault=vault,
            vault_unlocked=True,
            on_lock=_fake_on_lock,
            operating_mode="cloud",
        )
        httpd = server.create_server("127.0.0.1", 0, ctx)
        base = f"http://127.0.0.1:{httpd.server_address[1]}"
        t = threading.Thread(target=httpd.serve_forever, daemon=True)
        t.start()
        try:
            opener_a = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))
            opener_b = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(CookieJar()))

            # Health reports cloud mode + unlocked
            st_h, h, _ = _http_json(f"{base}/api/health")
            self.assertEqual(st_h, 200)
            self.assertEqual(h["mode"], "cloud")
            self.assertTrue(h["vault_unlocked"])

            # Unauthenticated browser does NOT auto-authenticate in cloud mode
            st_s0, s0, _ = _http_json(f"{base}/api/admin/auth/state", opener=opener_a)
            self.assertEqual(st_s0, 200)
            self.assertFalse(s0["vault_locked"])
            self.assertFalse(s0["authenticated"])
            self.assertTrue(s0["requires_cloud_signin"])
            self.assertEqual(s0["mode"], "cloud")

            # Wrong passphrase rejected
            st_bad, _, _ = _http_json(
                f"{base}/api/admin/auth/cloud-login",
                method="POST",
                body={"passphrase": _WRONG_PHRASE},
                opener=opener_a,
            )
            self.assertEqual(st_bad, 403)

            # Correct passphrase signs in browser A (session-only cookie, no Max-Age)
            st_ok, ok_a, hdrs_a = _http_json(
                f"{base}/api/admin/auth/cloud-login",
                method="POST",
                body={"passphrase": _FAKE_PHRASE},
                opener=opener_a,
            )
            self.assertEqual(st_ok, 200)
            self.assertTrue(ok_a["authenticated"])
            cookie_a = hdrs_a.get("Set-Cookie") or hdrs_a.get("set-cookie") or ""
            self.assertNotIn("Max-Age=", cookie_a)

            # Browser B signs in separately
            st_b, _, _ = _http_json(
                f"{base}/api/admin/auth/cloud-login",
                method="POST",
                body={"passphrase": _FAKE_PHRASE},
                opener=opener_b,
            )
            self.assertEqual(st_b, 200)

            # Browser A tries /api/admin/auth/lock -> blocked with 403, server stays alive!
            st_lk, lk_body, _ = _http_json(f"{base}/api/admin/auth/lock", method="POST", body={}, opener=opener_a)
            self.assertEqual(st_lk, 403)
            self.assertEqual(lk_body["error"], "cloud_lock_disabled")
            self.assertTrue(ctx.vault_unlocked)
            self.assertEqual(self.lock_calls, 0)

            # Browser A logs out -> ONLY browser A session ends; shared vault & browser B stay alive!
            st_lo, lo_body, _ = _http_json(f"{base}/api/admin/auth/logout", method="POST", body={}, opener=opener_a)
            self.assertEqual(st_lo, 200)
            self.assertFalse(lo_body["vault_locked"])
            self.assertTrue(ctx.vault_unlocked)
            self.assertEqual(self.lock_calls, 0)

            # Refreshing browser A does NOT silently re-authenticate
            st_a2, a2, _ = _http_json(f"{base}/api/admin/auth/state", opener=opener_a)
            self.assertEqual(st_a2, 200)
            self.assertFalse(a2["authenticated"])
            self.assertTrue(a2["requires_cloud_signin"])

            # Browser B is still authenticated
            st_b2, b2, _ = _http_json(f"{base}/api/admin/auth/state", opener=opener_b)
            self.assertEqual(st_b2, 200)
            self.assertTrue(b2["authenticated"])
        finally:
            wa.shutdown()
            httpd.shutdown()
            httpd.server_close()
            db.close()
            vault.lock(save=True)

    def test_frontend_has_no_unconditional_windows_lock_copy(self) -> None:
        html = (ROOT / "static/index.html").read_text(encoding="utf-8")
        js = (ROOT / "static/app.js").read_text(encoding="utf-8")
        self.assertNotIn("native startup dialog", html.lower())
        self.assertIn("cloud-login-form", html)
        self.assertIn("/api/admin/auth/cloud-login", js)
        self.assertIn("requires_cloud_signin", js)
        self.assertIn(".onrender\\.com", js)
        self.assertIn("else if (res.status === 401", js)


if __name__ == "__main__":
    unittest.main()
