"""ND WhatsApp Gateway V33 (3.3.0) Automated Test Suite.

Categories are strictly separated:
1. Unit Tests (no network, no browser)
2. Mocked Integration Tests (real HTTP server + real encrypted vault + mocked WA service)
3. Real Local Browser Tests (actual Playwright Chromium persistent launch on a local HTML page)

Note: Genuine live WhatsApp Web mobile QR authentication is NOT performed in automated tests
and MUST be reported as NOT VERIFIED without an authorized WhatsApp mobile account.
"""

from __future__ import annotations

import base64
import json
import os
import pathlib
import re
import socket
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from http.server import ThreadingHTTPServer

import config
from database import Database
from file_validation import validate_attachment
from security import hash_token
from server import GatewayContext, SessionPersistenceError, make_handler
from vault_manager import EncryptedVault
from whatsapp_service import (
    WhatsAppWebService,
    _get_playwright_version,
    classify_auth_signals,
    detect_available_browser,
)

REPO_ROOT = pathlib.Path(__file__).resolve().parent.parent


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


def _http_req(
    base_url: str,
    method: str,
    path: str,
    *,
    body: dict | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[int, dict, dict[str, str]]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req_hdrs = {"Content-Type": "application/json"}
    if headers:
        req_hdrs.update(headers)
    req = urllib.request.Request(f"{base_url}{path}", data=data, headers=req_hdrs, method=method)
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            raw = resp.read().decode("utf-8", errors="ignore")
            hdrs = {k.lower(): v for k, v in resp.headers.items()}
            return int(resp.status), json.loads(raw) if raw else {}, hdrs
    except urllib.error.HTTPError as e:
        raw = e.read().decode("utf-8", errors="ignore")
        hdrs = {k.lower(): v for k, v in e.headers.items()}
        try:
            payload = json.loads(raw) if raw else {}
        except Exception:
            payload = {"raw": raw}
        return int(e.code), payload, hdrs


class _FakeWA:
    """Deterministic fake WA service for mocked integration tests (NEVER claims live WA)."""

    def __init__(self, session_dir: pathlib.Path) -> None:
        self.session_dir = session_dir
        self.sent_texts: list[dict] = []
        self.sent_docs: list[dict] = []
        self._seq = 1

    def get_status(self, include_qr: bool = True) -> dict:
        return {
            "connection_status": "connected",
            "auth_state": "connected",
            "state_seq": self._seq,
            "connected": True,
            "worker_alive": True,
            "browser_engine_ready": True,
            "qr_data_url": None,
            "events": [],
        }

    def get_diagnostics(self, probe_network: bool = False) -> dict:
        return {
            "browser_engine_ready": True,
            "playwright_installed": True,
            "playwright_version": _get_playwright_version(),
            "chromium_launch_result": "ok",
            "context_health": "ok",
            "whatsapp_navigation_status": "ok",
            "whatsapp_connection_status": "connected",
            "auth_state": "connected",
            "state_seq": self._seq,
            "auth_signals": {"has_pane_side": True, "chat_row_count": 3},
            "worker_alive": True,
            "last_error": None,
            "stages": {},
        }

    def is_connected(self) -> bool:
        return True

    def send_message(self, phone: str, text: str) -> dict:
        self.sent_texts.append({"phone": phone, "text": text})
        return {"ok": True, "status": "sent", "provider_message_id": "mock_txt_1"}

    def send_document(self, phone: str, file_path: str, filename: str, caption: str = "", mime_type: str = "", **kwargs) -> dict:
        self.sent_docs.append({"phone": phone, "filename": filename, "caption": caption, "mime_type": mime_type})
        return {"ok": True, "status": "sent", "provider_message_id": "mock_doc_1"}

    def heal_session(self) -> dict:
        return {"ok": True, "action": "kept_healthy", "status": self.get_status()}

    def shutdown(self) -> None:
        pass


class _FailingPersistVault:
    """Vault wrapper whose save_encrypted_db() fails on demand to verify rollback & 503."""

    def __init__(self, inner: EncryptedVault) -> None:
        self._inner = inner
        self.fail_next = False
        self.save_calls = 0

    def verify_phrase(self, phrase: str) -> bool:
        return self._inner.verify_phrase(phrase)

    def get_public_status(self) -> dict:
        return self._inner.get_public_status()

    def save_encrypted_db(self) -> dict:
        self.save_calls += 1
        if self.fail_next:
            raise OSError("Simulated disk full error during AES-256-GCM save")
        return self._inner.save_encrypted_db()

    def save_encrypted(self) -> dict:
        return self.save_encrypted_db()


class V33UnitTests(unittest.TestCase):
    """Category 1: Pure unit tests (no network, no browser)."""

    def test_01_version_and_playwright_docker_alignment(self) -> None:
        ver = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(ver, "3.3.0")
        self.assertEqual(config.APP_VERSION, "3.3.0")
        req = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
        df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        m_req = re.search(r"^playwright==([0-9.]+)", req, re.M)
        m_df = re.search(r"mcr\.microsoft\.com/playwright/python:v([0-9.]+)-", df)
        self.assertIsNotNone(m_req)
        self.assertIsNotNone(m_df)
        self.assertEqual(m_req.group(1), m_df.group(1))

    def test_02_nd_no_browser_only_controls_webbrowser_open(self) -> None:
        app_src = (REPO_ROOT / "app.py").read_text(encoding="utf-8")
        wa_src = (REPO_ROOT / "whatsapp_service.py").read_text(encoding="utf-8")
        self.assertIn("ND_NO_BROWSER", app_src)
        self.assertIn("webbrowser.open", app_src)
        self.assertNotIn("ND_NO_BROWSER", wa_src)

    def test_03_multi_signal_auth_classifier_all_states(self) -> None:
        self.assertEqual(classify_auth_signals({"browser_closed": True}), "browser_error")
        self.assertEqual(classify_auth_signals({"network_error": True}), "network_error")
        self.assertEqual(classify_auth_signals({"has_qr_canvas": True}), "qr_required")
        self.assertEqual(classify_auth_signals({"has_qr_reload": True}), "qr_expired")
        self.assertEqual(classify_auth_signals({"has_logged_out_signal": True}), "logged_out")
        # QR disappearance alone must NEVER classify as 'connected'
        self.assertEqual(
            classify_auth_signals({}, qr_ever_shown=True, prev_auth_state="qr_required"),
            "qr_scanned",
        )
        # Pre-QR startup progress bar is 'loading', NOT 'syncing' or 'connected'
        self.assertEqual(
            classify_auth_signals({"has_progress_bar": True}, qr_ever_shown=False, prev_auth_state="loading"),
            "loading",
        )
        # Post-QR progress bar is 'syncing'
        self.assertEqual(
            classify_auth_signals({"has_progress_bar": True}, qr_ever_shown=True, prev_auth_state="authenticating"),
            "syncing",
        )
        # Structural language-independent landmarks (zero English text) -> 'connected'
        self.assertEqual(
            classify_auth_signals(
                {"has_pane_side": True, "has_search_input": True, "chat_row_count": 5},
                qr_ever_shown=True,
                prev_auth_state="syncing",
            ),
            "connected",
        )

    def test_04_state_seq_monotonic_and_frontend_stale_guard(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wa = WhatsAppWebService(session_dir=pathlib.Path(td))
            s1 = wa.get_status()["state_seq"]
            wa._set_state(connection_status="starting")
            s2 = wa.get_status()["state_seq"]
            wa._set_state(connection_status="qr_ready", qr_data_url="data:image/png;base64,AA==")
            s3 = wa.get_status()["state_seq"]
            self.assertLess(s1, s2)
            self.assertLess(s2, s3)
            self.assertEqual(wa.get_status()["auth_state"], "qr_required")
        js = (REPO_ROOT / "static" / "app.js").read_text(encoding="utf-8")
        self.assertIn("_waPollSeq", js)
        self.assertIn("_lastWaSeq", js)
        self.assertIn("AbortController", js)


class V33MockedIntegrationTests(unittest.TestCase):
    """Category 2: Mocked integration tests (real HTTP + encrypted vault + fake WA)."""

    def _start_cloud_server(self, parent_dir: pathlib.Path, phrase: str = "TestOnlyPhrase!2026"):
        vault = EncryptedVault.open_or_init(parent_dir, phrase, allow_init=True)
        wrapped = _FailingPersistVault(vault)
        db = Database(vault.runtime_dir / "nd_gateway.db")
        wa = _FakeWA(vault.runtime_dir / "wa_session")
        ctx = GatewayContext(db=db, wa=wa, vault=wrapped, vault_unlocked=True, operating_mode="cloud")
        port = _free_port()
        srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctx))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, f"http://127.0.0.1:{port}", ctx, vault, wrapped, db, wa

    def test_05_cloud_login_persistence_failure_rolls_back_and_returns_503(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv, base, ctx, vault, wrapped, db, _ = self._start_cloud_server(pathlib.Path(td))
            try:
                # 1. Valid login succeeds & persists durably
                st, data, hdrs = _http_req(
                    base,
                    "POST",
                    "/api/admin/auth/cloud-login",
                    body={"passphrase": "TestOnlyPhrase!2026"},
                    headers={"X-Forwarded-Proto": "https, http"},
                )
                self.assertEqual(st, 200)
                self.assertTrue(data["ok"])
                cookie = hdrs.get("set-cookie", "")
                self.assertIn("HttpOnly", cookie)
                self.assertIn("SameSite=Lax", cookie)
                self.assertIn("Secure", cookie)
                self.assertIn("Path=/", cookie)
                self.assertIn("Max-Age=", cookie)
                tok = cookie.split(";", 1)[0]

                # 2. Multi-tab auth/state reuses valid cookie without issuing a conflicting Set-Cookie
                st2, d2, h2 = _http_req(base, "GET", "/api/admin/auth/state", headers={"Cookie": tok})
                self.assertEqual(st2, 200)
                self.assertTrue(d2["authenticated"])
                self.assertNotIn("set-cookie", h2)

                # 3. Persistence failure during login MUST roll back session & return 503 with NO Set-Cookie
                wrapped.fail_next = True
                sessions_before = len(ctx._sessions)
                st3, d3, h3 = _http_req(
                    base,
                    "POST",
                    "/api/admin/auth/cloud-login",
                    body={"passphrase": "TestOnlyPhrase!2026"},
                )
                self.assertEqual(st3, 503)
                self.assertEqual(d3.get("error"), "session_persistence_failed")
                self.assertNotIn("set-cookie", h3)
                self.assertEqual(len(ctx._sessions), sessions_before)

                # 4. Persistence failure during logout MUST return 503 with durable_revoked=False
                st4, d4, h4 = _http_req(base, "POST", "/api/admin/auth/logout", headers={"Cookie": tok})
                self.assertEqual(st4, 503)
                self.assertFalse(d4.get("durable_revoked"))
                self.assertIn("Max-Age=0", h4.get("set-cookie", ""))
                wrapped.fail_next = False
            finally:
                srv.shutdown()
                srv.server_close()
                db.close()
                vault.lock(save=False)

    def test_06_session_restore_after_restart_and_expiry(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            srv, base, ctx, vault, _, db, _ = self._start_cloud_server(p)
            try:
                st, _, hdrs = _http_req(base, "POST", "/api/admin/auth/cloud-login", body={"passphrase": "TestOnlyPhrase!2026"})
                self.assertEqual(st, 200)
                raw_tok = hdrs["set-cookie"].split(";", 1)[0].split("=", 1)[1]
                # Create an expired token directly in DB
                exp_iso = (datetime.now(timezone.utc) - timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
                with db._lock:
                    db._conn.execute(
                        "INSERT INTO cloud_sessions (token_hash, created_at, expires_at) VALUES (?, ?, ?)",
                        (hash_token("expired_tok_v33"), exp_iso, exp_iso),
                    )
                    db._conn.commit()
                self.assertIsNone(ctx.get_memory_session("expired_tok_v33"))
            finally:
                srv.shutdown()
                srv.server_close()
                db.close()
                vault.lock(save=False)

            # Simulate process restart: new EncryptedVault + new Database + empty memory cache
            v2 = EncryptedVault.open_or_init(p, "TestOnlyPhrase!2026", allow_init=False)
            db2 = Database(v2.runtime_dir / "nd_gateway.db")
            ctx2 = GatewayContext(db=db2, wa=_FakeWA(v2.runtime_dir / "wa_session"), vault=v2, vault_unlocked=True, operating_mode="cloud")
            try:
                self.assertIsNotNone(ctx2.get_memory_session(raw_tok))
                self.assertTrue(ctx2.delete_memory_session(raw_tok))
                self.assertIsNone(ctx2.get_memory_session(raw_tok))
            finally:
                db2.close()
                v2.lock(save=False)

    def test_07_diagnostics_non_secret_and_mode_separation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv, base, _, vault, _, db, _ = self._start_cloud_server(pathlib.Path(td))
            try:
                st, d, _ = _http_req(base, "GET", "/api/diagnostics")
                self.assertEqual(st, 200)
                self.assertEqual(d["version"], "3.3.0")
                self.assertEqual(d["operating_mode"], "cloud")
                self.assertIn("session_persistence", d)
                self.assertIn("render_config", d)
                self.assertIn("nd_no_browser", d["render_config"])
                self.assertIn("auth_state", d["whatsapp"])
                self.assertIn("state_seq", d["whatsapp"])
                raw_dump = json.dumps(d)
                self.assertNotIn("TestOnlyPhrase!2026", raw_dump)
                self.assertNotIn("ndwhatsapp_", raw_dump)
                # Cloud mode must refuse shared vault lock from browser
                st_l, d_l, _ = _http_req(base, "POST", "/api/admin/auth/lock")
                self.assertEqual(st_l, 403)
                self.assertEqual(d_l.get("error"), "cloud_lock_disabled")
            finally:
                srv.shutdown()
                srv.server_close()
                db.close()
                vault.lock(save=False)

    def test_08_api_text_and_attachment_validation(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv, base, ctx, vault, _, db, wa = self._start_cloud_server(pathlib.Path(td))
            try:
                st, _, hdrs = _http_req(base, "POST", "/api/admin/auth/cloud-login", body={"passphrase": "TestOnlyPhrase!2026"})
                self.assertEqual(st, 200)
                tok = hdrs["set-cookie"].split(";", 1)[0]
                _, app_res, _ = _http_req(base, "POST", "/api/admin/applications", body={"name": "V33 Test App"}, headers={"Cookie": tok})
                app_id = app_res["application"]["id"]
                _, key_res, _ = _http_req(base, "POST", "/api/admin/keys", body={"app_id": app_id, "name": "CI Key"}, headers={"Cookie": tok})
                api_key = key_res["plain_api_key"]
                api_hdr = {"Authorization": f"Bearer {api_key}"}

                # Text send
                st_t, d_t, _ = _http_req(base, "POST", "/api/v1/messages/send", body={"to": "919999999999", "message": "Hello V33"}, headers=api_hdr)
                self.assertEqual(st_t, 200, d_t)
                self.assertEqual(len(wa.sent_texts), 1)

                # Image attachment (1x1 PNG)
                png_b64 = base64.b64encode(
                    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc`\x00\x00\x00\x02\x00\x01\xe2!\xbc3\x00\x00\x00\x00IEND\xaeB`\x82"
                ).decode("ascii")
                st_i, _, _ = _http_req(
                    base,
                    "POST",
                    "/api/v1/documents/send",
                    body={"to": "919999999999", "filename": "test.png", "mime_type": "image/png", "file_base64": png_b64},
                    headers=api_hdr,
                )
                self.assertEqual(st_i, 200)

                # PDF attachment
                pdf_bytes = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
                st_p, _, _ = _http_req(
                    base,
                    "POST",
                    "/api/v1/documents/send",
                    body={"to": "919999999999", "filename": "inv.pdf", "mime_type": "application/pdf", "file_base64": base64.b64encode(pdf_bytes).decode("ascii")},
                    headers=api_hdr,
                )
                self.assertEqual(st_p, 200)
                self.assertEqual(len(wa.sent_docs), 2)

                # Validate attachment helper rejects empty payload
                vr = validate_attachment(b"", "empty.pdf", "application/pdf")
                self.assertFalse(bool(vr[0] if isinstance(vr, tuple) else vr))
            finally:
                srv.shutdown()
                srv.server_close()
                db.close()
                vault.lock(save=False)


class V33RealLocalBrowserTests(unittest.TestCase):
    """Category 3: Real Playwright Chromium launch on local HTML page (NOT live WhatsApp)."""

    def test_09_real_chromium_persistent_launch_and_cleanup(self) -> None:
        from playwright.sync_api import sync_playwright

        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            self.assertTrue(os.access(str(p), os.W_OK))
            with sync_playwright() as pw:
                env = detect_available_browser()
                self.assertTrue(env["ready"], f"No browser available: {env}")
                channel = env["browsers"][0]["channel"]
                kwargs = {
                    "user_data_dir": str(p),
                    "headless": True,
                    "args": ["--no-sandbox", "--disable-dev-shm-usage", "--disable-gpu"],
                }
                if channel in ("chrome", "msedge"):
                    kwargs["channel"] = channel
                ctx = pw.chromium.launch_persistent_context(**kwargs)
                page = ctx.pages[0] if ctx.pages else ctx.new_page()
                page.goto("data:text/html,<h1>V33_LOCAL_BROWSER_OK</h1>", wait_until="domcontentloaded", timeout=15000)
                self.assertEqual(page.locator("h1").inner_text(), "V33_LOCAL_BROWSER_OK")
                ctx.close()


if __name__ == "__main__":
    unittest.main()
