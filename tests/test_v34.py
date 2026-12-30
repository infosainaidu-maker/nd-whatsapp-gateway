"""ND WhatsApp Gateway V34 (3.4.0) Automated Regression Test Suite.

Categories are strictly separated:
1. Unit Tests (no network, no browser)
2. Mocked Integration Tests (real HTTP server + real encrypted vault + fake WA service)
3. Real Local Browser Tests (actual Playwright Chromium persistent launch on a local HTML page)

Note: Genuine live WhatsApp Web mobile QR authentication is NOT performed in automated tests
and MUST be reported as NOT VERIFIED without an authorized WhatsApp mobile account.
"""

from __future__ import annotations

import base64
import concurrent.futures
import json
import os
import pathlib
import re
import socket
import tempfile
import threading
import time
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
    _classify_nav_error,
    _get_playwright_version,
    auth_state_to_stage,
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

    def is_connected(self) -> bool:
        return True

    def get_status(self, include_qr: bool = True) -> dict:
        return {
            "connection_status": "connected",
            "auth_state": "connected",
            "state_seq": self._seq,
            "state_epoch": "mock_ep_v34",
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
            "state_epoch": "mock_ep_v34",
            "last_status_update_at": "2026-12-30T00:00:00Z",
            "auth_signals": {"has_pane_side": True, "chat_row_count": 3},
            "worker_alive": True,
            "pending_commands": 0,
            "last_error": None,
            "stages": {},
        }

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


class _ControllableVault:
    """Vault wrapper supporting on-demand persistence failures and save-count tracking."""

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
        self.save_calls += 1
        if self.fail_next:
            raise OSError("Simulated disk full error during full snapshot")
        return self._inner.save_encrypted()


class V34UnitTests(unittest.TestCase):
    """Category 1: Pure unit tests (no network, no browser)."""

    def test_01_version_render_config_and_alignment(self) -> None:
        ver = (REPO_ROOT / "VERSION").read_text(encoding="utf-8").strip()
        self.assertEqual(ver, "3.4.0")
        self.assertEqual(config.APP_VERSION, "3.4.0")
        req = (REPO_ROOT / "requirements.txt").read_text(encoding="utf-8")
        df = (REPO_ROOT / "Dockerfile").read_text(encoding="utf-8")
        ry = (REPO_ROOT / "render.yaml").read_text(encoding="utf-8")
        m_req = re.search(r"^playwright==([0-9.]+)", req, re.M)
        m_df = re.search(r"mcr\.microsoft\.com/playwright/python:v([0-9.]+)-", df)
        self.assertIsNotNone(m_req)
        self.assertIsNotNone(m_df)
        self.assertEqual(m_req.group(1), m_df.group(1))
        self.assertIn("mountPath: /data", ry)
        self.assertIn("healthCheckPath: /api/health", ry)
        self.assertIn("ND_NO_BROWSER", (REPO_ROOT / "app.py").read_text(encoding="utf-8"))
        self.assertNotIn("ND_NO_BROWSER", (REPO_ROOT / "whatsapp_service.py").read_text(encoding="utf-8"))

    def test_02_single_selector_never_proves_connected(self) -> None:
        single_cases = [
            {"has_pane_side": True},
            {"has_search_input": True},
            {"has_composer": True},
            {"has_chat_list_container": True},
            {"chat_row_count": 10},
            {"header_action_count": 4},
            {"has_nav_sidebar": True},
            # Duplicate selectors in the SAME group (nav_shell) must NOT double-count!
            {"has_pane_side": True, "has_nav_sidebar": True},
            # Incomplete left-pane shell without content or header controls
            {"has_pane_side": True, "has_search_input": True},
        ]
        for sigs in single_cases:
            res = classify_auth_signals(sigs, qr_ever_shown=True, prev_auth_state="authenticating")
            self.assertNotEqual(res, "connected", f"False positive 'connected' for {sigs}")

    def test_03_terminal_and_logged_out_priority(self) -> None:
        strong_dom = {
            "has_pane_side": True,
            "has_search_input": True,
            "has_chat_list_container": True,
            "chat_row_count": 5,
            "header_action_count": 3,
            "has_composer": True,
        }
        self.assertEqual(classify_auth_signals({**strong_dom, "browser_closed": True}), "browser_error")
        self.assertEqual(classify_auth_signals({**strong_dom, "network_error": True}), "network_error")
        self.assertEqual(classify_auth_signals({**strong_dom, "has_logged_out_signal": True}), "logged_out")
        self.assertEqual(classify_auth_signals({**strong_dom, "has_qr_canvas": True}), "qr_required")
        self.assertEqual(classify_auth_signals({**strong_dom, "has_qr_reload": True}), "qr_expired")

    def test_04_qr_transitions_sync_vs_connected_and_stability(self) -> None:
        # QR visible -> qr_required
        self.assertEqual(classify_auth_signals({"has_qr_canvas": True}, prev_auth_state="loading"), "qr_required")
        # QR disappeared -> qr_scanned (NOT connected!)
        self.assertEqual(classify_auth_signals({}, qr_ever_shown=True, prev_auth_state="qr_required"), "qr_scanned")
        # Pre-QR progress -> loading (NOT syncing/connected!)
        self.assertEqual(classify_auth_signals({"has_progress_bar": True}, qr_ever_shown=False, prev_auth_state="loading"), "loading")
        # Post-QR progress -> syncing
        self.assertEqual(classify_auth_signals({"has_progress_bar": True}, qr_ever_shown=True, prev_auth_state="authenticating"), "syncing")
        # Full-screen pre-chat startup loader stays strictly 'syncing'
        self.assertEqual(
            classify_auth_signals(
                {"has_pane_side": True, "has_search_input": True, "chat_row_count": 3, "has_full_startup_loader": True},
                qr_ever_shown=True,
                prev_auth_state="syncing",
            ),
            "syncing",
        )
        # Background progress bar / "Downloading messages" banner alongside a LIVE chat list MUST connect
        # (fixes WhatsApp Web 2026 getting trapped in 'authenticating'/'syncing' forever!)
        self.assertEqual(
            classify_auth_signals(
                {"has_pane_side": True, "has_search_input": True, "chat_row_count": 3, "has_progress_bar": True, "has_sync_text_hint": True},
                qr_ever_shown=True,
                prev_auth_state="syncing",
            ),
            "connected",
        )
        # Multiple independent language-independent landmarks (0 English text) -> connected
        self.assertEqual(
            classify_auth_signals(
                {"has_pane_side": True, "has_search_input": True, "has_chat_list_container": True},
                qr_ever_shown=True,
                prev_auth_state="syncing",
            ),
            "connected",
        )
        self.assertEqual(
            classify_auth_signals(
                {"has_pane_side": True, "chat_row_count": 4},
                qr_ever_shown=True,
                prev_auth_state="syncing",
            ),
            "connected",
        )
        # Previously connected losing some selectors temporarily stays transitional (NOT disconnected!)
        self.assertEqual(
            classify_auth_signals({"has_pane_side": True}, qr_ever_shown=True, prev_auth_state="connected"),
            "authenticating",
        )

    def test_05_state_seq_epoch_and_worker_crash_unblocks_queue(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            wa = WhatsAppWebService(session_dir=pathlib.Path(td))
            s1 = wa.get_status()
            self.assertTrue(bool(s1.get("state_epoch")))
            wa._set_state(connection_status="starting")
            s2 = wa.get_status()
            self.assertLess(s1["state_seq"], s2["state_seq"])
            self.assertEqual(s1["state_epoch"], s2["state_epoch"])
            self.assertTrue(bool(s2.get("last_status_update_at")))

            # Simulate connect failure in worker launch path -> _connect_inflight must clear cleanly
            wa._ensure_worker = lambda: (_ for _ in ()).throw(RuntimeError("cannot spawn thread"))  # type: ignore[method-assign]
            res = wa.connect(force_new=True, wait=False)
            self.assertFalse(wa._connect_inflight)
            self.assertEqual(res["auth_state"], "browser_error")


class V34MockedIntegrationTests(unittest.TestCase):
    """Category 2: Mocked integration tests (real HTTP + real encrypted vault + fake WA)."""

    def _start_cloud_server(self, parent_dir: pathlib.Path, phrase: str = "TestOnlyPhrase!2026"):
        vault = EncryptedVault.open_or_init(parent_dir, phrase, allow_init=True)
        wrapped = _ControllableVault(vault)
        db = Database(vault.runtime_dir / "nd_gateway.db")
        wa = _FakeWA(vault.runtime_dir / "wa_session")
        ctx = GatewayContext(db=db, wa=wa, vault=wrapped, vault_unlocked=True, operating_mode="cloud")
        port = _free_port()
        srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctx))
        t = threading.Thread(target=srv.serve_forever, daemon=True)
        t.start()
        return srv, f"http://127.0.0.1:{port}", ctx, vault, wrapped, db, wa

    def test_06_concurrent_logins_and_concurrent_api_key_updates(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv, base, ctx, vault, wrapped, db, _ = self._start_cloud_server(pathlib.Path(td))
            try:
                def do_login(_i: int) -> tuple[int, str]:
                    st, d, hdrs = _http_req(base, "POST", "/api/admin/auth/cloud-login", body={"passphrase": "TestOnlyPhrase!2026"})
                    return st, hdrs.get("set-cookie", "").split(";", 1)[0]

                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                    results = list(ex.map(do_login, range(4)))
                for st, tok in results:
                    self.assertEqual(st, 200)
                    self.assertTrue(tok.startswith("nd_wa_session="))
                    self.assertIsNotNone(ctx.get_memory_session(tok.split("=", 1)[1]))

                tok_main = results[0][1]
                _, app_res, _ = _http_req(base, "POST", "/api/admin/applications", body={"name": "ConcApp"}, headers={"Cookie": tok_main})
                app_id = app_res["application"]["id"]

                def create_key(i: int) -> int:
                    st, _, _ = _http_req(
                        base,
                        "POST",
                        "/api/admin/keys",
                        body={"app_id": app_id, "name": f"K{i}"},
                        headers={"Cookie": tok_main},
                    )
                    return st

                with concurrent.futures.ThreadPoolExecutor(max_workers=4) as ex:
                    key_statuses = list(ex.map(create_key, range(4)))
                self.assertEqual(key_statuses, [201, 201, 201, 201])
                self.assertEqual(len(db.list_api_keys(app_id)), 4)

                # Restart and verify all 4 concurrent sessions AND all 4 keys survived serially
                srv.shutdown()
                srv.server_close()
                db.close()
                vault.lock(save=False)

                v2 = EncryptedVault.open_or_init(pathlib.Path(td), "TestOnlyPhrase!2026", allow_init=False)
                db2 = Database(v2.runtime_dir / "nd_gateway.db")
                ctx2 = GatewayContext(db=db2, wa=_FakeWA(v2.runtime_dir / "wa_session"), vault=v2, vault_unlocked=True, operating_mode="cloud")
                try:
                    for _, tok in results:
                        self.assertIsNotNone(ctx2.get_memory_session(tok.split("=", 1)[1]))
                    self.assertEqual(len(db2.list_api_keys(app_id)), 4)
                finally:
                    db2.close()
                    v2.lock(save=False)
                return
            finally:
                try:
                    srv.shutdown()
                    srv.server_close()
                except Exception:
                    pass
                try:
                    db.close()
                except Exception:
                    pass
                try:
                    vault.lock(save=False)
                except Exception:
                    pass

    def test_07_login_during_logout_and_pending_revocation_never_resurrects(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            srv, base, ctx, vault, wrapped, db, _ = self._start_cloud_server(p)
            try:
                st, _, hdrs = _http_req(base, "POST", "/api/admin/auth/cloud-login", body={"passphrase": "TestOnlyPhrase!2026"})
                self.assertEqual(st, 200)
                cookie_pair = hdrs["set-cookie"].split(";", 1)[0]
                raw_tok = cookie_pair.split("=", 1)[1]

                # Fail persistence on logout -> MUST return 503 AND keep session blocked in memory AND queued for deletion!
                wrapped.fail_next = True
                st_out, d_out, _ = _http_req(base, "POST", "/api/admin/auth/logout", headers={"Cookie": cookie_pair})
                self.assertEqual(st_out, 503)
                self.assertFalse(d_out["durable_revoked"])
                self.assertIsNone(ctx.get_memory_session(raw_tok))
                self.assertEqual(ctx.get_persistence_status()["pending_revocations_count"], 1)

                # Once persistence recovers, a NEW login flushes pending revocations before snapshotting!
                wrapped.fail_next = False
                st_in, _, hdrs2 = _http_req(base, "POST", "/api/admin/auth/cloud-login", body={"passphrase": "TestOnlyPhrase!2026"})
                self.assertEqual(st_in, 200)
                raw_tok2 = hdrs2["set-cookie"].split(";", 1)[0].split("=", 1)[1]
                self.assertEqual(ctx.get_persistence_status()["pending_revocations_count"], 0)
            finally:
                srv.shutdown()
                srv.server_close()
                db.close()
                vault.lock(save=False)

            # Simulate restart: revoked session MUST NOT resurrect; new session MUST exist!
            v2 = EncryptedVault.open_or_init(p, "TestOnlyPhrase!2026", allow_init=False)
            db2 = Database(v2.runtime_dir / "nd_gateway.db")
            ctx2 = GatewayContext(db=db2, wa=_FakeWA(v2.runtime_dir / "wa_session"), vault=v2, vault_unlocked=True, operating_mode="cloud")
            try:
                self.assertIsNone(ctx2.get_memory_session(raw_tok))
                self.assertIsNotNone(ctx2.get_memory_session(raw_tok2))
            finally:
                db2.close()
                v2.lock(save=False)

    def test_08_api_key_rollback_on_failed_persistence(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv, base, ctx, vault, wrapped, db, _ = self._start_cloud_server(pathlib.Path(td))
            try:
                _, _, hdrs = _http_req(base, "POST", "/api/admin/auth/cloud-login", body={"passphrase": "TestOnlyPhrase!2026"})
                tok = hdrs["set-cookie"].split(";", 1)[0]
                _, app_res, _ = _http_req(base, "POST", "/api/admin/applications", body={"name": "RBApp"}, headers={"Cookie": tok})
                app_id = app_res["application"]["id"]
                _, key_res, _ = _http_req(base, "POST", "/api/admin/keys", body={"app_id": app_id, "name": "Original"}, headers={"Cookie": tok})
                key_id = key_res["key"]["id"]

                # Fail persistence on PUT -> row MUST roll back to 'Original'
                wrapped.fail_next = True
                st_u, _, _ = _http_req(base, "PUT", f"/api/admin/keys/{key_id}", body={"name": "ShouldRollback"}, headers={"Cookie": tok})
                self.assertEqual(st_u, 503)
                self.assertEqual(db.get_api_key_raw(key_id)["name"], "Original")

                # Fail persistence on revoke -> row MUST remain active
                st_r, _, _ = _http_req(base, "POST", f"/api/admin/keys/{key_id}/revoke", headers={"Cookie": tok})
                self.assertEqual(st_r, 503)
                self.assertEqual(db.get_api_key_raw(key_id)["is_active"], 1)

                # Fail persistence on DELETE -> row MUST still exist
                st_d, _, _ = _http_req(base, "DELETE", f"/api/admin/keys/{key_id}", headers={"Cookie": tok})
                self.assertEqual(st_d, 503)
                self.assertIsNotNone(db.get_api_key_raw(key_id))
                wrapped.fail_next = False
            finally:
                srv.shutdown()
                srv.server_close()
                db.close()
                vault.lock(save=False)

    def test_09_interrupted_snapshot_temp_file_cleanup_on_restart(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            v1 = EncryptedVault.open_or_init(p, "TestOnlyPhrase!2026", allow_init=True)
            db1 = Database(v1.runtime_dir / "nd_gateway.db")
            v1.save_encrypted_db()
            orphan = v1.vault_dir / ".tmp_nd_interrupted_write"
            orphan.write_bytes(b"partial garbage")
            db1.close()
            v1.lock(save=True)

            # Re-open vault: orphan temp file must be cleaned up while real vault opens cleanly
            v2 = EncryptedVault.open_or_init(p, "TestOnlyPhrase!2026", allow_init=False)
            try:
                self.assertFalse(orphan.exists())
                self.assertTrue((v2.vault_dir / "vault.db.enc").is_file())
            finally:
                v2.lock(save=False)

    def test_10_diagnostics_redaction_and_text_image_pdf_apis(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            srv, base, ctx, vault, _, db, wa = self._start_cloud_server(pathlib.Path(td))
            try:
                st_d, diag, _ = _http_req(base, "GET", "/api/diagnostics")
                self.assertEqual(st_d, 200)
                self.assertEqual(diag["version"], "3.4.0")
                self.assertEqual(diag["backend_status"], "running")
                self.assertIn("data_dir_writable", diag["render_config"])
                self.assertIn("persist_seq", diag["session_persistence"])
                self.assertIn("state_epoch", diag["whatsapp"])
                self.assertIn("last_status_update_at", diag["whatsapp"])
                self.assertNotIn("TestOnlyPhrase!2026", json.dumps(diag))

                _, _, hdrs = _http_req(base, "POST", "/api/admin/auth/cloud-login", body={"passphrase": "TestOnlyPhrase!2026"})
                tok = hdrs["set-cookie"].split(";", 1)[0]
                _, app_res, _ = _http_req(base, "POST", "/api/admin/applications", body={"name": "ApiApp"}, headers={"Cookie": tok})
                app_id = app_res["application"]["id"]
                _, key_res, _ = _http_req(base, "POST", "/api/admin/keys", body={"app_id": app_id, "name": "Key"}, headers={"Cookie": tok})
                api_hdr = {"Authorization": f"Bearer {key_res['plain_api_key']}"}

                st_t, _, _ = _http_req(base, "POST", "/api/v1/messages/send", body={"to": "919999999999", "message": "Hello V34"}, headers=api_hdr)
                self.assertEqual(st_t, 200)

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

                pdf_bytes = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
                st_p, _, _ = _http_req(
                    base,
                    "POST",
                    "/api/v1/documents/send",
                    body={"to": "919999999999", "filename": "inv.pdf", "mime_type": "application/pdf", "file_base64": base64.b64encode(pdf_bytes).decode("ascii")},
                    headers=api_hdr,
                )
                self.assertEqual(st_p, 200)
                self.assertEqual(len(wa.sent_texts), 1)
                self.assertEqual(len(wa.sent_docs), 2)

                vr = validate_attachment("empty.pdf", b"")
                self.assertIsNone(vr[0])
            finally:
                srv.shutdown()
                srv.server_close()
                db.close()
                vault.lock(save=False)


class V34RealLocalBrowserTests(unittest.TestCase):
    """Category 3: Real Playwright Chromium launch on local HTML page (NOT live WhatsApp)."""

    def test_11_real_chromium_persistent_launch_and_cleanup(self) -> None:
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
                page.goto("data:text/html,<h1>V34_LOCAL_BROWSER_OK</h1>", wait_until="domcontentloaded", timeout=15000)
                self.assertEqual(page.locator("h1").inner_text(), "V34_LOCAL_BROWSER_OK")
                ctx.close()


class V34TargetedRegressionTests(unittest.TestCase):
    """Category 4: Regression tests for the exact V34 root-cause fixes."""

    def test_12_auth_stage_normalized_mapping(self) -> None:
        self.assertEqual(auth_state_to_stage("qr_required"), "WAITING_FOR_SCAN")
        self.assertEqual(auth_state_to_stage("qr_scanned"), "AUTHENTICATING")
        self.assertEqual(auth_state_to_stage("authenticating"), "AUTHENTICATING")
        self.assertEqual(auth_state_to_stage("loading"), "AUTHENTICATING")
        self.assertEqual(auth_state_to_stage("initializing"), "AUTHENTICATING")
        self.assertEqual(auth_state_to_stage("syncing"), "SYNCING")
        self.assertEqual(auth_state_to_stage("connected"), "CONNECTED")
        self.assertEqual(auth_state_to_stage("qr_expired"), "DISCONNECTED")
        self.assertEqual(auth_state_to_stage("logged_out"), "DISCONNECTED")
        self.assertEqual(auth_state_to_stage("disconnected"), "DISCONNECTED")
        self.assertEqual(auth_state_to_stage("network_error"), "ERROR")
        self.assertEqual(auth_state_to_stage("browser_error"), "ERROR")
        self.assertEqual(auth_state_to_stage("unknown"), "ERROR")
        with tempfile.TemporaryDirectory() as td:
            wa = WhatsAppWebService(session_dir=pathlib.Path(td))
            wa._set_state(connection_status="qr_ready", qr_data_url="data:image/png;base64,AA==")
            self.assertEqual(wa.get_status()["auth_stage"], "WAITING_FOR_SCAN")
            wa._set_state(connection_status="authenticating", auth_state="syncing")
            self.assertEqual(wa.get_status()["auth_stage"], "SYNCING")
            wa._set_state(connection_status="connected", auth_state="connected")
            self.assertEqual(wa.get_status()["auth_stage"], "CONNECTED")

    def test_13_attachment_delivery_stages_timeout_and_idempotency(self) -> None:
        class _ConfigurableWA(_FakeWA):
            def __init__(self, session_dir: pathlib.Path) -> None:
                super().__init__(session_dir)
                self.next_doc_result: dict | None = None
                self.doc_calls = 0

            def send_document(self, phone: str, file_path: str, filename: str, caption: str = "", mime_type: str = "", **kwargs) -> dict:
                self.doc_calls += 1
                if self.next_doc_result is not None:
                    return dict(self.next_doc_result)
                return super().send_document(phone, file_path, filename, caption, mime_type, **kwargs)

        with tempfile.TemporaryDirectory() as td:
            vault = EncryptedVault.open_or_init(pathlib.Path(td), "TestOnlyPhrase!2026", allow_init=True)
            db = Database(vault.runtime_dir / "nd_gateway.db")
            wa = _ConfigurableWA(vault.runtime_dir / "wa_session")
            ctx = GatewayContext(db=db, wa=wa, vault=vault, vault_unlocked=True, operating_mode="cloud")
            port = _free_port()
            srv = ThreadingHTTPServer(("127.0.0.1", port), make_handler(ctx))
            threading.Thread(target=srv.serve_forever, daemon=True).start()
            base = f"http://127.0.0.1:{port}"
            try:
                _, _, hdrs = _http_req(base, "POST", "/api/admin/auth/cloud-login", body={"passphrase": "TestOnlyPhrase!2026"})
                tok = hdrs["set-cookie"].split(";", 1)[0]
                _, app_res, _ = _http_req(base, "POST", "/api/admin/applications", body={"name": "AttApp"}, headers={"Cookie": tok})
                app_id = app_res["application"]["id"]
                _, key_res, _ = _http_req(base, "POST", "/api/admin/keys", body={"app_id": app_id, "name": "AttKey"}, headers={"Cookie": tok})
                api_hdr = {"Authorization": f"Bearer {key_res['plain_api_key']}"}
                pdf_b64 = base64.b64encode(b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n").decode("ascii")

                # 1. Timeout returns HTTP 504, delivery_stage=TIMEOUT, and blocks duplicate retries!
                wa.next_doc_result = {
                    "ok": False,
                    "uncertain": True,
                    "status": "timeout",
                    "delivery_stage": "TIMEOUT",
                    "error_code": "document_not_sent",
                    "error": "Timed out awaiting confirmation",
                    "states": {"file_selected": True, "file_attached": True, "preview_loaded": True, "send_attempted": True, "delivery_stage": "TIMEOUT"},
                }
                st_to, d_to, _ = _http_req(
                    base,
                    "POST",
                    "/api/v1/documents/send",
                    body={"to": "919999999999", "filename": "t.pdf", "mime_type": "application/pdf", "file_base64": pdf_b64, "idempotency_key": "idem-to-1"},
                    headers=api_hdr,
                )
                self.assertEqual(st_to, 504)
                self.assertEqual(d_to["delivery_stage"], "TIMEOUT")
                self.assertEqual(d_to["status"], "timeout")
                self.assertEqual(wa.doc_calls, 1)

                # Retry with same idempotency key MUST be blocked (no duplicate send!)
                st_dup, d_dup, _ = _http_req(
                    base,
                    "POST",
                    "/api/v1/documents/send",
                    body={"to": "919999999999", "filename": "t.pdf", "mime_type": "application/pdf", "file_base64": pdf_b64, "idempotency_key": "idem-to-1"},
                    headers=api_hdr,
                )
                self.assertEqual(st_dup, 202)
                self.assertTrue(d_dup.get("duplicate_prevented"))
                self.assertEqual(wa.doc_calls, 1)

                # 2. Definitive failure returns HTTP 502 FAILED, and retry IS permitted once fixed
                wa.next_doc_result = {
                    "ok": False,
                    "status": "failed",
                    "delivery_stage": "FAILED",
                    "error_code": "send_button_failed",
                    "error": "Button not clickable",
                    "states": {"file_selected": True, "send_attempted": False, "delivery_stage": "FAILED"},
                }
                st_f, d_f, _ = _http_req(
                    base,
                    "POST",
                    "/api/v1/documents/send",
                    body={"to": "919999999999", "filename": "f.pdf", "mime_type": "application/pdf", "file_base64": pdf_b64, "idempotency_key": "idem-fail-1"},
                    headers=api_hdr,
                )
                self.assertEqual(st_f, 502)
                self.assertEqual(d_f["delivery_stage"], "FAILED")
                self.assertEqual(wa.doc_calls, 2)

                wa.next_doc_result = None  # recovers to confirmed SENT
                st_ok, d_ok, _ = _http_req(
                    base,
                    "POST",
                    "/api/v1/documents/send",
                    body={"to": "919999999999", "filename": "f.pdf", "mime_type": "application/pdf", "file_base64": pdf_b64, "idempotency_key": "idem-fail-1"},
                    headers=api_hdr,
                )
                self.assertEqual(st_ok, 200)
                self.assertEqual(d_ok["delivery_stage"], "SENT")
                self.assertEqual(wa.doc_calls, 3)

                # Verify DB history recorded accurate final states AND 3rd attempt with same key is blocked!
                row_to = db.get_message_by_idempotency("idem-to-1", app_id=app_id)
                self.assertEqual(row_to["status"], "timeout")
                row_ok = db.get_message_by_idempotency("idem-fail-1", app_id=app_id)
                self.assertEqual(row_ok["status"], "sent")
                st_dup2, d_dup2, _ = _http_req(
                    base,
                    "POST",
                    "/api/v1/documents/send",
                    body={"to": "919999999999", "filename": "f.pdf", "mime_type": "application/pdf", "file_base64": pdf_b64, "idempotency_key": "idem-fail-1"},
                    headers=api_hdr,
                )
                self.assertEqual(st_dup2, 200)
                self.assertTrue(d_dup2.get("duplicate_prevented"))
                self.assertEqual(wa.doc_calls, 3)
            finally:
                srv.shutdown()
                srv.server_close()
                db.close()
                vault.lock(save=False)

    def test_14_cloud_shutdown_preserves_valid_sessions_and_local_clears(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            vault = EncryptedVault.open_or_init(p, "TestOnlyPhrase!2026", allow_init=True)
            db = Database(vault.runtime_dir / "nd_gateway.db")
            ctx = GatewayContext(db=db, wa=_FakeWA(vault.runtime_dir / "wa_session"), vault=vault, vault_unlocked=True, operating_mode="cloud")
            raw_tok = ctx.create_memory_session("ua", "127.0.0.1")
            # Simulate graceful Render SIGTERM shutdown using clear_memory_cache_only()
            ctx.clear_memory_cache_only()
            self.assertEqual(len(ctx._sessions), 0)
            db.close()
            vault.lock(save=True)

            # Reopen vault (simulating container restart): cloud session MUST still be valid!
            v2 = EncryptedVault.open_or_init(p, "TestOnlyPhrase!2026", allow_init=False)
            db2 = Database(v2.runtime_dir / "nd_gateway.db")
            ctx2 = GatewayContext(db=db2, wa=_FakeWA(v2.runtime_dir / "wa_session"), vault=v2, vault_unlocked=True, operating_mode="cloud")
            try:
                self.assertIsNotNone(ctx2.get_memory_session(raw_tok))
            finally:
                db2.close()
                v2.lock(save=False)

            # Verify local mode clears everything
            ctx_local = GatewayContext(db=db2 if False else Database(pathlib.Path(td) / "loc.db"), wa=_FakeWA(pathlib.Path(td)), vault=None, vault_unlocked=True, operating_mode="local")
            ltok = ctx_local.create_memory_session("ua", "127.0.0.1")
            ctx_local.clear_all_memory_sessions()
            self.assertIsNone(ctx_local.get_memory_session(ltok))
            ctx_local.db.close()

    def test_15_send_document_timeout_returns_timeout_stage(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            p = pathlib.Path(td)
            pdf_file = p / "sample.pdf"
            pdf_file.write_bytes(b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n")
            wa = WhatsAppWebService(session_dir=p)
            wa._set_state(connection_status="connected", auth_state="connected")
            wa._dispatch = lambda *a, **kw: (_ for _ in ()).throw(TimeoutError("worker timed out"))  # type: ignore[method-assign]
            res = wa.send_document("919999999999", str(pdf_file), caption="test", filename="sample.pdf")
            self.assertFalse(res["ok"])
            self.assertTrue(res.get("uncertain"))
            self.assertEqual(res["status"], "timeout")
            self.assertEqual(res["delivery_stage"], "TIMEOUT")

    def test_16_heal_session_recovers_stuck_authenticating_only_after_60s(self) -> None:
        class _AliveWorker:
            def is_alive(self) -> bool:
                return True

        with tempfile.TemporaryDirectory() as td:
            wa = WhatsAppWebService(session_dir=pathlib.Path(td))
            wa._worker = _AliveWorker()  # type: ignore[assignment]
            dispatched: list[str] = []
            wa._dispatch = lambda action, *a, **kw: dispatched.append(action) or True  # type: ignore[method-assign]

            # Fresh authenticating (< 60s): MUST NOT interrupt/reload
            wa._set_state(connection_status="authenticating", auth_state="authenticating", auth_elapsed_seconds=20)
            wa.heal_session()
            self.assertEqual(dispatched, [])

            # Stuck authenticating (>= 60s): MUST safely reload without clearing session
            wa._set_state(connection_status="authenticating", auth_state="authenticating", auth_elapsed_seconds=75)
            wa.heal_session()
            self.assertEqual(dispatched, ["heal"])

    def test_17_nav_error_classification_and_stuck_loading_connect_recovery(self) -> None:
        self.assertEqual(_classify_nav_error("Page.goto: net::ERR_NAME_NOT_RESOLVED"), ("network_unavailable", "network_error"))
        self.assertEqual(_classify_nav_error("Page.goto: net::ERR_INTERNET_DISCONNECTED"), ("network_unavailable", "network_error"))
        self.assertEqual(_classify_nav_error("Page.goto: net::ERR_TIMED_OUT"), ("network_unavailable", "network_error"))
        self.assertEqual(_classify_nav_error("Page.goto: Timeout 30000ms exceeded"), ("whatsapp_load_timeout", "network_error"))
        self.assertEqual(_classify_nav_error("Unexpected crash"), ("navigation_failed", "browser_error"))

        # Stuck loading_whatsapp >= 90s must allow connect() to re-queue with reopen=True
        class _AliveWorker:
            def is_alive(self) -> bool:
                return True

        with tempfile.TemporaryDirectory() as td:
            wa = WhatsAppWebService(session_dir=pathlib.Path(td))
            wa._env_info = {"playwright_installed": True, "browsers": [{"channel": "chrome", "path": "mock"}], "ready": True}
            wa._worker = _AliveWorker()  # type: ignore[assignment]
            wa._ensure_worker = lambda: None  # type: ignore[method-assign]
            import whatsapp_service as _ws
            orig_detect = _ws.detect_available_browser
            _ws.detect_available_browser = lambda: {"playwright_installed": True, "browsers": [{"channel": "chrome", "path": "mock"}], "ready": True}
            try:
                wa._set_state(connection_status="loading_whatsapp", auth_state="loading", auth_elapsed_seconds=95)
                wa.connect(force_new=False, wait=False)
                cmd = wa._cmd_queue.get_nowait()
                self.assertEqual(cmd.action, "connect")
                self.assertTrue(cmd.payload.get("reopen"))
                self.assertEqual(wa.get_status()["auth_elapsed_seconds"], 0)
            finally:
                _ws.detect_available_browser = orig_detect

    def test_18_unsupported_browser_priority_and_full_chromium_channel_pick(self) -> None:
        strong_dom = {
            "has_pane_side": True,
            "has_search_input": True,
            "has_chat_list_container": True,
            "chat_row_count": 5,
            "header_action_count": 3,
            "has_composer": True,
        }
        self.assertEqual(
            classify_auth_signals({**strong_dom, "has_unsupported_browser": True}),
            "browser_error",
        )
        with tempfile.TemporaryDirectory() as td:
            wa = WhatsAppWebService(session_dir=pathlib.Path(td))
            wa._env_info = {"playwright_installed": True, "browsers": [{"channel": "chromium", "path": "/ms-playwright/chrome"}], "ready": True}
            # Must choose full 'chromium' channel (NOT None / chrome-headless-shell)
            self.assertEqual(wa._pick_browser_channel(), "chromium")
            wa._env_info = {
                "playwright_installed": True,
                "browsers": [
                    {"channel": "chromium", "path": "/ms-playwright/chrome"},
                    {"channel": "chrome", "path": "/usr/bin/google-chrome-stable"},
                ],
                "ready": True,
            }
            # Must prefer official Google Chrome Stable when installed
            self.assertEqual(wa._pick_browser_channel(), "chrome")


if __name__ == "__main__":
    unittest.main()
