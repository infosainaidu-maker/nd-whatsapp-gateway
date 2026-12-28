"""Multi-threaded HTTP server and REST API router for ND WhatsApp Gateway."""

from __future__ import annotations

import base64
import csv
import hmac
import io
import json
import mimetypes
import os
import re
import shutil
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timezone
from http import cookies
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any

from config import (
    ADMIN_SESSION_TTL_HOURS,
    ALLOW_CORS_ORIGINS,
    ALLOWED_GITHUB_LOGIN,
    APP_NAME,
    APP_VERSION,
    BRAND_NAME,
    DEVICE_UNLOCK_ENABLED,
    GITHUB_CLIENT_ID,
    GITHUB_CLIENT_SECRET,
    GITHUB_LOGIN_REQUIRED,
    GITHUB_OAUTH_ENABLED,
    GITHUB_REDIRECT_URI,
    IS_FROZEN_EXE,
    MAX_BODY_BYTES,
    OPERATING_MODE,
    PUBLIC_BASE_URL,
    RUNTIME_DIR,
    STATIC_DIR,
    UNLOCK_CODE_HASH,
)
from database import Database, utc_now_iso
from device_auth import clear_local_device_token, load_local_device_token, save_local_device_token
from doc_utils import generate_bulk_template_xlsx, generate_invoice_pdf, parse_bulk_file
from file_validation import decode_base64_payload, validate_attachment
from security import (
    SlidingWindowRateLimiter,
    generate_api_key,
    generate_otp_code,
    generate_session_token,
    hash_otp,
    hash_password,
    hash_token,
    normalize_phone,
    verify_otp_hash,
    verify_password,
)
from whatsapp_service import WhatsAppWebService

SESSION_COOKIE_NAME = "nd_wa_session"
DEVICE_UNLOCK_COOKIE = "nd_device_unlocked"
DEVICE_TOKEN_COOKIE = "nd_device_token"
OAUTH_STATE_COOKIE = "nd_oauth_state"

mimetypes.add_type("text/javascript", ".js")
mimetypes.add_type("text/css", ".css")
mimetypes.add_type("image/svg+xml", ".svg")


class GatewayContext:
    """Shared application services passed to request handlers."""

    def __init__(self, db: Database, wa: WhatsAppWebService) -> None:
        self.db = db
        self.wa = wa
        self.limiter = SlidingWindowRateLimiter()
        self.started_at = time.monotonic()
        self.started_at_iso = utc_now_iso()

    def effective_base_url(self, headers: Any) -> str:
        configured = (self.db.get_setting("gateway_base_url", "") or PUBLIC_BASE_URL).strip().rstrip("/")
        if configured:
            return configured
        host = headers.get("Host", "localhost:8787")
        proto = headers.get("X-Forwarded-Proto", "http")
        return f"{proto}://{host}/api/v1"


def _stage_clean_temp_file(filename: str, data: bytes) -> tuple[str, str]:
    """Write attachment bytes using its REAL filename (no random tmp prefix)."""
    tmp_dir = tempfile.mkdtemp(prefix="nd_doc_")
    file_path = os.path.join(tmp_dir, filename)
    with open(file_path, "wb") as f:
        f.write(data)
    return tmp_dir, file_path


def _cleanup_temp_dir_later(tmp_dir: str, delay_seconds: float = 15.0) -> None:
    """Delete staged temp directory after Chromium finishes uploading the file."""
    def _rm() -> None:
        time.sleep(delay_seconds)
        shutil.rmtree(tmp_dir, ignore_errors=True)
    threading.Thread(target=_rm, daemon=True).start()


def make_handler(ctx: GatewayContext):
    class GatewayHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = f"NDWhatsAppGateway/{APP_VERSION}"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            # Suppress noisy stdout access logs; request_logs table stores API logs.
            return

        # ---------- Helpers ----------

        def _client_ip(self) -> str:
            fwd = self.headers.get("X-Forwarded-For", "")
            if fwd:
                return fwd.split(",")[0].strip()
            return self.client_address[0] if self.client_address else ""

        def _set_common_headers(self, is_api: bool = True) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("Referrer-Policy", "no-referrer")
            if is_api:
                self.send_header("Cache-Control", "no-store")
                origin = self.headers.get("Origin")
                if origin and (ALLOW_CORS_ORIGINS == "*" or origin in ALLOW_CORS_ORIGINS.split(",")):
                    self.send_header("Access-Control-Allow-Origin", origin)
                    self.send_header("Access-Control-Allow-Credentials", "true")
                elif ALLOW_CORS_ORIGINS == "*":
                    self.send_header("Access-Control-Allow-Origin", "*")
                self.send_header(
                    "Access-Control-Allow-Headers",
                    "Content-Type, Authorization, X-API-Key, Idempotency-Key",
                )
                self.send_header(
                    "Access-Control-Allow-Methods",
                    "GET, POST, PUT, DELETE, OPTIONS",
                )

        def _send_json(
            self,
            status_code: int,
            payload: dict[str, Any],
            extra_headers: dict[str, str] | None = None,
        ) -> None:
            raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            self.send_response(status_code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._set_common_headers(is_api=True)
            if extra_headers:
                for k, v in extra_headers.items():
                    self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def _send_bytes(
            self,
            status_code: int,
            data: bytes,
            content_type: str,
            filename: str | None = None,
            is_api: bool = False,
        ) -> None:
            try:
                self.send_response(status_code)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self._set_common_headers(is_api=is_api)
                if filename:
                    self.send_header("Content-Disposition", f'attachment; filename="{filename}"')
                self.end_headers()
                self.wfile.write(data)
            except (BrokenPipeError, ConnectionResetError, ConnectionAbortedError):
                return

        def _read_json(self) -> tuple[dict[str, Any] | None, str | None]:
            try:
                length = int(self.headers.get("Content-Length", "0") or "0")
            except ValueError:
                self.close_connection = True
                return None, "Invalid Content-Length header."
            if length > MAX_BODY_BYTES:
                self.close_connection = True
                return None, f"Payload too large (max {MAX_BODY_BYTES} bytes)."
            if length <= 0:
                self._body_consumed = True
                return {}, None
            raw = self.rfile.read(length)
            self._body_consumed = True
            try:
                data = json.loads(raw.decode("utf-8"))
                if not isinstance(data, dict):
                    return None, "JSON body must be an object."
                return data, None
            except Exception:
                return None, "Malformed JSON payload."

        def _drain_unconsumed_body(self) -> None:
            """Prevent HTTP/1.1 keep-alive desync (e.g. '{}POST' 501) on routes that ignore request body."""
            if getattr(self, "_body_consumed", False):
                return
            if (self.headers.get("Transfer-Encoding") or "").lower() == "chunked":
                self.close_connection = True
                return
            raw_len = self.headers.get("Content-Length")
            if not raw_len:
                return
            try:
                length = int(raw_len)
            except ValueError:
                self.close_connection = True
                return
            if length <= 0:
                return
            if length <= 65536:
                try:
                    self.rfile.read(length)
                    self._body_consumed = True
                except Exception:
                    self.close_connection = True
            else:
                self.close_connection = True

        def _cookie_value(self, name: str) -> str | None:
            cookie_hdr = self.headers.get("Cookie", "")
            if not cookie_hdr:
                return None
            c = cookies.SimpleCookie()
            try:
                c.load(cookie_hdr)
                if name in c:
                    return c[name].value
            except Exception:
                return None
            return None

        def _is_https(self) -> bool:
            proto = (self.headers.get("X-Forwarded-Proto") or "").split(",")[0].strip().lower()
            return proto == "https" or PUBLIC_BASE_URL.lower().startswith("https://")

        def _redirect(self, location: str, extra_headers: list[tuple[str, str]] | None = None) -> None:
            self.send_response(302)
            self.send_header("Location", location)
            self.send_header("Cache-Control", "no-store")
            if extra_headers:
                for k, v in extra_headers:
                    self.send_header(k, v)
            self.end_headers()

        def _oauth_redirect_uri(self) -> str:
            if GITHUB_REDIRECT_URI:
                return GITHUB_REDIRECT_URI
            configured = (ctx.db.get_setting("gateway_base_url", "") or PUBLIC_BASE_URL).strip().rstrip("/")
            if configured:
                origin = configured[:-7] if configured.endswith("/api/v1") else configured
                return f"{origin}/api/admin/auth/github/callback"
            host = self.headers.get("Host", "localhost:8787")
            proto = "https" if self._is_https() else "http"
            return f"{proto}://{host}/api/admin/auth/github/callback"

        def _is_device_unlocked(self) -> bool:
            if not DEVICE_UNLOCK_ENABLED:
                return True
            dev_cookie = (self._cookie_value(DEVICE_TOKEN_COOKIE) or "").strip()
            if dev_cookie and ctx.db.get_trusted_device(hash_token(dev_cookie)):
                return True
            cookie_val = (self._cookie_value(DEVICE_UNLOCK_COOKIE) or "").strip()
            if cookie_val:
                expected = hmac.new(UNLOCK_CODE_HASH.encode("utf-8"), b"nd-device-unlock-v1", "sha256").hexdigest()
                if hmac.compare_digest(cookie_val, expected):
                    return True
            local_dev = load_local_device_token(RUNTIME_DIR)
            if local_dev and local_dev.get("device_token"):
                rec = ctx.db.get_trusted_device(hash_token(str(local_dev["device_token"])))
                if rec:
                    ctx.db.touch_trusted_device(rec["id"])
                    return True
            return False

        def _extract_idempotency_key(self, data: dict[str, Any] | None = None) -> str | None:
            hdr = (self.headers.get("Idempotency-Key") or "").strip()
            if hdr:
                return hdr[:128]
            if isinstance(data, dict) and data.get("idempotency_key"):
                return str(data["idempotency_key"]).strip()[:128] or None
            return None

        def _execute_attachment_send(
            self,
            *,
            to_digits: str,
            filename: str,
            file_bytes: bytes,
            declared_mime: str | None,
            caption: str,
            app_id: str | None,
            api_key_id: str | None,
            reference_id: str | None,
            idempotency_key: str | None,
            body_prefix: str,
        ) -> tuple[int, dict[str, Any], str | None]:
            """Shared validated attachment engine for both Dashboard and API v1."""
            if idempotency_key:
                existing = ctx.db.get_message_by_idempotency(idempotency_key, app_id=app_id)
                if existing and existing.get("status") in ("sent", "sent_unconfirmed", "processing", "queued"):
                    st = existing["status"]
                    http_code = 200 if st == "sent" else 202
                    return (
                        http_code,
                        {
                            "ok": st == "sent",
                            "duplicate_prevented": True,
                            "message_id": existing["id"],
                            "to": existing["recipient"],
                            "filename": existing.get("reference_id") or filename,
                            "status": st,
                            "sent_at": existing.get("sent_at"),
                            "message": (
                                "Duplicate request prevented: returning existing message state."
                                if st != "sent_unconfirmed"
                                else "Previous send is unconfirmed in WhatsApp Web; check chat before retrying."
                            ),
                        },
                        None if st == "sent" else st,
                    )

            validated, val_err_code, val_err_msg = validate_attachment(
                filename=filename,
                data=file_bytes,
                declared_mime=declared_mime,
            )
            if val_err_code or validated is None:
                return (
                    400,
                    {
                        "ok": False,
                        "error": val_err_code or "invalid_attachment",
                        "error_code": val_err_code or "invalid_attachment",
                        "message": val_err_msg or "Attachment validation failed.",
                        "filename": filename,
                        "status": "failed",
                    },
                    val_err_code or "invalid_attachment",
                )

            ref = reference_id or validated.filename
            msg_rec = ctx.db.record_message(
                recipient=f"+{to_digits}",
                body=f"[{body_prefix}: {validated.filename}] {caption}".strip(),
                status="processing",
                kind="image" if validated.media_kind == "image" else "document",
                app_id=app_id,
                api_key_id=api_key_id,
                reference_id=ref,
                idempotency_key=idempotency_key,
                media_type=validated.media_kind,
                state_details=json.dumps({"file_selected": True, "uploaded": True}),
            )

            tmp_dir, tmp_path = _stage_clean_temp_file(validated.filename, validated.data)
            print(
                f"[ATTACHMENT] Staged '{validated.filename}' ({validated.size_bytes} bytes, "
                f"mime={validated.mime_type}, kind={validated.media_kind}) for +{to_digits}"
            )
            send_res: dict[str, Any] = {}
            try:
                send_res = ctx.wa.send_document(
                    to_digits,
                    tmp_path,
                    caption=caption,
                    filename=validated.filename,
                    media_kind=validated.media_kind,
                )
            finally:
                # Keep temp file alive long enough for Chromium to finish reading on success
                delay = 15.0 if (send_res.get("ok") or send_res.get("status") == "sent_unconfirmed") else 3.0
                _cleanup_temp_dir_later(tmp_dir, delay_seconds=delay)
            print(
                f"[ATTACHMENT] Result for '{validated.filename}': status={send_res.get('status')} "
                f"error={send_res.get('error_code') or 'none'}"
            )

            states = send_res.get("states") or {}
            if send_res.get("ok") and send_res.get("status") == "sent":
                updated = ctx.db.update_message_status(
                    msg_rec["id"],
                    status="sent",
                    sent_at=send_res.get("sent_at"),
                    state_details=json.dumps(states),
                ) or msg_rec
                return (
                    200,
                    {
                        "ok": True,
                        "message_id": updated["id"],
                        "to": updated["recipient"],
                        "filename": validated.filename,
                        "media_type": validated.media_kind,
                        "mime_type": validated.mime_type,
                        "size_bytes": validated.size_bytes,
                        "status": "sent",
                        "sent_at": updated.get("sent_at"),
                        "states": states,
                        "message": updated,
                    },
                    None,
                )

            if send_res.get("status") == "sent_unconfirmed":
                err_msg = send_res.get("error", "Send attempted but outgoing chat bubble not confirmed.")
                updated = ctx.db.update_message_status(
                    msg_rec["id"],
                    status="sent_unconfirmed",
                    error_message=err_msg,
                    state_details=json.dumps(states),
                ) or msg_rec
                return (
                    202,
                    {
                        "ok": False,
                        "uncertain": True,
                        "error": "sent_unconfirmed",
                        "error_code": "sent_unconfirmed",
                        "message": err_msg,
                        "message_id": updated["id"],
                        "to": updated["recipient"],
                        "filename": validated.filename,
                        "media_type": validated.media_kind,
                        "status": "sent_unconfirmed",
                        "states": states,
                        "diagnostic_screenshot": send_res.get("diagnostic_screenshot"),
                        "record": updated,
                    },
                    "sent_unconfirmed",
                )

            err_code = send_res.get("error_code", "document_send_failed")
            err_msg = send_res.get("error", "Attachment delivery failed.")
            updated = ctx.db.update_message_status(
                msg_rec["id"],
                status="failed",
                error_message=err_msg,
                state_details=json.dumps(states),
            ) or msg_rec
            http_status = 503 if err_code in ("whatsapp_not_connected", "browser_closed") else 502
            return (
                http_status,
                {
                    "ok": False,
                    "error": err_code,
                    "error_code": err_code,
                    "message": err_msg,
                    "message_id": updated["id"],
                    "to": updated["recipient"],
                    "filename": validated.filename,
                    "media_type": validated.media_kind,
                    "status": "failed",
                    "states": states,
                    "diagnostic_screenshot": send_res.get("diagnostic_screenshot"),
                    "record": updated,
                },
                err_code,
            )

        def _extract_session_token(self) -> str | None:
            auth = self.headers.get("Authorization", "")
            if auth.lower().startswith("bearer "):
                tok = auth[7:].strip()
                if tok and not tok.startswith("ndwhatsapp_") and not tok.startswith("ND_LIVE_"):
                    return tok
            return self._cookie_value(SESSION_COOKIE_NAME)

        def _require_admin(self) -> dict[str, Any] | None:
            token = self._extract_session_token()
            if not token:
                self._send_json(401, {"ok": False, "error": "unauthorized", "message": "Admin authentication required."})
                return None
            admin = ctx.db.get_session_admin(hash_token(token))
            if not admin:
                self._send_json(401, {"ok": False, "error": "session_expired", "message": "Admin session expired or invalid."})
                return None
            return admin

        def _extract_api_key(self) -> str | None:
            xkey = (self.headers.get("X-API-Key") or "").strip()
            if xkey:
                return xkey
            auth = (self.headers.get("Authorization") or "").strip()
            if auth.lower().startswith("bearer "):
                return auth[7:].strip()
            return None

        def _authenticate_api_v1(self) -> tuple[dict[str, Any] | None, str | None, int]:
            raw_key = self._extract_api_key()
            if not raw_key:
                return None, "missing_api_key", 401
            rec = ctx.db.lookup_api_key_by_hash(hash_token(raw_key))
            if not rec:
                return None, "invalid_api_key", 401
            if not rec["is_active"]:
                return None, "api_key_revoked", 403
            if not rec["app_is_active"]:
                return None, "application_disabled", 403

            allowed, remaining, retry_after = ctx.limiter.check(
                f"key:{rec['id']}", int(rec["rate_limit_per_min"] or 60)
            )
            if not allowed:
                return (
                    {"retry_after": retry_after, "app_id": rec["app_id"], "id": rec["id"]},
                    "rate_limit_exceeded",
                    429,
                )
            rec["_rate_remaining"] = remaining
            ctx.db.touch_api_key(rec["id"])
            return rec, None, 200

        # ---------- Routing ----------

        def do_OPTIONS(self) -> None:  # noqa: N802
            self.send_response(204)
            self._set_common_headers(is_api=True)
            self.end_headers()

        def do_GET(self) -> None:  # noqa: N802
            self._dispatch_request("GET")

        def do_POST(self) -> None:  # noqa: N802
            self._dispatch_request("POST")

        def do_PUT(self) -> None:  # noqa: N802
            self._dispatch_request("PUT")

        def do_DELETE(self) -> None:  # noqa: N802
            self._dispatch_request("DELETE")

        def _dispatch_request(self, method: str) -> None:
            self._body_consumed = False
            try:
                self._dispatch_request_inner(method)
            finally:
                self._drain_unconsumed_body()

        def _dispatch_request_inner(self, method: str) -> None:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path.rstrip("/") or "/"
            query = urllib.parse.parse_qs(parsed.query)

            if path == "/api/health" and method == "GET":
                wa_s = ctx.wa.get_status(include_qr=False)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "service": APP_NAME,
                        "brand": BRAND_NAME,
                        "version": APP_VERSION,
                        "mode": OPERATING_MODE,
                        "github_required": False,
                        "uptime_seconds": int(time.monotonic() - ctx.started_at),
                        "whatsapp_status": wa_s["connection_status"],
                        "meta_cloud_required": False,
                    },
                )
                return

            if path.startswith("/api/v1/"):
                self._handle_api_v1(method, path, query)
                return

            if path.startswith("/api/admin/"):
                self._handle_admin(method, path, query)
                return

            if path.startswith("/api/"):
                self._send_json(404, {"ok": False, "error": "not_found", "message": "Endpoint not found."})
                return

            if method == "GET":
                self._serve_static(path)
                return

            self._send_json(405, {"ok": False, "error": "method_not_allowed", "message": "Method not allowed."})

        # ---------- External API v1 ----------

        def _handle_api_v1(self, method: str, path: str, query: dict[str, list[str]]) -> None:
            t0 = time.monotonic()
            ip = self._client_ip()
            key_rec, auth_err, auth_status = self._authenticate_api_v1()

            def reply(status: int, body: dict[str, Any], error_code: str | None = None, extra_headers: dict[str, str] | None = None) -> None:
                latency = int((time.monotonic() - t0) * 1000)
                ctx.db.log_request(
                    method=method,
                    path=path,
                    status_code=status,
                    latency_ms=latency,
                    ip_address=ip,
                    app_id=key_rec.get("app_id") if isinstance(key_rec, dict) else None,
                    api_key_id=key_rec.get("id") if isinstance(key_rec, dict) else None,
                    error_code=error_code,
                )
                self._send_json(status, body, extra_headers=extra_headers)

            if auth_err:
                if auth_err == "rate_limit_exceeded" and isinstance(key_rec, dict):
                    reply(
                        429,
                        {
                            "ok": False,
                            "error": auth_err,
                            "message": "Rate limit exceeded. Retry shortly.",
                            "retry_after_seconds": key_rec.get("retry_after", 30),
                        },
                        error_code=auth_err,
                        extra_headers={"Retry-After": str(key_rec.get("retry_after", 30))},
                    )
                else:
                    reply(
                        auth_status,
                        {
                            "ok": False,
                            "error": auth_err,
                            "message": "Provide a valid active API key via 'Authorization: Bearer ndwhatsapp_...' or 'X-API-Key'.",
                        },
                        error_code=auth_err,
                    )
                return

            assert key_rec is not None
            app_id = key_rec["app_id"]
            key_id = key_rec["id"]

            if path == "/api/v1/account/status" and method == "GET":
                wa_s = ctx.wa.get_status(include_qr=False)
                reply(
                    200,
                    {
                        "ok": True,
                        "service": APP_NAME,
                        "brand": BRAND_NAME,
                        "provider": "whatsapp_web_qr",
                        "unofficial_prototype": True,
                        "meta_cloud_required": False,
                        "connection_status": wa_s["connection_status"],
                        "session_status": wa_s["session_status"],
                        "reconnection_status": wa_s["reconnection_status"],
                        "connected": wa_s["connection_status"] == "connected",
                        "connected_at": wa_s["connected_at"],
                        "browser_channel": wa_s["browser_channel"],
                        "last_error": wa_s["last_error"],
                        "application": {
                            "id": app_id,
                            "name": key_rec["app_name"],
                            "daily_limit": key_rec["daily_limit"],
                            "rate_limit_per_min": key_rec["rate_limit_per_min"],
                        },
                        "api_key": {
                            "id": key_id,
                            "prefix": key_rec["key_prefix"],
                            "last4": key_rec["key_last4"],
                        },
                        "unofficial_notice": wa_s["unofficial_notice"],
                    },
                )
                return

            if path == "/api/v1/usage" and method == "GET":
                summary = ctx.db.get_usage_summary(app_id=app_id, api_key_id=key_id)
                app_summary = ctx.db.get_usage_summary(app_id=app_id)
                daily_limit = int(key_rec["daily_limit"] or 1000)
                used_today = int(app_summary["messages_today"])
                reply(
                    200,
                    {
                        "ok": True,
                        "application": {
                            "id": app_id,
                            "name": key_rec["app_name"],
                        },
                        "limits": {
                            "daily_limit": daily_limit,
                            "messages_today": used_today,
                            "remaining_today": max(0, daily_limit - used_today),
                            "rate_limit_per_min": int(key_rec["rate_limit_per_min"] or 60),
                            "rate_remaining_this_minute": key_rec.get("_rate_remaining", 0),
                        },
                        "api_key_usage": summary,
                        "application_usage": app_summary,
                    },
                )
                return

            if path == "/api/v1/messages/send" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    reply(400, {"ok": False, "error": "invalid_json", "message": err}, error_code="invalid_json")
                    return
                to_digits, phone_err = normalize_phone(str(data.get("to", "")))
                if phone_err or not to_digits:
                    reply(400, {"ok": False, "error": "invalid_phone", "message": phone_err}, error_code="invalid_phone")
                    return
                message = str(data.get("message", "")).strip()
                if not message:
                    reply(400, {"ok": False, "error": "empty_message", "message": "Field 'message' is required."}, error_code="empty_message")
                    return
                if len(message) > 4096:
                    reply(400, {"ok": False, "error": "message_too_long", "message": "Message exceeds 4096 characters."}, error_code="message_too_long")
                    return
                ref_id = str(data.get("reference_id", "")).strip() or None
                idem_key = self._extract_idempotency_key(data)
                if idem_key:
                    existing = ctx.db.get_message_by_idempotency(idem_key, app_id=app_id)
                    if existing and existing.get("status") in ("sent", "sent_unconfirmed", "processing"):
                        reply(
                            200 if existing["status"] == "sent" else 202,
                            {
                                "ok": existing["status"] == "sent",
                                "duplicate_prevented": True,
                                "message_id": existing["id"],
                                "to": existing["recipient"],
                                "status": existing["status"],
                                "sent_at": existing.get("sent_at"),
                                "reference_id": existing.get("reference_id"),
                                "provider": "whatsapp_web_qr",
                            },
                        )
                        return

                # Check daily limit
                daily_limit = int(key_rec["daily_limit"] or 1000)
                if ctx.db.count_messages_today(app_id) >= daily_limit:
                    ctx.db.record_message(
                        recipient=f"+{to_digits}",
                        body=message,
                        status="failed",
                        kind="text",
                        app_id=app_id,
                        api_key_id=key_id,
                        reference_id=ref_id,
                        idempotency_key=idem_key,
                        error_message="Daily application message limit exceeded.",
                    )
                    reply(429, {"ok": False, "error": "daily_limit_exceeded", "message": "Daily message quota reached for this application."}, error_code="daily_limit_exceeded")
                    return

                send_res = ctx.wa.send_message(to_digits, message)
                if send_res.get("ok"):
                    msg_rec = ctx.db.record_message(
                        recipient=f"+{to_digits}",
                        body=message,
                        status="sent",
                        kind="text",
                        app_id=app_id,
                        api_key_id=key_id,
                        reference_id=ref_id,
                        idempotency_key=idem_key,
                        sent_at=send_res.get("sent_at"),
                    )
                    reply(
                        200,
                        {
                            "ok": True,
                            "message_id": msg_rec["id"],
                            "to": msg_rec["recipient"],
                            "status": "sent",
                            "sent_at": msg_rec["sent_at"],
                            "reference_id": ref_id,
                            "provider": "whatsapp_web_qr",
                        },
                    )
                else:
                    err_code = send_res.get("error_code", "send_failed")
                    err_msg = send_res.get("error", "Message delivery failed.")
                    msg_rec = ctx.db.record_message(
                        recipient=f"+{to_digits}",
                        body=message,
                        status="failed",
                        kind="text",
                        app_id=app_id,
                        api_key_id=key_id,
                        reference_id=ref_id,
                        error_message=err_msg,
                    )
                    http_status = 503 if err_code in ("whatsapp_not_connected", "browser_closed") else 502
                    reply(
                        http_status,
                        {
                            "ok": False,
                            "error": err_code,
                            "message": err_msg,
                            "message_id": msg_rec["id"],
                            "status": "failed",
                        },
                        error_code=err_code,
                    )
                return

            if path == "/api/v1/otp/send" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    reply(400, {"ok": False, "error": "invalid_json", "message": err}, error_code="invalid_json")
                    return
                status_code, payload, err_code = self._process_otp_send(
                    data=data, app_id=app_id, api_key_id=key_id, daily_limit=int(key_rec["daily_limit"] or 1000)
                )
                reply(status_code, payload, error_code=err_code)
                return

            if path == "/api/v1/otp/verify" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    reply(400, {"ok": False, "error": "invalid_json", "message": err}, error_code="invalid_json")
                    return
                status_code, payload, err_code = self._process_otp_verify(data=data)
                reply(status_code, payload, error_code=err_code)
                return

            if path == "/api/v1/documents/send" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    reply(400, {"ok": False, "error": "invalid_json", "message": err}, error_code="invalid_json")
                    return
                to_digits, phone_err = normalize_phone(str(data.get("to", "")))
                if phone_err or not to_digits:
                    reply(400, {"ok": False, "error": "invalid_phone", "message": phone_err}, error_code="invalid_phone")
                    return
                caption = str(data.get("caption") or data.get("message") or "").strip()
                filename = str(data.get("filename", "")).strip()
                file_bytes: bytes | None = None
                declared_mime: str | None = str(data.get("mime_type", "")).strip() or None
                if data.get("invoice") and isinstance(data["invoice"], dict):
                    profile_id = str(data.get("profile_id", "")).strip()
                    saved_profile = ctx.db.get_business_profile(profile_id) if profile_id else {}
                    inline_profile = data.get("business") if isinstance(data.get("business"), dict) else {}
                    profile = {**(saved_profile or {}), **inline_profile}
                    if not profile.get("business_name") and data["invoice"].get("business_name"):
                        profile["business_name"] = data["invoice"]["business_name"]
                    if not profile.get("category") and data["invoice"].get("category"):
                        profile["category"] = data["invoice"]["category"]
                    file_bytes, gen_name = generate_invoice_pdf(profile, data["invoice"])
                    if not filename:
                        filename = gen_name
                    declared_mime = "application/pdf"
                    if not caption:
                        bname = profile.get("business_name") or BRAND_NAME
                        ty = data["invoice"].get("thank_you_message") or profile.get("thank_you_note") or ""
                        default_msg = profile.get("default_template") or ""
                        caption = default_msg or (f"Invoice {filename} from {bname}" + (f" - {ty}" if ty else ""))
                elif data.get("file_base64"):
                    if not filename:
                        filename = "document.pdf"
                    decoded, b64_mime, b64_err = decode_base64_payload(str(data["file_base64"]))
                    if b64_err or decoded is None:
                        reply(
                            400,
                            {
                                "ok": False,
                                "error": "invalid_base64",
                                "error_code": "invalid_base64",
                                "message": b64_err or "Invalid base64 document payload.",
                                "filename": filename,
                                "status": "failed",
                            },
                            error_code="invalid_base64",
                        )
                        return
                    file_bytes = decoded
                    declared_mime = declared_mime or b64_mime
                else:
                    reply(400, {"ok": False, "error": "missing_document", "message": "Provide 'file_base64' or 'invoice' object.", "status": "failed"}, error_code="missing_document")
                    return

                daily_limit = int(key_rec["daily_limit"] or 1000)
                if ctx.db.count_messages_today(app_id) >= daily_limit:
                    reply(429, {"ok": False, "error": "daily_limit_exceeded", "message": "Daily quota reached for this application."}, error_code="daily_limit_exceeded")
                    return

                http_status, payload, err_code = self._execute_attachment_send(
                    to_digits=to_digits,
                    filename=filename,
                    file_bytes=file_bytes,
                    declared_mime=declared_mime,
                    caption=caption,
                    app_id=app_id,
                    api_key_id=key_id,
                    reference_id=str(data.get("reference_id", "")).strip() or None,
                    idempotency_key=self._extract_idempotency_key(data),
                    body_prefix="Document",
                )
                payload.pop("message", None) if http_status == 200 and isinstance(payload.get("message"), dict) else None
                reply(http_status, payload, error_code=err_code)
                return

            reply(404, {"ok": False, "error": "not_found", "message": "API v1 endpoint not found."}, error_code="not_found")

        # ---------- Shared OTP Logic ----------

        def _process_otp_send(
            self,
            data: dict[str, Any],
            app_id: str | None,
            api_key_id: str | None,
            daily_limit: int = 1000,
        ) -> tuple[int, dict[str, Any], str | None]:
            to_digits, phone_err = normalize_phone(str(data.get("to", "")))
            if phone_err or not to_digits:
                return 400, {"ok": False, "error": "invalid_phone", "message": phone_err}, "invalid_phone"

            if app_id and ctx.db.count_messages_today(app_id) >= daily_limit:
                return (
                    429,
                    {"ok": False, "error": "daily_limit_exceeded", "message": "Daily quota reached for this application."},
                    "daily_limit_exceeded",
                )

            purpose = str(data.get("purpose", "verification")).strip()[:64] or "verification"
            default_len = int(ctx.db.get_setting("otp_default_length", "6") or 6)
            default_ttl = int(ctx.db.get_setting("otp_default_ttl_seconds", "300") or 300)
            max_attempts = int(ctx.db.get_setting("otp_max_attempts", "5") or 5)

            try:
                length = max(4, min(8, int(data.get("length", default_len))))
                ttl_seconds = max(30, min(3600, int(data.get("ttl_seconds", default_ttl))))
            except (TypeError, ValueError):
                return 400, {"ok": False, "error": "invalid_parameter", "message": "length and ttl_seconds must be integers."}, "invalid_parameter"

            code = generate_otp_code(length)
            code_hash, code_salt = hash_otp(code)
            template = str(data.get("template") or ctx.db.get_setting("otp_default_template", ""))
            if not template or "{code}" not in template:
                template = "Your {brand} verification code is {code}. It expires in {minutes} minutes. Do not share this code."

            minutes = max(1, round(ttl_seconds / 60))
            body = (
                template.replace("{brand}", BRAND_NAME)
                .replace("{code}", code)
                .replace("{minutes}", str(minutes))
                .replace("{purpose}", purpose)
            )
            masked_body = body.replace(code, "*" * length)

            send_res = ctx.wa.send_message(to_digits, body)
            if send_res.get("ok"):
                msg_rec = ctx.db.record_message(
                    recipient=f"+{to_digits}",
                    body=masked_body,
                    status="sent",
                    kind="otp",
                    app_id=app_id,
                    api_key_id=api_key_id,
                    reference_id=f"otp:{purpose}",
                    sent_at=send_res.get("sent_at"),
                )
                otp_rec = ctx.db.create_otp(
                    recipient=f"+{to_digits}",
                    purpose=purpose,
                    code_hash=code_hash,
                    code_salt=code_salt,
                    code_length=length,
                    ttl_seconds=ttl_seconds,
                    max_attempts=max_attempts,
                    status="sent",
                    app_id=app_id,
                    api_key_id=api_key_id,
                    message_id=msg_rec["id"],
                )
                return (
                    200,
                    {
                        "ok": True,
                        "otp_id": otp_rec["id"],
                        "message_id": msg_rec["id"],
                        "to": otp_rec["recipient"],
                        "purpose": purpose,
                        "status": "sent",
                        "expires_at": otp_rec["expires_at"],
                        "max_attempts": otp_rec["max_attempts"],
                    },
                    None,
                )

            err_code = send_res.get("error_code", "send_failed")
            err_msg = send_res.get("error", "OTP delivery failed.")
            msg_rec = ctx.db.record_message(
                recipient=f"+{to_digits}",
                body=masked_body,
                status="failed",
                kind="otp",
                app_id=app_id,
                api_key_id=api_key_id,
                reference_id=f"otp:{purpose}",
                error_message=err_msg,
            )
            otp_rec = ctx.db.create_otp(
                recipient=f"+{to_digits}",
                purpose=purpose,
                code_hash=code_hash,
                code_salt=code_salt,
                code_length=length,
                ttl_seconds=ttl_seconds,
                max_attempts=max_attempts,
                status="delivery_failed",
                app_id=app_id,
                api_key_id=api_key_id,
                message_id=msg_rec["id"],
            )
            http_status = 503 if err_code in ("whatsapp_not_connected", "browser_closed") else 502
            return (
                http_status,
                {
                    "ok": False,
                    "error": err_code,
                    "message": err_msg,
                    "otp_id": otp_rec["id"],
                    "message_id": msg_rec["id"],
                    "status": "delivery_failed",
                },
                err_code,
            )

        def _process_otp_verify(self, data: dict[str, Any]) -> tuple[int, dict[str, Any], str | None]:
            code = str(data.get("code", "")).strip()
            if not code or not code.isdigit():
                return 400, {"ok": False, "error": "invalid_code", "message": "Numeric 'code' is required."}, "invalid_code"

            otp_id = str(data.get("otp_id", "")).strip() or None
            purpose = str(data.get("purpose", "")).strip() or None
            recipient = None
            if data.get("to"):
                to_digits, phone_err = normalize_phone(str(data.get("to", "")))
                if phone_err:
                    return 400, {"ok": False, "error": "invalid_phone", "message": phone_err}, "invalid_phone"
                recipient = f"+{to_digits}"

            if not otp_id and not recipient:
                return 400, {"ok": False, "error": "missing_identifier", "message": "Provide 'otp_id' or 'to'."}, "missing_identifier"

            rec = ctx.db.get_otp_for_verify(otp_id=otp_id, recipient=recipient, purpose=purpose)
            if not rec:
                return 404, {"ok": False, "error": "otp_not_found", "message": "No matching OTP record found."}, "otp_not_found"

            if rec["status"] == "delivery_failed":
                return 400, {"ok": False, "error": "otp_not_delivered", "message": "This OTP failed delivery and cannot be verified."}, "otp_not_delivered"
            if rec["status"] == "verified":
                return 409, {"ok": False, "error": "otp_already_used", "message": "This OTP has already been verified."}, "otp_already_used"

            now_iso = utc_now_iso()
            if rec["expires_at"] <= now_iso:
                ctx.db.update_otp(rec["id"], status="expired")
                return 410, {"ok": False, "error": "otp_expired", "message": "This OTP has expired."}, "otp_expired"

            attempts = int(rec["attempts"])
            max_attempts = int(rec["max_attempts"])
            if attempts >= max_attempts:
                ctx.db.update_otp(rec["id"], status="locked")
                return 429, {"ok": False, "error": "otp_max_attempts", "message": "Maximum verification attempts exceeded."}, "otp_max_attempts"

            if verify_otp_hash(code, rec["code_salt"], rec["code_hash"]):
                ctx.db.update_otp(rec["id"], status="verified", verified_at=now_iso, attempts=attempts + 1)
                return (
                    200,
                    {
                        "ok": True,
                        "verified": True,
                        "otp_id": rec["id"],
                        "to": rec["recipient"],
                        "purpose": rec["purpose"],
                        "verified_at": now_iso,
                    },
                    None,
                )

            new_attempts = attempts + 1
            new_status = "locked" if new_attempts >= max_attempts else rec["status"]
            ctx.db.update_otp(rec["id"], attempts=new_attempts, status=new_status)
            return (
                400,
                {
                    "ok": False,
                    "verified": False,
                    "error": "otp_mismatch",
                    "message": "Invalid OTP code.",
                    "attempts_remaining": max(0, max_attempts - new_attempts),
                },
                "otp_mismatch",
            )

        # ---------- Admin Dashboard API ----------

        def _handle_admin(self, method: str, path: str, query: dict[str, list[str]]) -> None:
            # Public Auth Endpoints
            if path == "/api/admin/auth/state" and method == "GET":
                ctx.db.purge_expired_sessions()
                has_admin = ctx.db.has_admin()
                token = self._extract_session_token()
                admin = ctx.db.get_session_admin(hash_token(token)) if token else None
                device_unlocked = self._is_device_unlocked()
                locked = DEVICE_UNLOCK_ENABLED and (not device_unlocked) and (admin is None)
                if locked:
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "needs_device_unlock": True,
                            "device_unlocked": False,
                            "authenticated": False,
                        },
                    )
                    return
                # Auto-restore session from valid local trusted device credential (avoids repeated GitHub/unlock prompts)
                if admin is None and device_unlocked:
                    local_dev = load_local_device_token(RUNTIME_DIR)
                    dev_rec = (
                        ctx.db.get_trusted_device(hash_token(str(local_dev["device_token"])))
                        if local_dev and local_dev.get("device_token")
                        else None
                    )
                    if dev_rec:
                        bypass_gh = IS_FROZEN_EXE or not GITHUB_LOGIN_REQUIRED
                        target_user = dev_rec.get("github_login") or ("local_owner" if bypass_gh else "")
                        if target_user:
                            restored = ctx.db.get_admin_by_username(target_user)
                            if restored:
                                raw_tok, tok_hash = generate_session_token()
                                ctx.db.create_session(restored["id"], tok_hash, ADMIN_SESSION_TTL_HOURS, self._client_ip(), self.headers.get("User-Agent", ""))
                                secure_flag = "; Secure" if self._is_https() else ""
                                sess_cookie = f"{SESSION_COOKIE_NAME}={raw_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ADMIN_SESSION_TTL_HOURS * 3600}{secure_flag}"
                                self._send_json(
                                    200,
                                    {
                                        "ok": True,
                                        "needs_device_unlock": False,
                                        "device_unlocked": True,
                                        "github_oauth_enabled": GITHUB_OAUTH_ENABLED,
                                        "github_only": bool(GITHUB_LOGIN_REQUIRED and not IS_FROZEN_EXE),
                                        "needs_setup": False,
                                        "authenticated": True,
                                        "device_restored": True,
                                        "admin": {
                                            "id": restored["id"],
                                            "username": restored["username"],
                                            "full_name": restored["full_name"],
                                        },
                                        "brand": BRAND_NAME,
                                        "app_name": APP_NAME,
                                        "version": APP_VERSION,
                                        "mode": OPERATING_MODE,
                                        "github_required": False,
                                        "meta_cloud_required": False,
                                    },
                                    extra_headers={"Set-Cookie": sess_cookie},
                                )
                                return
                # Bypass GitHub Sign-In by default (EXE, source, and Render) unless ND_FORCE_GITHUB_OAUTH=true
                if (IS_FROZEN_EXE or not GITHUB_LOGIN_REQUIRED) and admin is None:
                    print(f"[AUTH] Local session established (mode={OPERATING_MODE}, github_oauth=optional)")
                    local_admin = ctx.db.get_admin_by_username("local_owner")
                    if not local_admin:
                        import secrets as _secrets
                        local_admin = ctx.db.create_admin("local_owner", "Owner", hash_password(_secrets.token_urlsafe(32)))
                    raw_tok, tok_hash = generate_session_token()
                    ctx.db.create_session(local_admin["id"], tok_hash, ADMIN_SESSION_TTL_HOURS, self._client_ip(), self.headers.get("User-Agent", ""))
                    secure_flag = "; Secure" if self._is_https() else ""
                    sess_cookie = f"{SESSION_COOKIE_NAME}={raw_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ADMIN_SESSION_TTL_HOURS * 3600}{secure_flag}"
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "needs_device_unlock": False,
                            "device_unlocked": True,
                            "github_oauth_enabled": False,
                            "github_only": False,
                            "needs_setup": False,
                            "authenticated": True,
                            "admin": {
                                "id": local_admin["id"],
                                "username": local_admin["username"],
                                "full_name": local_admin["full_name"],
                            },
                            "brand": BRAND_NAME,
                            "app_name": APP_NAME,
                            "version": APP_VERSION,
                            "mode": OPERATING_MODE,
                            "github_required": False,
                            "meta_cloud_required": False,
                        },
                        extra_headers={"Set-Cookie": sess_cookie},
                    )
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "needs_device_unlock": False,
                        "device_unlocked": device_unlocked,
                        "github_oauth_enabled": GITHUB_OAUTH_ENABLED,
                        "github_only": bool(GITHUB_LOGIN_REQUIRED and not IS_FROZEN_EXE),
                        "needs_setup": False,
                        "authenticated": admin is not None,
                        "admin": admin,
                        "brand": BRAND_NAME,
                        "app_name": APP_NAME,
                        "version": APP_VERSION,
                        "mode": OPERATING_MODE,
                        "github_required": bool(GITHUB_LOGIN_REQUIRED and not IS_FROZEN_EXE),
                        "meta_cloud_required": False,
                    },
                )
                return

            if path == "/api/admin/auth/unlock" and method == "POST":
                if not DEVICE_UNLOCK_ENABLED:
                    self._send_json(200, {"ok": True, "unlocked": True})
                    return
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": "Invalid request."})
                    return
                candidate = str(data.get("code", "")).strip()
                candidate_hash = hash_token(candidate)
                if not candidate or not hmac.compare_digest(candidate_hash, UNLOCK_CODE_HASH):
                    self._send_json(403, {"ok": False, "error": "invalid_code", "message": "Access denied."})
                    return
                device_sig = hmac.new(UNLOCK_CODE_HASH.encode("utf-8"), b"nd-device-unlock-v1", "sha256").hexdigest()
                secure_flag = "; Secure" if self._is_https() else ""
                cookie = f"{DEVICE_UNLOCK_COOKIE}={device_sig}; Path=/; HttpOnly; SameSite=Lax; Max-Age=315360000{secure_flag}"
                import secrets as _secrets
                raw_dev_tok = _secrets.token_urlsafe(32)
                bypass_gh = IS_FROZEN_EXE or not GITHUB_LOGIN_REQUIRED
                ctx.db.create_trusted_device(
                    hash_token(raw_dev_tok),
                    device_name=self.headers.get("User-Agent", "Desktop")[:80],
                    github_login="local_owner" if bypass_gh else "",
                )
                save_local_device_token(raw_dev_tok, github_login="local_owner" if bypass_gh else "", runtime_dir=RUNTIME_DIR)
                dev_cookie = f"{DEVICE_TOKEN_COOKIE}={raw_dev_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=315360000{secure_flag}"
                if bypass_gh:
                    # EXE or source without GitHub OAuth: unlock code logs directly into dashboard
                    local_admin = ctx.db.get_admin_by_username("local_owner")
                    if not local_admin:
                        local_admin = ctx.db.create_admin("local_owner", "Owner", hash_password(_secrets.token_urlsafe(32)))
                    else:
                        ctx.db.update_admin_login(local_admin["id"])
                    raw_tok, tok_hash = generate_session_token()
                    ctx.db.create_session(local_admin["id"], tok_hash, ADMIN_SESSION_TTL_HOURS, self._client_ip(), self.headers.get("User-Agent", ""))
                    sess_cookie = f"{SESSION_COOKIE_NAME}={raw_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ADMIN_SESSION_TTL_HOURS * 3600}{secure_flag}"
                    raw = json.dumps({"ok": True, "unlocked": True, "authenticated": True}).encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "application/json; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self._set_common_headers(is_api=True)
                    self.send_header("Set-Cookie", cookie)
                    self.send_header("Set-Cookie", dev_cookie)
                    self.send_header("Set-Cookie", sess_cookie)
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                raw = json.dumps({"ok": True, "unlocked": True}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self._set_common_headers(is_api=True)
                self.send_header("Set-Cookie", cookie)
                self.send_header("Set-Cookie", dev_cookie)
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/api/admin/auth/github/start" and method == "GET":
                if not GITHUB_OAUTH_ENABLED:
                    self._redirect("/?auth_error=github_not_configured")
                    return
                if not self._is_device_unlocked():
                    self._redirect("/?auth_error=device_locked")
                    return
                import secrets as _secrets
                oauth_state = _secrets.token_urlsafe(24)
                redirect_uri = self._oauth_redirect_uri()
                params = urllib.parse.urlencode(
                    {
                        "client_id": GITHUB_CLIENT_ID,
                        "redirect_uri": redirect_uri,
                        "scope": "read:user user:email",
                        "state": oauth_state,
                    }
                )
                secure_flag = "; Secure" if self._is_https() else ""
                state_cookie = f"{OAUTH_STATE_COOKIE}={oauth_state}; Path=/; HttpOnly; SameSite=Lax; Max-Age=600{secure_flag}"
                self._redirect(
                    f"https://github.com/login/oauth/authorize?{params}",
                    extra_headers=[("Set-Cookie", state_cookie)],
                )
                return

            if path == "/api/admin/auth/github/callback" and method == "GET":
                if not GITHUB_OAUTH_ENABLED:
                    self._redirect("/?auth_error=github_not_configured")
                    return
                if not self._is_device_unlocked():
                    self._redirect("/?auth_error=device_locked")
                    return
                err_param = (query.get("error") or [""])[0].strip()
                if err_param:
                    self._redirect(f"/?auth_error={urllib.parse.quote(err_param)}")
                    return
                code = (query.get("code") or [""])[0].strip()
                returned_state = (query.get("state") or [""])[0].strip()
                expected_state = self._cookie_value(OAUTH_STATE_COOKIE) or ""
                if not code or not returned_state or not expected_state or not hmac.compare_digest(returned_state, expected_state):
                    self._redirect("/?auth_error=invalid_oauth_state")
                    return
                try:
                    token_data = urllib.parse.urlencode(
                        {
                            "client_id": GITHUB_CLIENT_ID,
                            "client_secret": GITHUB_CLIENT_SECRET,
                            "code": code,
                            "redirect_uri": self._oauth_redirect_uri(),
                        }
                    ).encode("utf-8")
                    tok_req = urllib.request.Request(
                        "https://github.com/login/oauth/access_token",
                        data=token_data,
                        headers={
                            "Content-Type": "application/x-www-form-urlencoded",
                            "Accept": "application/json",
                            "User-Agent": "ND-WhatsApp-Gateway",
                        },
                        method="POST",
                    )
                    with urllib.request.urlopen(tok_req, timeout=15) as resp:
                        tok_json = json.loads(resp.read().decode("utf-8"))
                    access_token = tok_json.get("access_token", "")
                    if not access_token:
                        self._redirect("/?auth_error=token_exchange_failed")
                        return

                    info_req = urllib.request.Request(
                        "https://api.github.com/user",
                        headers={
                            "Authorization": f"Bearer {access_token}",
                            "Accept": "application/vnd.github+json",
                            "User-Agent": "ND-WhatsApp-Gateway",
                        },
                    )
                    with urllib.request.urlopen(info_req, timeout=15) as resp:
                        profile = json.loads(resp.read().decode("utf-8"))

                    gh_login = str(profile.get("login", "")).strip().lower()
                    full_name = str(profile.get("name") or gh_login or "Owner").strip()
                    if not gh_login:
                        self._redirect("/?auth_error=github_auth_failed")
                        return

                    # Single-owner lock: allow ONLY the configured GitHub account (or first verified login)
                    allowed_login = (ALLOWED_GITHUB_LOGIN or ctx.db.get_setting("allowed_github_login", "")).strip().lower()
                    if allowed_login and gh_login != allowed_login:
                        self._redirect("/?auth_error=unauthorized_github_account")
                        return
                    if not allowed_login:
                        ctx.db.set_settings({"allowed_github_login": gh_login})

                    admin = ctx.db.get_admin_by_username(gh_login)
                    if not admin:
                        import secrets as _secrets
                        admin = ctx.db.create_admin(gh_login, full_name, hash_password(_secrets.token_urlsafe(32)))
                    else:
                        ctx.db.update_admin_login(admin["id"])

                    raw_tok, tok_hash = generate_session_token()
                    ctx.db.create_session(
                        admin["id"],
                        tok_hash,
                        ADMIN_SESSION_TTL_HOURS,
                        self._client_ip(),
                        self.headers.get("User-Agent", ""),
                    )
                    import secrets as _secrets
                    raw_dev_tok = _secrets.token_urlsafe(32)
                    ctx.db.create_trusted_device(
                        hash_token(raw_dev_tok),
                        device_name=self.headers.get("User-Agent", "Browser")[:80],
                        github_login=gh_login,
                    )
                    save_local_device_token(raw_dev_tok, github_login=gh_login, runtime_dir=RUNTIME_DIR)
                    secure_flag = "; Secure" if self._is_https() else ""
                    sess_cookie = (
                        f"{SESSION_COOKIE_NAME}={raw_tok}; Path=/; HttpOnly; SameSite=Lax; "
                        f"Max-Age={ADMIN_SESSION_TTL_HOURS * 3600}{secure_flag}"
                    )
                    dev_cookie = (
                        f"{DEVICE_TOKEN_COOKIE}={raw_dev_tok}; Path=/; HttpOnly; SameSite=Lax; "
                        f"Max-Age=315360000{secure_flag}"
                    )
                    clear_state = f"{OAUTH_STATE_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_flag}"
                    self._redirect("/", extra_headers=[("Set-Cookie", sess_cookie), ("Set-Cookie", dev_cookie), ("Set-Cookie", clear_state)])
                except Exception:
                    self._redirect("/?auth_error=github_auth_failed")
                return

            if path == "/api/admin/auth/setup" and method == "POST":
                if GITHUB_OAUTH_ENABLED or DEVICE_UNLOCK_ENABLED:
                    self._send_json(403, {"ok": False, "error": "auth_locked", "message": "Direct setup is disabled."})
                    return
                if ctx.db.has_admin():
                    self._send_json(403, {"ok": False, "error": "already_initialized", "message": "Admin account already exists. Please log in."})
                    return
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                username = str(data.get("username", "")).strip()
                full_name = str(data.get("full_name", "Administrator")).strip()
                password = str(data.get("password", ""))
                if len(username) < 3:
                    self._send_json(400, {"ok": False, "error": "invalid_username", "message": "Username must be at least 3 characters."})
                    return
                if len(password) < 8:
                    self._send_json(400, {"ok": False, "error": "weak_password", "message": "Password must be at least 8 characters."})
                    return
                admin = ctx.db.create_admin(username, full_name, hash_password(password))
                raw_tok, tok_hash = generate_session_token()
                ctx.db.create_session(admin["id"], tok_hash, ADMIN_SESSION_TTL_HOURS, self._client_ip(), self.headers.get("User-Agent", ""))
                cookie = f"{SESSION_COOKIE_NAME}={raw_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ADMIN_SESSION_TTL_HOURS * 3600}"
                self._send_json(
                    201,
                    {"ok": True, "admin": admin, "token": raw_tok},
                    extra_headers={"Set-Cookie": cookie},
                )
                return

            if path == "/api/admin/auth/login" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                username = str(data.get("username", "")).strip()
                password = str(data.get("password", ""))
                admin = ctx.db.get_admin_by_username(username)
                if not admin or not verify_password(password, admin["password_hash"]):
                    self._send_json(401, {"ok": False, "error": "invalid_credentials", "message": "Invalid username or password."})
                    return
                ctx.db.update_admin_login(admin["id"])
                raw_tok, tok_hash = generate_session_token()
                ctx.db.create_session(admin["id"], tok_hash, ADMIN_SESSION_TTL_HOURS, self._client_ip(), self.headers.get("User-Agent", ""))
                safe_admin = {
                    "id": admin["id"],
                    "username": admin["username"],
                    "full_name": admin["full_name"],
                    "last_login_at": utc_now_iso(),
                }
                cookie = f"{SESSION_COOKIE_NAME}={raw_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ADMIN_SESSION_TTL_HOURS * 3600}"
                self._send_json(
                    200,
                    {"ok": True, "admin": safe_admin, "token": raw_tok},
                    extra_headers={"Set-Cookie": cookie},
                )
                return

            if path == "/api/admin/auth/logout" and method == "POST":
                data, _ = self._read_json()
                revoke_dev = bool(isinstance(data, dict) and data.get("revoke_device"))
                tok = self._extract_session_token()
                if tok:
                    ctx.db.delete_session(hash_token(tok))
                secure_flag = "; Secure" if self._is_https() else ""
                cookie = f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_flag}"
                extra = [("Set-Cookie", cookie)]
                if revoke_dev:
                    dev_cookie = (self._cookie_value(DEVICE_TOKEN_COOKIE) or "").strip()
                    if dev_cookie:
                        ctx.db.revoke_trusted_device(hash_token(dev_cookie))
                    local_dev = load_local_device_token(RUNTIME_DIR)
                    if local_dev and local_dev.get("device_token"):
                        ctx.db.revoke_trusted_device(hash_token(str(local_dev["device_token"])))
                    clear_local_device_token(RUNTIME_DIR)
                    extra.append(("Set-Cookie", f"{DEVICE_TOKEN_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_flag}"))
                    extra.append(("Set-Cookie", f"{DEVICE_UNLOCK_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_flag}"))
                raw = json.dumps({"ok": True, "device_revoked": revoke_dev}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self._set_common_headers(is_api=True)
                for k, v in extra:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/api/admin/auth/revoke-device" and method == "POST":
                tok = self._extract_session_token()
                admin_caller = ctx.db.get_session_admin(hash_token(tok)) if tok else None
                dev_cookie = (self._cookie_value(DEVICE_TOKEN_COOKIE) or "").strip()
                caller_dev = ctx.db.get_trusted_device(hash_token(dev_cookie)) if dev_cookie else None
                if not admin_caller and not caller_dev:
                    self._send_json(401, {"ok": False, "error": "unauthorized", "message": "Admin session or valid trusted-device token required."})
                    return
                data, _ = self._read_json()
                revoke_all = bool(admin_caller and isinstance(data, dict) and data.get("revoke_all", True))
                if tok:
                    ctx.db.delete_session(hash_token(tok))
                if dev_cookie:
                    ctx.db.revoke_trusted_device(hash_token(dev_cookie))
                local_dev = load_local_device_token(RUNTIME_DIR)
                if local_dev and local_dev.get("device_token"):
                    ctx.db.revoke_trusted_device(hash_token(str(local_dev["device_token"])))
                if revoke_all:
                    ctx.db.revoke_all_trusted_devices()
                    ctx.db.delete_all_sessions()
                clear_local_device_token(RUNTIME_DIR)
                secure_flag = "; Secure" if self._is_https() else ""
                raw = json.dumps({"ok": True, "device_revoked": True, "revoked_all": revoke_all}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self._set_common_headers(is_api=True)
                self.send_header("Set-Cookie", f"{SESSION_COOKIE_NAME}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_flag}")
                self.send_header("Set-Cookie", f"{DEVICE_TOKEN_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_flag}")
                self.send_header("Set-Cookie", f"{DEVICE_UNLOCK_COOKIE}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0{secure_flag}")
                self.end_headers()
                self.wfile.write(raw)
                return

            # All routes below require admin session
            admin = self._require_admin()
            if not admin:
                return

            if path == "/api/admin/auth/devices" and method == "GET":
                include_revoked = (query.get("include_revoked") or ["0"])[0] in ("1", "true")
                self._send_json(200, {"ok": True, "devices": ctx.db.list_trusted_devices(include_revoked=include_revoked)})
                return

            m_dev = re.match(r"^/api/admin/auth/devices/([^/]+)$", path)
            if m_dev and method == "DELETE":
                ok = ctx.db.revoke_trusted_device_by_id(m_dev.group(1))
                self._send_json(200 if ok else 404, {"ok": ok, "message": "Trusted device revoked." if ok else "Device not found or already revoked."})
                return

            if path == "/api/admin/auth/change-password" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                current = str(data.get("current_password", ""))
                new_pw = str(data.get("new_password", ""))
                rec = ctx.db.get_admin_by_username(admin["username"])
                if not rec or not verify_password(current, rec["password_hash"]):
                    self._send_json(400, {"ok": False, "error": "invalid_password", "message": "Current password is incorrect."})
                    return
                if len(new_pw) < 8:
                    self._send_json(400, {"ok": False, "error": "weak_password", "message": "New password must be at least 8 characters."})
                    return
                ctx.db.update_admin_password(admin["id"], hash_password(new_pw))
                self._send_json(200, {"ok": True, "message": "Password updated successfully."})
                return

            if path == "/api/admin/dashboard" and method == "GET":
                usage = ctx.db.get_usage_summary()
                wa_s = ctx.wa.get_status(include_qr=False)
                msgs, _ = ctx.db.list_messages(limit=8)
                logs = ctx.db.list_logs(limit=10)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "usage": usage,
                        "whatsapp": wa_s,
                        "recent_messages": msgs,
                        "recent_logs": logs,
                        "base_url": ctx.effective_base_url(self.headers),
                        "uptime_seconds": int(time.monotonic() - ctx.started_at),
                    },
                )
                return

            # WhatsApp Connection
            if path == "/api/admin/whatsapp/status" and method == "GET":
                self._send_json(200, {"ok": True, "whatsapp": ctx.wa.get_status(include_qr=True)})
                return

            if path == "/api/admin/whatsapp/connect" and method == "POST":
                st = ctx.wa.connect(wait=False)
                is_err = st.get("connection_status") == "error"
                is_starting = st.get("connection_status") in ("starting", "launching", "browser_ready", "loading_whatsapp")
                http_code = 503 if is_err else (202 if is_starting else 200)
                self._send_json(
                    http_code,
                    {
                        "ok": not is_err,
                        "accepted": is_starting,
                        "whatsapp": st,
                        "message": st.get("last_error") if is_err else "WhatsApp Web connection started in background.",
                    },
                )
                return

            if path == "/api/admin/whatsapp/disconnect" and method == "POST":
                data, _ = self._read_json()
                clear_session = bool((data or {}).get("clear_session", False))
                st = ctx.wa.disconnect(clear_session=clear_session)
                self._send_json(200, {"ok": True, "whatsapp": st})
                return

            if path == "/api/admin/whatsapp/heal" and method == "POST":
                st = ctx.wa.heal_session()
                is_err = st.get("connection_status") == "error"
                self._send_json(
                    503 if is_err else 200,
                    {
                        "ok": not is_err,
                        "whatsapp": st,
                        "message": st.get("last_error") if is_err else "Auto-Solver ran session recovery.",
                    },
                )
                return

            if path == "/api/admin/whatsapp/training/status" and method == "GET":
                self._send_json(200, ctx.wa.check_training_mode_status())
                return

            if path == "/api/admin/whatsapp/preview" and method == "GET":
                png = ctx.wa.get_live_preview_png()
                if not png:
                    self._send_json(503, {"ok": False, "error": "preview_unavailable", "message": "Browser session is not active. Click Connect WhatsApp first."})
                    return
                self._send_bytes(200, png, "image/png", is_api=True)
                return

            if path == "/api/admin/whatsapp/pairing-code" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                to_digits, phone_err = normalize_phone(str(data.get("phone", "")))
                if phone_err or not to_digits:
                    self._send_json(400, {"ok": False, "error": "invalid_phone", "message": phone_err})
                    return
                res = ctx.wa.request_pairing_code(to_digits)
                self._send_json(200 if res.get("ok") else 400, res)
                return

            # Applications
            if path == "/api/admin/applications" and method == "GET":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "applications": ctx.db.list_applications(),
                        "base_url": ctx.effective_base_url(self.headers),
                    },
                )
                return

            if path == "/api/admin/applications" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                name = str(data.get("name", "")).strip()
                if not name:
                    self._send_json(400, {"ok": False, "error": "missing_name", "message": "Application name is required."})
                    return
                try:
                    app = ctx.db.create_application(
                        name=name,
                        description=str(data.get("description", "")),
                        environment=str(data.get("environment", "production")),
                        webhook_url=str(data.get("webhook_url", "")),
                        daily_limit=int(data.get("daily_limit", ctx.db.get_setting("default_daily_limit", "1000"))),
                        rate_limit_per_min=int(data.get("rate_limit_per_min", ctx.db.get_setting("default_rate_limit_per_min", "60"))),
                    )
                    self._send_json(201, {"ok": True, "application": app})
                except Exception as exc:
                    self._send_json(409, {"ok": False, "error": "duplicate_or_invalid", "message": str(exc)})
                return

            m_app = re.match(r"^/api/admin/applications/([^/]+)$", path)
            if m_app:
                app_id = m_app.group(1)
                if method == "PUT":
                    data, err = self._read_json()
                    if err or data is None:
                        self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                        return
                    try:
                        updated = ctx.db.update_application(app_id, data)
                        if not updated:
                            self._send_json(404, {"ok": False, "error": "not_found", "message": "Application not found."})
                            return
                        self._send_json(200, {"ok": True, "application": updated})
                    except Exception as exc:
                        self._send_json(400, {"ok": False, "error": "update_failed", "message": str(exc)})
                    return
                if method == "DELETE":
                    ok = ctx.db.delete_application(app_id)
                    self._send_json(200 if ok else 404, {"ok": ok})
                    return

            # API Keys
            if path == "/api/admin/keys" and method == "GET":
                app_id = (query.get("app_id") or [""])[0].strip() or None
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "keys": ctx.db.list_api_keys(app_id=app_id),
                        "base_url": ctx.effective_base_url(self.headers),
                    },
                )
                return

            if path == "/api/admin/keys" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                app_id = str(data.get("app_id", "")).strip()
                name = str(data.get("name", "")).strip() or "Primary API Key"
                if not ctx.db.get_application(app_id):
                    self._send_json(404, {"ok": False, "error": "app_not_found", "message": "Selected application does not exist."})
                    return
                full_key, key_hash, key_prefix, last4 = generate_api_key()
                rec = ctx.db.create_api_key(app_id=app_id, name=name, key_prefix=key_prefix, key_last4=last4, key_hash=key_hash)
                self._send_json(
                    201,
                    {
                        "ok": True,
                        "key": rec,
                        "plain_api_key": full_key,
                        "warning": "Copy this API key now. For security, it is stored hashed and will not be shown again.",
                        "base_url": ctx.effective_base_url(self.headers),
                    },
                )
                return

            m_revoke = re.match(r"^/api/admin/keys/([^/]+)/revoke$", path)
            if m_revoke and method == "POST":
                ok = ctx.db.revoke_api_key(m_revoke.group(1))
                self._send_json(200 if ok else 404, {"ok": ok, "message": "API key closed/revoked." if ok else "Key not found or already closed."})
                return

            m_reactivate = re.match(r"^/api/admin/keys/([^/]+)/reactivate$", path)
            if m_reactivate and method == "POST":
                ok = ctx.db.reactivate_api_key(m_reactivate.group(1))
                self._send_json(200 if ok else 404, {"ok": ok, "message": "API key re-opened and active." if ok else "Key not found."})
                return

            m_key = re.match(r"^/api/admin/keys/([^/]+)$", path)
            if m_key:
                key_id = m_key.group(1)
                if method == "PUT":
                    data, err = self._read_json()
                    if err or data is None:
                        self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                        return
                    updated = ctx.db.update_api_key(
                        key_id,
                        name=data.get("name"),
                        is_active=data.get("is_active") if "is_active" in data else None,
                    )
                    if not updated:
                        self._send_json(404, {"ok": False, "error": "not_found", "message": "API key not found."})
                        return
                    self._send_json(200, {"ok": True, "key": updated})
                    return
                if method == "DELETE":
                    ok = ctx.db.delete_api_key(key_id)
                    self._send_json(200 if ok else 404, {"ok": ok})
                    return

            # Bulk Messaging (Excel / CSV: From | To [supports dual] | Content)
            if path == "/api/admin/bulk/template" and method == "GET":
                xlsx_bytes = generate_bulk_template_xlsx()
                self._send_bytes(
                    200,
                    xlsx_bytes,
                    "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
                    filename="ND_Bulk_Message_Template.xlsx",
                    is_api=True,
                )
                return

            if path == "/api/admin/bulk/parse" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                filename = str(data.get("filename", "bulk.xlsx"))
                b64 = str(data.get("file_base64", "")).split(",")[-1]
                if not b64:
                    self._send_json(400, {"ok": False, "error": "missing_file", "message": "Upload an .xlsx or .csv file."})
                    return
                try:
                    raw = base64.b64decode(b64)
                    parsed = parse_bulk_file(filename, raw)
                    self._send_json(200, {"ok": True, "parsed": parsed})
                except Exception as exc:
                    self._send_json(400, {"ok": False, "error": "parse_failed", "message": str(exc)})
                return

            if path == "/api/admin/bulk/send" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                items = data.get("items") or []
                app_id = str(data.get("app_id", "")).strip() or None
                if not isinstance(items, list) or not items:
                    self._send_json(400, {"ok": False, "error": "empty_items", "message": "No valid recipients to send."})
                    return
                results: list[dict[str, Any]] = []
                sent_cnt = 0
                fail_cnt = 0
                for item in items[:200]:
                    to_digits, phone_err = normalize_phone(str(item.get("to", "")))
                    content = str(item.get("content", "")).strip()
                    sender_label = str(item.get("from", "")).strip()
                    if phone_err or not to_digits or not content:
                        fail_cnt += 1
                        err_msg = phone_err or "Message content is empty."
                        results.append({"to": item.get("to", ""), "from": sender_label, "status": "failed", "error": err_msg})
                        continue
                    send_res = ctx.wa.send_message(to_digits, content)
                    if send_res.get("ok"):
                        sent_cnt += 1
                        rec = ctx.db.record_message(
                            recipient=f"+{to_digits}",
                            body=content,
                            status="sent",
                            kind="bulk",
                            app_id=app_id,
                            reference_id=f"bulk:{sender_label}" if sender_label else "bulk",
                            sent_at=send_res.get("sent_at"),
                        )
                        results.append({"to": f"+{to_digits}", "from": sender_label, "status": "sent", "message_id": rec["id"]})
                    else:
                        fail_cnt += 1
                        err_msg = send_res.get("error", "Delivery failed.")
                        rec = ctx.db.record_message(
                            recipient=f"+{to_digits}",
                            body=content,
                            status="failed",
                            kind="bulk",
                            app_id=app_id,
                            reference_id=f"bulk:{sender_label}" if sender_label else "bulk",
                            error_message=err_msg,
                        )
                        results.append({"to": f"+{to_digits}", "from": sender_label, "status": "failed", "message_id": rec["id"], "error": err_msg})
                self._send_json(
                    200 if sent_cnt > 0 or fail_cnt == 0 else 503,
                    {
                        "ok": sent_cnt > 0,
                        "total": len(results),
                        "sent": sent_cnt,
                        "failed": fail_cnt,
                        "results": results,
                        "message": f"Bulk completed: {sent_cnt} sent, {fail_cnt} failed.",
                    },
                )
                return

            # Business Profiles / Industry Formats (Hospital, School, Shop, Custom)
            if path == "/api/admin/profiles" and method == "GET":
                self._send_json(200, {"ok": True, "profiles": ctx.db.list_business_profiles()})
                return

            if path == "/api/admin/profiles" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                if not str(data.get("business_name", "")).strip():
                    self._send_json(400, {"ok": False, "error": "missing_name", "message": "Business / Hospital / School name is required."})
                    return
                prof = ctx.db.create_business_profile(data)
                self._send_json(201, {"ok": True, "profile": prof})
                return

            m_prof = re.match(r"^/api/admin/profiles/([^/]+)$", path)
            if m_prof:
                pid = m_prof.group(1)
                if method == "PUT":
                    data, err = self._read_json()
                    if err or data is None:
                        self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                        return
                    updated = ctx.db.update_business_profile(pid, data)
                    if not updated:
                        self._send_json(404, {"ok": False, "error": "not_found", "message": "Profile not found."})
                        return
                    self._send_json(200, {"ok": True, "profile": updated})
                    return
                if method == "DELETE":
                    ok = ctx.db.delete_business_profile(pid)
                    self._send_json(200 if ok else 404, {"ok": ok})
                    return

            # Direct File / PDF / Image Attachment Send from Admin Console
            if path == "/api/admin/documents/send" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                to_digits, phone_err = normalize_phone(str(data.get("to", "")))
                if phone_err or not to_digits:
                    self._send_json(400, {"ok": False, "error": "invalid_phone", "message": phone_err})
                    return
                caption = str(data.get("caption") or data.get("message") or "").strip()
                filename = str(data.get("filename", "")).strip() or "attachment.pdf"
                raw_b64 = str(data.get("file_base64", ""))
                if not raw_b64.strip():
                    self._send_json(400, {"ok": False, "error": "missing_file", "message": "Select a file to attach.", "status": "failed"})
                    return
                file_bytes, b64_mime, b64_err = decode_base64_payload(raw_b64)
                if b64_err or file_bytes is None:
                    self._send_json(400, {"ok": False, "error": "invalid_base64", "message": b64_err or "Invalid file payload.", "status": "failed"})
                    return
                declared_mime = str(data.get("mime_type", "")).strip() or b64_mime
                app_id = str(data.get("app_id", "")).strip() or None
                http_status, payload, _ = self._execute_attachment_send(
                    to_digits=to_digits,
                    filename=filename,
                    file_bytes=file_bytes,
                    declared_mime=declared_mime,
                    caption=caption,
                    app_id=app_id,
                    api_key_id=None,
                    reference_id=str(data.get("reference_id", "")).strip() or None,
                    idempotency_key=self._extract_idempotency_key(data),
                    body_prefix="Attachment",
                )
                self._send_json(http_status, payload)
                return

            # Invoice / Receipt PDF Preview & Send
            if path == "/api/admin/invoices/pdf" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                pid = str(data.get("profile_id", "")).strip()
                profile = ctx.db.get_business_profile(pid) if pid else {}
                pdf_bytes, filename = generate_invoice_pdf(profile or {}, data.get("invoice") or data)
                self._send_bytes(200, pdf_bytes, "application/pdf", filename=filename, is_api=True)
                return

            if path == "/api/admin/invoices/send" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                to_digits, phone_err = normalize_phone(str(data.get("to", "")))
                if phone_err or not to_digits:
                    self._send_json(400, {"ok": False, "error": "invalid_phone", "message": phone_err})
                    return
                pid = str(data.get("profile_id", "")).strip()
                app_id = str(data.get("app_id", "")).strip() or None
                profile = ctx.db.get_business_profile(pid) if pid else {}
                inv = data.get("invoice") or data
                pdf_bytes, filename = generate_invoice_pdf(profile or {}, inv)
                ty_note = str(inv.get("thank_you_message") or (profile or {}).get("thank_you_note") or "").strip()
                default_cap = f"Invoice {filename} from {(profile or {}).get('business_name') or inv.get('business_name') or BRAND_NAME}" + (f" - {ty_note}" if ty_note else "")
                caption = str(data.get("caption") or data.get("message") or default_cap).strip()
                http_status, payload, _ = self._execute_attachment_send(
                    to_digits=to_digits,
                    filename=filename,
                    file_bytes=pdf_bytes,
                    declared_mime="application/pdf",
                    caption=caption,
                    app_id=app_id,
                    api_key_id=None,
                    reference_id=filename,
                    idempotency_key=self._extract_idempotency_key(data),
                    body_prefix="Invoice PDF",
                )
                self._send_json(http_status, payload)
                return

            # Messages
            if path == "/api/admin/messages" and method == "GET":
                search = (query.get("search") or [""])[0].strip()
                status = (query.get("status") or [""])[0].strip()
                kind = (query.get("kind") or [""])[0].strip()
                app_id = (query.get("app_id") or [""])[0].strip()
                limit = int((query.get("limit") or ["100"])[0])
                offset = int((query.get("offset") or ["0"])[0])
                rows, total = ctx.db.list_messages(search=search, status=status, kind=kind, app_id=app_id, limit=limit, offset=offset)
                self._send_json(200, {"ok": True, "messages": rows, "total": total})
                return

            if path == "/api/admin/messages/export" and method == "GET":
                rows, _ = ctx.db.list_messages(limit=500)
                buf = io.StringIO()
                writer = csv.writer(buf)
                writer.writerow(["ID", "Application", "Recipient", "Kind", "Status", "Provider", "Reference ID", "Error", "Created At", "Sent At", "Body"])
                for r in rows:
                    writer.writerow([
                        r.get("id", ""),
                        r.get("app_name") or "Admin Console",
                        r.get("recipient", ""),
                        r.get("kind", ""),
                        r.get("status", ""),
                        r.get("provider", ""),
                        r.get("reference_id") or "",
                        r.get("error_message") or "",
                        r.get("created_at", ""),
                        r.get("sent_at") or "",
                        r.get("body", ""),
                    ])
                self._send_bytes(200, buf.getvalue().encode("utf-8-sig"), "text/csv; charset=utf-8", filename="nd_whatsapp_messages.csv", is_api=True)
                return

            if path == "/api/admin/messages/send" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                to_digits, phone_err = normalize_phone(str(data.get("to", "")))
                if phone_err or not to_digits:
                    self._send_json(400, {"ok": False, "error": "invalid_phone", "message": phone_err})
                    return
                message = str(data.get("message", "")).strip()
                if not message:
                    self._send_json(400, {"ok": False, "error": "empty_message", "message": "Message text is required."})
                    return
                app_id = str(data.get("app_id", "")).strip() or None
                ref_id = str(data.get("reference_id", "")).strip() or "admin_console"
                idem_key = self._extract_idempotency_key(data)
                if idem_key:
                    existing = ctx.db.get_message_by_idempotency(idem_key, app_id=app_id)
                    if existing and existing.get("status") in ("sent", "sent_unconfirmed", "processing"):
                        st = existing["status"]
                        self._send_json(
                            200 if st == "sent" else 202,
                            {
                                "ok": st == "sent",
                                "duplicate_prevented": True,
                                "status": st,
                                "message": existing,
                            },
                        )
                        return
                send_res = ctx.wa.send_message(to_digits, message)
                if send_res.get("ok"):
                    rec = ctx.db.record_message(
                        recipient=f"+{to_digits}",
                        body=message,
                        status="sent",
                        kind="text",
                        app_id=app_id,
                        reference_id=ref_id,
                        idempotency_key=idem_key,
                        sent_at=send_res.get("sent_at"),
                    )
                    self._send_json(200, {"ok": True, "status": "sent", "message": rec})
                elif send_res.get("status") == "sent_unconfirmed":
                    err_msg = send_res.get("error", "Message submitted but outgoing bubble not confirmed.")
                    rec = ctx.db.record_message(
                        recipient=f"+{to_digits}",
                        body=message,
                        status="sent_unconfirmed",
                        kind="text",
                        app_id=app_id,
                        reference_id=ref_id,
                        idempotency_key=idem_key,
                        error_message=err_msg,
                    )
                    self._send_json(202, {"ok": False, "uncertain": True, "error": "sent_unconfirmed", "status": "sent_unconfirmed", "message": err_msg, "record": rec})
                else:
                    err_code = send_res.get("error_code", "send_failed")
                    err_msg = send_res.get("error", "Message delivery failed.")
                    rec = ctx.db.record_message(
                        recipient=f"+{to_digits}",
                        body=message,
                        status="failed",
                        kind="text",
                        app_id=app_id,
                        reference_id=ref_id,
                        error_message=err_msg,
                    )
                    http_status = 503 if err_code in ("whatsapp_not_connected", "browser_closed") else 502
                    self._send_json(http_status, {"ok": False, "error": err_code, "message": err_msg, "record": rec})
                return

            # OTP Admin Tools
            if path == "/api/admin/otps" and method == "GET":
                self._send_json(200, {"ok": True, "otps": ctx.db.list_otps(limit=100)})
                return

            if path == "/api/admin/otp/send" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                app_id = str(data.get("app_id", "")).strip() or None
                status_code, payload, _ = self._process_otp_send(data=data, app_id=app_id, api_key_id=None)
                self._send_json(status_code, payload)
                return

            if path == "/api/admin/otp/verify" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                status_code, payload, _ = self._process_otp_verify(data=data)
                self._send_json(status_code, payload)
                return

            # Logs
            if path == "/api/admin/logs" and method == "GET":
                limit = int((query.get("limit") or ["100"])[0])
                app_id = (query.get("app_id") or [""])[0].strip()
                self._send_json(200, {"ok": True, "logs": ctx.db.list_logs(limit=limit, app_id=app_id)})
                return

            # Settings
            if path == "/api/admin/settings" and method == "GET":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "settings": ctx.db.get_settings(),
                        "effective_base_url": ctx.effective_base_url(self.headers),
                    },
                )
                return

            if path == "/api/admin/settings" and method == "PUT":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                allowed_keys = {
                    "gateway_base_url",
                    "otp_default_length",
                    "otp_default_ttl_seconds",
                    "otp_max_attempts",
                    "otp_default_template",
                    "default_rate_limit_per_min",
                    "default_daily_limit",
                    "wa_browser_channel",
                    "wa_headless",
                    "wa_send_timeout_seconds",
                }
                clean = {k: str(v).strip() for k, v in data.items() if k in allowed_keys}
                updated = ctx.db.set_settings(clean)
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "settings": updated,
                        "effective_base_url": ctx.effective_base_url(self.headers),
                    },
                )
                return

            if path == "/api/admin/backup" and method == "GET":
                data = ctx.db.export_backup_bytes()
                self._send_bytes(200, data, "application/octet-stream", filename="nd_gateway_backup.db", is_api=True)
                return

            self._send_json(404, {"ok": False, "error": "not_found", "message": "Admin endpoint not found."})

        # ---------- Static SPA Serving ----------

        def _serve_static(self, req_path: str) -> None:
            rel = req_path.lstrip("/")
            if not rel:
                rel = "index.html"
            target = (STATIC_DIR / rel).resolve()
            static_root = STATIC_DIR.resolve()
            if not str(target).startswith(str(static_root)) or not target.is_file():
                # SPA fallback for client routes
                target = static_root / "index.html"
            if not target.is_file():
                self._send_bytes(404, b"Static frontend missing.", "text/plain; charset=utf-8")
                return
            mime, _ = mimetypes.guess_type(str(target))
            data = target.read_bytes()
            self._send_bytes(200, data, mime or "application/octet-stream", is_api=False)

    return GatewayHandler


def create_server(host: str, port: int, ctx: GatewayContext) -> ThreadingHTTPServer:
    handler = make_handler(ctx)
    return ThreadingHTTPServer((host, port), handler)
