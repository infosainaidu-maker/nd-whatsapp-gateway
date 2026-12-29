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
    APP_NAME,
    APP_VERSION,
    BRAND_NAME,
    DEVICE_UNLOCK_ENABLED,
    IS_FROZEN_EXE,
    MAX_BODY_BYTES,
    OPERATING_MODE,
    PUBLIC_BASE_URL,
    RUNTIME_DIR,
    STATIC_DIR,
    UNLOCK_CODE_HASH,
    WEBHOOK_DEFAULT_SECRET,
    WEBHOOK_TIMEOUT_SECONDS,
)
from database import Database, utc_now_iso
from device_auth import clear_local_device_token, load_local_device_token, save_local_device_token
from doc_utils import generate_bulk_template_xlsx, generate_invoice_pdf, parse_bulk_file
from file_validation import decode_base64_payload, validate_attachment
from security import (
    SlidingWindowRateLimiter,
    generate_api_key,
    generate_otp_code,
    generate_request_id,
    generate_session_token,
    generate_webhook_secret,
    hash_otp,
    hash_password,
    hash_token,
    normalize_phone,
    redact_secrets,
    sign_webhook_payload,
    verify_otp_hash,
    verify_password,
    verify_webhook_signature,
)
from whatsapp_service import WhatsAppWebService

SESSION_COOKIE_NAME = "nd_wa_session"
DEVICE_UNLOCK_COOKIE = "nd_device_unlocked"
DEVICE_TOKEN_COOKIE = "nd_device_token"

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

    def dispatch_webhook_event(self, event_type: str, data: dict[str, Any], event_id: str | None = None) -> str:
        """Asynchronously send HMAC-SHA256 signed webhook events to subscribed active webhooks."""
        import secrets as _secrets
        eid = event_id or f"evt_{_secrets.token_hex(8)}"
        payload = {
            "event_id": eid,
            "event": event_type,
            "timestamp": utc_now_iso(),
            "version": APP_VERSION,
            "data": data,
        }
        raw = json.dumps(payload, ensure_ascii=False).encode("utf-8")
        hooks = self.db.list_webhooks(include_secret=True)
        targets = [
            h for h in hooks
            if h.get("is_active") and (event_type in (h.get("events") or []) or "*" in (h.get("events") or []))
        ]
        if not targets:
            return eid

        def _send_all() -> None:
            for h in targets:
                wh_id = h["id"]
                ev_key = f"{eid}:{wh_id}"
                url = str(h.get("url") or "").strip()
                secret = str(h.get("secret") or WEBHOOK_DEFAULT_SECRET or "")
                sig = sign_webhook_payload(secret, raw) if secret else ""
                headers = {
                    "Content-Type": "application/json",
                    "User-Agent": f"NDWhatsAppGateway/{APP_VERSION}",
                    "X-ND-Event": event_type,
                    "X-ND-Event-Id": eid,
                }
                if sig:
                    headers["X-ND-Signature-256"] = sig
                try:
                    req = urllib.request.Request(url, data=raw, headers=headers, method="POST")
                    with urllib.request.urlopen(req, timeout=WEBHOOK_TIMEOUT_SECONDS) as resp:
                        code = int(resp.status)
                    self.db.touch_webhook_delivery(wh_id, code, None)
                    self.db.record_webhook_event(
                        event_id=ev_key,
                        event_type=event_type,
                        webhook_id=wh_id,
                        direction="outbound",
                        payload_json=raw.decode("utf-8", errors="ignore"),
                        status="delivered",
                        http_status=code,
                    )
                except Exception as exc:
                    err_txt = redact_secrets(str(exc))[:240]
                    code = getattr(exc, "code", None)
                    self.db.touch_webhook_delivery(wh_id, code, err_txt)
                    self.db.record_webhook_event(
                        event_id=ev_key,
                        event_type=event_type,
                        webhook_id=wh_id,
                        direction="outbound",
                        payload_json=raw.decode("utf-8", errors="ignore"),
                        status="failed",
                        http_status=code,
                        error_message=err_txt,
                    )

        threading.Thread(target=_send_all, daemon=True).start()
        return eid


def _parse_multipart_form_data(content_type: str, raw_body: bytes) -> tuple[dict[str, str], dict[str, dict[str, Any]], str | None]:
    """Pure-stdlib multipart/form-data parser (no deprecated cgi module)."""
    m = re.search(r'boundary=(?:"([^"]+)"|([^;\s]+))', content_type or "", re.IGNORECASE)
    if not m:
        return {}, {}, "Missing multipart boundary in Content-Type header."
    boundary = (m.group(1) or m.group(2)).encode("latin-1")
    delim = b"--" + boundary
    parts = raw_body.split(delim)
    fields: dict[str, str] = {}
    files: dict[str, dict[str, Any]] = {}
    for part in parts[1:]:
        if part.startswith(b"--"):
            break
        if part.startswith(b"\r\n"):
            part = part[2:]
        elif part.startswith(b"\n"):
            part = part[1:]
        sep = b"\r\n\r\n"
        idx = part.find(sep)
        if idx == -1:
            sep = b"\n\n"
            idx = part.find(sep)
        if idx == -1:
            continue
        hdr_raw = part[:idx].decode("utf-8", errors="ignore")
        body = part[idx + len(sep):]
        if body.endswith(b"\r\n"):
            body = body[:-2]
        elif body.endswith(b"\n"):
            body = body[:-1]
        cd_match = re.search(r'Content-Disposition:.*?name="([^"]+)"', hdr_raw, re.IGNORECASE)
        if not cd_match:
            continue
        field_name = cd_match.group(1)
        fn_match = re.search(r'filename="([^"]*)"', hdr_raw, re.IGNORECASE)
        ct_match = re.search(r'Content-Type:\s*([^\r\n;]+)', hdr_raw, re.IGNORECASE)
        if fn_match:
            files[field_name] = {
                "filename": os.path.basename(fn_match.group(1)) or "upload.bin",
                "content_type": (ct_match.group(1).strip() if ct_match else "application/octet-stream"),
                "data": body,
            }
        else:
            fields[field_name] = body.decode("utf-8", errors="replace").strip()
    return fields, files, None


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
                    "Content-Type, Authorization, X-API-Key, Idempotency-Key, X-Request-ID, X-ND-Signature-256, X-ND-Event-Id",
                )
                self.send_header(
                    "Access-Control-Expose-Headers",
                    "X-Request-ID, X-RateLimit-Remaining, Retry-After",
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

        def _is_access_gate_active(self) -> bool:
            """Return True whenever an env unlock hash OR DB access code exists (or on first run)."""
            return bool(DEVICE_UNLOCK_ENABLED or ctx.db.has_any_access_code(active_only=False))

        def _is_device_unlocked(self) -> bool:
            dev_cookie = (self._cookie_value(DEVICE_TOKEN_COOKIE) or "").strip()
            if dev_cookie and ctx.db.get_trusted_device(hash_token(dev_cookie)):
                return True
            if UNLOCK_CODE_HASH:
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

        def _verify_access_code_candidate(self, candidate: str) -> tuple[bool, str | None]:
            """Validate candidate access code against env hash and DB access_codes table.

            Returns (valid, error_message). Rejects invalid, expired, and revoked codes.
            """
            code = (candidate or "").strip()
            if not code:
                return False, "Access code is required."
            if UNLOCK_CODE_HASH:
                if hmac.compare_digest(hash_token(code), UNLOCK_CODE_HASH):
                    return True, None
            now_iso = utc_now_iso()
            saw_expired = False
            saw_revoked = False
            for rec in ctx.db.get_active_access_codes_for_verify():
                if verify_otp_hash(code, rec["code_salt"], rec["code_hash"]):
                    if not rec["is_active"] or rec.get("revoked_at"):
                        saw_revoked = True
                        continue
                    if rec.get("expires_at") and rec["expires_at"] <= now_iso:
                        saw_expired = True
                        continue
                    ctx.db.touch_access_code(rec["id"])
                    return True, None
            if saw_revoked:
                return False, "This access code has been revoked."
            if saw_expired:
                return False, "This access code has expired."
            return False, "Invalid access code. Access denied."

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
                ctx.db.upsert_inbox_message(
                    wa_message_id=updated["id"],
                    direction="out",
                    contact_name="",
                    phone=f"+{to_digits}",
                    body=caption or f"[{body_prefix}: {validated.filename}]",
                    media_filename=validated.filename,
                    media_type=validated.media_kind,
                    status="sent",
                    event_ts=updated.get("sent_at"),
                )
                ctx.dispatch_webhook_event("message.status", {
                    "message_id": updated["id"],
                    "to": updated["recipient"],
                    "status": "sent",
                    "kind": validated.media_kind,
                    "filename": validated.filename,
                    "reference_id": ref,
                })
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
                ctx.db.upsert_inbox_message(
                    wa_message_id=updated["id"],
                    direction="out",
                    contact_name="",
                    phone=f"+{to_digits}",
                    body=caption or f"[{body_prefix}: {validated.filename}]",
                    media_filename=validated.filename,
                    media_type=validated.media_kind,
                    status="sent_unconfirmed",
                    event_ts=updated.get("created_at"),
                )
                ctx.dispatch_webhook_event("message.status", {
                    "message_id": updated["id"],
                    "to": updated["recipient"],
                    "status": "sent_unconfirmed",
                    "kind": validated.media_kind,
                    "filename": validated.filename,
                    "reference_id": ref,
                })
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
            ctx.dispatch_webhook_event("message.status", {
                "message_id": updated["id"],
                "to": updated["recipient"],
                "status": "failed",
                "error_code": err_code,
                "kind": validated.media_kind,
                "filename": validated.filename,
            })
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
            req_id = (self.headers.get("X-Request-ID") or "").strip()[:64] or generate_request_id()

            # Signed inbound webhook endpoint (authenticates via X-ND-Signature-256)
            if path == "/api/v1/webhooks/inbound" and method == "POST":
                try:
                    length = int(self.headers.get("Content-Length", "0") or "0")
                except ValueError:
                    self._send_json(400, {"ok": False, "request_id": req_id, "error": "invalid_content_length", "message": "Invalid Content-Length."})
                    return
                if length <= 0 or length > MAX_BODY_BYTES:
                    self._send_json(400, {"ok": False, "request_id": req_id, "error": "invalid_payload_size", "message": "Empty or oversized payload."})
                    return
                raw_body = self.rfile.read(length)
                self._body_consumed = True
                sig_hdr = (self.headers.get("X-ND-Signature-256") or "").strip()
                secret = WEBHOOK_DEFAULT_SECRET or ctx.db.get_setting("webhook_inbound_secret", "")
                if not secret:
                    self._send_json(503, {"ok": False, "request_id": req_id, "error": "webhook_secret_not_configured", "message": "Configure ND_WEBHOOK_SECRET to accept signed inbound webhooks."})
                    return
                if not verify_webhook_signature(secret, raw_body, sig_hdr):
                    self._send_json(401, {"ok": False, "request_id": req_id, "error": "invalid_signature", "message": "Invalid X-ND-Signature-256 signature."})
                    return
                try:
                    evt_data = json.loads(raw_body.decode("utf-8"))
                except Exception:
                    self._send_json(400, {"ok": False, "request_id": req_id, "error": "invalid_json", "message": "Malformed JSON payload."})
                    return
                event_id = str(evt_data.get("event_id") or self.headers.get("X-ND-Event-Id") or req_id).strip()[:128]
                event_type = str(evt_data.get("event") or "inbound.event").strip()[:64]
                inserted = ctx.db.record_webhook_event(
                    event_id=event_id,
                    event_type=event_type,
                    direction="inbound",
                    payload_json=raw_body.decode("utf-8", errors="ignore"),
                    status="accepted",
                    http_status=200,
                )
                if not inserted:
                    self._send_json(200, {"ok": True, "request_id": req_id, "event_id": event_id, "duplicate_prevented": True})
                    return
                self._send_json(200, {"ok": True, "request_id": req_id, "event_id": event_id, "event": event_type, "status": "accepted"})
                return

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
                body.setdefault("request_id", req_id)
                hdrs = {"X-Request-ID": req_id}
                if isinstance(key_rec, dict) and "_rate_remaining" in key_rec:
                    hdrs["X-RateLimit-Remaining"] = str(key_rec["_rate_remaining"])
                if extra_headers:
                    hdrs.update(extra_headers)
                self._send_json(status, body, extra_headers=hdrs)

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
                    ctx.db.upsert_inbox_message(
                        wa_message_id=msg_rec["id"],
                        direction="out",
                        contact_name="",
                        phone=f"+{to_digits}",
                        body=message,
                        status="sent",
                        event_ts=msg_rec.get("sent_at"),
                    )
                    ctx.dispatch_webhook_event("message.status", {
                        "message_id": msg_rec["id"],
                        "to": msg_rec["recipient"],
                        "status": "sent",
                        "kind": "text",
                        "reference_id": ref_id,
                    })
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
                    ctx.dispatch_webhook_event("message.status", {
                        "message_id": msg_rec["id"],
                        "to": msg_rec["recipient"],
                        "status": "failed",
                        "error_code": err_code,
                        "kind": "text",
                    })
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
                ctype = (self.headers.get("Content-Type") or "").lower()
                if ctype.startswith("multipart/form-data"):
                    try:
                        length = int(self.headers.get("Content-Length", "0") or "0")
                    except ValueError:
                        reply(400, {"ok": False, "error": "invalid_content_length", "message": "Invalid Content-Length."}, error_code="invalid_content_length")
                        return
                    if length <= 0 or length > MAX_BODY_BYTES:
                        reply(400, {"ok": False, "error": "invalid_payload_size", "message": "Upload empty or exceeds max limit."}, error_code="invalid_payload_size")
                        return
                    raw_body = self.rfile.read(length)
                    self._body_consumed = True
                    fields, files, mp_err = _parse_multipart_form_data(self.headers.get("Content-Type", ""), raw_body)
                    if mp_err:
                        reply(400, {"ok": False, "error": "invalid_multipart", "message": mp_err}, error_code="invalid_multipart")
                        return
                    up = files.get("file") or (next(iter(files.values())) if files else None)
                    if not up:
                        reply(400, {"ok": False, "error": "missing_document", "message": "Multipart upload must include a 'file' field."}, error_code="missing_document")
                        return
                    data = {
                        "to": fields.get("to", ""),
                        "caption": fields.get("caption") or fields.get("message") or "",
                        "filename": fields.get("filename") or up["filename"],
                        "mime_type": fields.get("mime_type") or up["content_type"],
                        "reference_id": fields.get("reference_id", ""),
                        "idempotency_key": fields.get("idempotency_key", ""),
                    }
                    file_bytes = up["data"]
                    err = None
                    is_multipart = True
                else:
                    data, err = self._read_json()
                    file_bytes = None
                    is_multipart = False
                if err or data is None:
                    reply(400, {"ok": False, "error": "invalid_json", "message": err}, error_code="invalid_json")
                    return
                to_digits, phone_err = normalize_phone(str(data.get("to", "")))
                if phone_err or not to_digits:
                    reply(400, {"ok": False, "error": "invalid_phone", "message": phone_err}, error_code="invalid_phone")
                    return
                caption = str(data.get("caption") or data.get("message") or "").strip()
                filename = str(data.get("filename", "")).strip()
                declared_mime: str | None = str(data.get("mime_type", "")).strip() or None
                if is_multipart:
                    pass
                elif data.get("invoice") and isinstance(data["invoice"], dict):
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
            # Public Auth Endpoints (V29: Access-Code + Trusted Device only; GitHub login removed)
            if path == "/api/admin/auth/state" and method == "GET":
                ctx.db.purge_expired_sessions()
                token = self._extract_session_token()
                admin = ctx.db.get_session_admin(hash_token(token)) if token else None
                if admin is not None:
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "needs_access_code": False,
                            "needs_access_setup": False,
                            "needs_device_unlock": False,
                            "device_unlocked": True,
                            "authenticated": True,
                            "admin": admin,
                            "brand": BRAND_NAME,
                            "app_name": APP_NAME,
                            "version": APP_VERSION,
                            "mode": OPERATING_MODE,
                            "meta_cloud_required": False,
                        },
                    )
                    return

                # Auto-restore session from valid trusted-device token (avoids repeated access-code prompts)
                device_unlocked = self._is_device_unlocked()
                if device_unlocked:
                    local_dev = load_local_device_token(RUNTIME_DIR)
                    dev_rec = (
                        ctx.db.get_trusted_device(hash_token(str(local_dev["device_token"])))
                        if local_dev and local_dev.get("device_token")
                        else None
                    )
                    if not dev_rec:
                        dev_cookie = (self._cookie_value(DEVICE_TOKEN_COOKIE) or "").strip()
                        if dev_cookie:
                            dev_rec = ctx.db.get_trusted_device(hash_token(dev_cookie))
                    if dev_rec:
                        target_user = dev_rec.get("github_login") or "local_owner"
                        restored = ctx.db.get_admin_by_username(target_user) or ctx.db.get_admin_by_username("local_owner")
                        if not restored:
                            import secrets as _secrets
                            restored = ctx.db.create_admin("local_owner", "Owner", hash_password(_secrets.token_urlsafe(32)))
                        raw_tok, tok_hash = generate_session_token()
                        ctx.db.create_session(restored["id"], tok_hash, ADMIN_SESSION_TTL_HOURS, self._client_ip(), self.headers.get("User-Agent", ""))
                        secure_flag = "; Secure" if self._is_https() else ""
                        sess_cookie = f"{SESSION_COOKIE_NAME}={raw_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ADMIN_SESSION_TTL_HOURS * 3600}{secure_flag}"
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "needs_access_code": False,
                                "needs_access_setup": False,
                                "needs_device_unlock": False,
                                "device_unlocked": True,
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
                                "meta_cloud_required": False,
                            },
                            extra_headers={"Set-Cookie": sess_cookie},
                        )
                        return

                # Show Access-Code screen (first-run setup if neither env hash nor DB code exists yet)
                has_gate = self._is_access_gate_active()
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "needs_access_code": True,
                        "needs_access_setup": not has_gate,
                        "needs_device_unlock": has_gate,
                        "device_unlocked": False,
                        "authenticated": False,
                        "brand": BRAND_NAME,
                        "app_name": APP_NAME,
                        "version": APP_VERSION,
                        "mode": OPERATING_MODE,
                        "meta_cloud_required": False,
                    },
                )
                return

            if path == "/api/admin/auth/access-setup" and method == "POST":
                if self._is_access_gate_active():
                    self._send_json(403, {"ok": False, "error": "already_configured", "message": "An access code is already configured. Enter it to unlock."})
                    return
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                new_code = str(data.get("code", "")).strip()
                label = str(data.get("label", "Owner Access Code")).strip() or "Owner Access Code"
                if len(new_code) < 6:
                    self._send_json(400, {"ok": False, "error": "weak_code", "message": "Access code must be at least 6 characters."})
                    return
                code_hash, code_salt = hash_otp(new_code)
                ac_rec = ctx.db.create_access_code(label=label, code_hash=code_hash, code_salt=code_salt, expires_at=None)
                import secrets as _secrets
                local_admin = ctx.db.get_admin_by_username("local_owner")
                if not local_admin:
                    local_admin = ctx.db.create_admin("local_owner", "Owner", hash_password(_secrets.token_urlsafe(32)))
                raw_dev_tok = _secrets.token_urlsafe(32)
                ctx.db.create_trusted_device(
                    hash_token(raw_dev_tok),
                    device_name=self.headers.get("User-Agent", "Owner Device")[:80],
                    github_login="local_owner",
                )
                save_local_device_token(raw_dev_tok, github_login="local_owner", runtime_dir=RUNTIME_DIR)
                raw_tok, tok_hash = generate_session_token()
                ctx.db.create_session(local_admin["id"], tok_hash, ADMIN_SESSION_TTL_HOURS, self._client_ip(), self.headers.get("User-Agent", ""))
                secure_flag = "; Secure" if self._is_https() else ""
                dev_cookie = f"{DEVICE_TOKEN_COOKIE}={raw_dev_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=315360000{secure_flag}"
                sess_cookie = f"{SESSION_COOKIE_NAME}={raw_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ADMIN_SESSION_TTL_HOURS * 3600}{secure_flag}"
                raw = json.dumps({
                    "ok": True,
                    "unlocked": True,
                    "authenticated": True,
                    "access_code": ac_rec,
                    "admin": {"id": local_admin["id"], "username": local_admin["username"], "full_name": local_admin["full_name"]},
                }).encode("utf-8")
                self.send_response(201)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self._set_common_headers(is_api=True)
                self.send_header("Set-Cookie", dev_cookie)
                self.send_header("Set-Cookie", sess_cookie)
                self.end_headers()
                self.wfile.write(raw)
                return

            if path == "/api/admin/auth/unlock" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": "Invalid request."})
                    return
                candidate = str(data.get("code", "")).strip()
                valid, v_err = self._verify_access_code_candidate(candidate)
                if not valid:
                    self._send_json(403, {"ok": False, "error": "invalid_code", "message": v_err or "Access denied."})
                    return
                secure_flag = "; Secure" if self._is_https() else ""
                import secrets as _secrets
                raw_dev_tok = _secrets.token_urlsafe(32)
                ctx.db.create_trusted_device(
                    hash_token(raw_dev_tok),
                    device_name=self.headers.get("User-Agent", "Desktop")[:80],
                    github_login="local_owner",
                )
                save_local_device_token(raw_dev_tok, github_login="local_owner", runtime_dir=RUNTIME_DIR)
                dev_cookie = f"{DEVICE_TOKEN_COOKIE}={raw_dev_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age=315360000{secure_flag}"
                local_admin = ctx.db.get_admin_by_username("local_owner")
                if not local_admin:
                    local_admin = ctx.db.create_admin("local_owner", "Owner", hash_password(_secrets.token_urlsafe(32)))
                else:
                    ctx.db.update_admin_login(local_admin["id"])
                raw_tok, tok_hash = generate_session_token()
                ctx.db.create_session(local_admin["id"], tok_hash, ADMIN_SESSION_TTL_HOURS, self._client_ip(), self.headers.get("User-Agent", ""))
                sess_cookie = f"{SESSION_COOKIE_NAME}={raw_tok}; Path=/; HttpOnly; SameSite=Lax; Max-Age={ADMIN_SESSION_TTL_HOURS * 3600}{secure_flag}"
                extra_cookies = [("Set-Cookie", dev_cookie), ("Set-Cookie", sess_cookie)]
                if UNLOCK_CODE_HASH:
                    device_sig = hmac.new(UNLOCK_CODE_HASH.encode("utf-8"), b"nd-device-unlock-v1", "sha256").hexdigest()
                    extra_cookies.append(("Set-Cookie", f"{DEVICE_UNLOCK_COOKIE}={device_sig}; Path=/; HttpOnly; SameSite=Lax; Max-Age=315360000{secure_flag}"))
                raw = json.dumps({"ok": True, "unlocked": True, "authenticated": True, "admin": {"id": local_admin["id"], "username": local_admin["username"], "full_name": local_admin["full_name"]}}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self._set_common_headers(is_api=True)
                for k, v in extra_cookies:
                    self.send_header(k, v)
                self.end_headers()
                self.wfile.write(raw)
                return

            if path in ("/api/admin/auth/github/start", "/api/admin/auth/github/callback"):
                self._send_json(410, {"ok": False, "error": "github_login_removed", "message": "GitHub login has been removed from V29 normal app usage. Use Access-Code authentication."})
                return

            if path == "/api/admin/auth/setup" and method == "POST":
                if self._is_access_gate_active():
                    self._send_json(403, {"ok": False, "error": "auth_locked", "message": "Direct setup is disabled. Use Access-Code unlock."})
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

            m_regen = re.match(r"^/api/admin/keys/([^/]+)/regenerate$", path)
            if m_regen and method == "POST":
                full_key, key_hash, key_prefix, last4 = generate_api_key()
                rec = ctx.db.regenerate_api_key(m_regen.group(1), new_prefix=key_prefix, new_last4=last4, new_hash=key_hash)
                if not rec:
                    self._send_json(404, {"ok": False, "error": "not_found", "message": "API key not found."})
                    return
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "key": rec,
                        "plain_api_key": full_key,
                        "warning": "Previous key is now invalid. Copy this new API key now; it will not be shown again.",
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

            # Direct File / PDF / Image Attachment Send from Admin Console (JSON base64 or multipart/form-data)
            if path == "/api/admin/documents/send" and method == "POST":
                ctype = (self.headers.get("Content-Type") or "").lower()
                if ctype.startswith("multipart/form-data"):
                    try:
                        length = int(self.headers.get("Content-Length", "0") or "0")
                    except ValueError:
                        self._send_json(400, {"ok": False, "error": "invalid_content_length", "message": "Invalid Content-Length."})
                        return
                    if length <= 0 or length > MAX_BODY_BYTES:
                        self._send_json(400, {"ok": False, "error": "invalid_payload_size", "message": "Upload empty or exceeds max limit."})
                        return
                    raw_body = self.rfile.read(length)
                    self._body_consumed = True
                    fields, files, mp_err = _parse_multipart_form_data(self.headers.get("Content-Type", ""), raw_body)
                    if mp_err:
                        self._send_json(400, {"ok": False, "error": "invalid_multipart", "message": mp_err})
                        return
                    up = files.get("file") or (next(iter(files.values())) if files else None)
                    if not up:
                        self._send_json(400, {"ok": False, "error": "missing_file", "message": "Multipart upload must include a 'file' field."})
                        return
                    data = {
                        "to": fields.get("to", ""),
                        "caption": fields.get("caption") or fields.get("message") or "",
                        "filename": fields.get("filename") or up["filename"],
                        "mime_type": fields.get("mime_type") or up["content_type"],
                        "app_id": fields.get("app_id", ""),
                        "reference_id": fields.get("reference_id", ""),
                        "idempotency_key": fields.get("idempotency_key", ""),
                    }
                    file_bytes = up["data"]
                    declared_mime = str(data.get("mime_type", "")).strip() or None
                else:
                    data, err = self._read_json()
                    if err or data is None:
                        self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                        return
                    raw_b64 = str(data.get("file_base64", ""))
                    if not raw_b64.strip():
                        self._send_json(400, {"ok": False, "error": "missing_file", "message": "Select a file to attach.", "status": "failed"})
                        return
                    file_bytes, b64_mime, b64_err = decode_base64_payload(raw_b64)
                    if b64_err or file_bytes is None:
                        self._send_json(400, {"ok": False, "error": "invalid_base64", "message": b64_err or "Invalid file payload.", "status": "failed"})
                        return
                    declared_mime = str(data.get("mime_type", "")).strip() or b64_mime
                to_digits, phone_err = normalize_phone(str(data.get("to", "")))
                if phone_err or not to_digits:
                    self._send_json(400, {"ok": False, "error": "invalid_phone", "message": phone_err})
                    return
                caption = str(data.get("caption") or data.get("message") or "").strip()
                filename = str(data.get("filename", "")).strip() or "attachment.pdf"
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
                    ctx.db.upsert_inbox_message(
                        wa_message_id=rec["id"],
                        direction="out",
                        contact_name="",
                        phone=f"+{to_digits}",
                        body=message,
                        status="sent",
                        event_ts=rec.get("sent_at"),
                    )
                    ctx.dispatch_webhook_event("message.status", {
                        "message_id": rec["id"],
                        "to": rec["recipient"],
                        "status": "sent",
                        "kind": "text",
                        "reference_id": ref_id,
                    })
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
                    ctx.db.upsert_inbox_message(
                        wa_message_id=rec["id"],
                        direction="out",
                        contact_name="",
                        phone=f"+{to_digits}",
                        body=message,
                        status="sent_unconfirmed",
                        event_ts=rec.get("created_at"),
                    )
                    ctx.dispatch_webhook_event("message.status", {
                        "message_id": rec["id"],
                        "to": rec["recipient"],
                        "status": "sent_unconfirmed",
                        "kind": "text",
                        "reference_id": ref_id,
                    })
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
                    ctx.dispatch_webhook_event("message.status", {
                        "message_id": rec["id"],
                        "to": rec["recipient"],
                        "status": "failed",
                        "error_code": err_code,
                        "kind": "text",
                    })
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
                raw_settings = ctx.db.get_settings()
                safe_settings = {k: v for k, v in raw_settings.items() if k != "webhook_inbound_secret"}
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "settings": safe_settings,
                        "webhook_inbound_secret_set": bool(WEBHOOK_DEFAULT_SECRET or raw_settings.get("webhook_inbound_secret")),
                        "env_unlock_configured": bool(UNLOCK_CODE_HASH),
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
                    "webhook_inbound_secret",
                }
                clean = {k: str(v).strip() for k, v in data.items() if k in allowed_keys}
                if "webhook_inbound_secret" in clean and not clean["webhook_inbound_secret"]:
                    clean.pop("webhook_inbound_secret", None)
                updated = ctx.db.set_settings(clean)
                safe_updated = {k: v for k, v in updated.items() if k != "webhook_inbound_secret"}
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "settings": safe_updated,
                        "webhook_inbound_secret_set": bool(WEBHOOK_DEFAULT_SECRET or updated.get("webhook_inbound_secret")),
                        "effective_base_url": ctx.effective_base_url(self.headers),
                    },
                )
                return

            # V29: Access Codes Management
            if path == "/api/admin/access-codes" and method == "GET":
                self._send_json(
                    200,
                    {
                        "ok": True,
                        "env_unlock_configured": bool(UNLOCK_CODE_HASH),
                        "access_codes": ctx.db.list_access_codes(),
                    },
                )
                return

            if path == "/api/admin/access-codes" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                label = str(data.get("label", "Access Code")).strip()[:80] or "Access Code"
                custom_code = str(data.get("code", "")).strip()
                if custom_code:
                    if len(custom_code) < 6:
                        self._send_json(400, {"ok": False, "error": "weak_code", "message": "Access code must be at least 6 characters."})
                        return
                    plain_code = custom_code
                else:
                    import secrets as _secrets
                    plain_code = _secrets.token_urlsafe(9)
                expires_at = None
                if data.get("expires_in_days") not in (None, "", 0, "0"):
                    try:
                        days = max(1, min(3650, int(data["expires_in_days"])))
                        from datetime import timedelta as _td
                        expires_at = (datetime.now(timezone.utc) + _td(days=days)).replace(microsecond=0).isoformat()
                    except (TypeError, ValueError):
                        self._send_json(400, {"ok": False, "error": "invalid_expiry", "message": "expires_in_days must be a valid integer."})
                        return
                code_hash, code_salt = hash_otp(plain_code)
                rec = ctx.db.create_access_code(label=label, code_hash=code_hash, code_salt=code_salt, expires_at=expires_at)
                self._send_json(
                    201,
                    {
                        "ok": True,
                        "access_code": rec,
                        "plain_code": plain_code,
                        "warning": "Save this access code now. It is stored hashed and will not be shown again.",
                    },
                )
                return

            m_ac_rev = re.match(r"^/api/admin/access-codes/([^/]+)/revoke$", path)
            if m_ac_rev and method == "POST":
                ok = ctx.db.revoke_access_code(m_ac_rev.group(1))
                self._send_json(200 if ok else 404, {"ok": ok, "message": "Access code revoked." if ok else "Access code not found or already revoked."})
                return

            m_ac = re.match(r"^/api/admin/access-codes/([^/]+)$", path)
            if m_ac and method == "DELETE":
                ok = ctx.db.delete_access_code(m_ac.group(1))
                self._send_json(200 if ok else 404, {"ok": ok, "message": "Access code deleted." if ok else "Access code not found."})
                return

            # V29: Server-side API Connection Tester (never logs raw API key)
            if path == "/api/admin/api-test" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                raw_key = str(data.get("api_key", "")).strip()
                base_url = str(data.get("base_url") or ctx.effective_base_url(self.headers)).strip().rstrip("/")
                if not base_url.startswith(("http://", "https://")):
                    self._send_json(400, {"ok": False, "error": "invalid_base_url", "message": "Base URL must start with http:// or https://."})
                    return
                if not raw_key:
                    self._send_json(400, {"ok": False, "error": "missing_api_key", "message": "Provide an API key to test."})
                    return
                target = base_url if base_url.endswith("/api/v1") else f"{base_url}/api/v1"
                # If testing local server directly, validate via DB to avoid hairpin deadlock or timeout
                parsed_target = urllib.parse.urlparse(target)
                local_host = (self.headers.get("Host") or "").strip().lower()
                if parsed_target.netloc.lower() == local_host or parsed_target.hostname in ("127.0.0.1", "localhost"):
                    rec = ctx.db.lookup_api_key_by_hash(hash_token(raw_key))
                    if not rec:
                        self._send_json(401, {"ok": False, "status_code": 401, "error": "invalid_api_key", "message": "API key was not recognized."})
                        return
                    if not rec["is_active"]:
                        self._send_json(403, {"ok": False, "status_code": 403, "error": "api_key_revoked", "message": "API key is revoked/closed."})
                        return
                    if not rec["app_is_active"]:
                        self._send_json(403, {"ok": False, "status_code": 403, "error": "application_disabled", "message": "Parent application is disabled."})
                        return
                    wa_s = ctx.wa.get_status(include_qr=False)
                    self._send_json(
                        200,
                        {
                            "ok": True,
                            "status_code": 200,
                            "base_url": target,
                            "latency_ms": 1,
                            "application": rec["app_name"],
                            "key_prefix": rec["key_prefix"],
                            "key_last4": rec["key_last4"],
                            "whatsapp_status": wa_s["connection_status"],
                            "message": "API key and Base URL verified against this gateway.",
                        },
                    )
                    return
                t0 = time.monotonic()
                try:
                    req = urllib.request.Request(
                        f"{target}/account/status",
                        headers={"Authorization": f"Bearer {raw_key}", "User-Agent": f"NDWhatsAppGateway/{APP_VERSION}"},
                        method="GET",
                    )
                    with urllib.request.urlopen(req, timeout=8) as resp:
                        body_txt = resp.read().decode("utf-8", errors="ignore")
                        latency_ms = int((time.monotonic() - t0) * 1000)
                        try:
                            parsed_resp = json.loads(body_txt)
                        except Exception:
                            parsed_resp = {}
                        self._send_json(
                            200,
                            {
                                "ok": True,
                                "status_code": int(resp.status),
                                "base_url": target,
                                "latency_ms": latency_ms,
                                "whatsapp_status": parsed_resp.get("connection_status", "unknown"),
                                "message": f"Remote API responded HTTP {resp.status} in {latency_ms} ms.",
                            },
                        )
                except urllib.error.HTTPError as he:
                    latency_ms = int((time.monotonic() - t0) * 1000)
                    self._send_json(
                        200,
                        {
                            "ok": False,
                            "status_code": int(he.code),
                            "base_url": target,
                            "latency_ms": latency_ms,
                            "error": "remote_http_error",
                            "message": redact_secrets(f"Remote API returned HTTP {he.code}: {he.reason}"),
                        },
                    )
                except Exception as exc:
                    self._send_json(
                        502,
                        {
                            "ok": False,
                            "status_code": 0,
                            "base_url": target,
                            "error": "connection_failed",
                            "message": redact_secrets(f"Could not reach API Base URL: {exc}"),
                        },
                    )
                return

            # V29: Real Inbox & Conversations
            if path == "/api/admin/inbox/conversations" and method == "GET":
                search = (query.get("search") or [""])[0].strip()
                limit = int((query.get("limit") or ["100"])[0])
                self._send_json(200, {"ok": True, "conversations": ctx.db.list_inbox_conversations(search=search, limit=limit)})
                return

            if path == "/api/admin/inbox/messages" and method == "GET":
                phone = (query.get("phone") or [""])[0].strip()
                direction = (query.get("direction") or [""])[0].strip()
                search = (query.get("search") or [""])[0].strip()
                limit = int((query.get("limit") or ["150"])[0])
                self._send_json(200, {"ok": True, "messages": ctx.db.list_inbox_messages(phone=phone, direction=direction, search=search, limit=limit)})
                return

            # V29: Webhooks & Events
            if path == "/api/admin/webhooks/events" and method == "GET":
                limit = int((query.get("limit") or ["100"])[0])
                direction = (query.get("direction") or [""])[0].strip()
                self._send_json(200, {"ok": True, "events": ctx.db.list_webhook_events(limit=limit, direction=direction)})
                return

            if path == "/api/admin/webhooks" and method == "GET":
                self._send_json(200, {"ok": True, "webhooks": ctx.db.list_webhooks(include_secret=False)})
                return

            if path == "/api/admin/webhooks" and method == "POST":
                data, err = self._read_json()
                if err or data is None:
                    self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                    return
                name = str(data.get("name", "")).strip() or "Webhook"
                url = str(data.get("url", "")).strip()
                if not url.startswith(("http://", "https://")):
                    self._send_json(400, {"ok": False, "error": "invalid_url", "message": "Webhook URL must start with http:// or https://."})
                    return
                events = data.get("events")
                if not isinstance(events, list) or not events:
                    events = ["message.incoming", "message.status", "connection.status"]
                secret = str(data.get("secret", "")).strip() or generate_webhook_secret()
                rec = ctx.db.create_webhook(name=name, url=url, events=[str(e).strip() for e in events if str(e).strip()], secret=secret)
                self._send_json(
                    201,
                    {
                        "ok": True,
                        "webhook": rec,
                        "signing_secret": secret,
                        "warning": "Save this HMAC-SHA256 signing secret now. Use it to verify X-ND-Signature-256.",
                    },
                )
                return

            m_wh_test = re.match(r"^/api/admin/webhooks/([^/]+)/test$", path)
            if m_wh_test and method == "POST":
                wh = ctx.db.get_webhook(m_wh_test.group(1), include_secret=True)
                if not wh:
                    self._send_json(404, {"ok": False, "error": "not_found", "message": "Webhook not found."})
                    return
                eid = ctx.dispatch_webhook_event(
                    "automation.event",
                    {"type": "webhook_test", "webhook_id": wh["id"], "message": "Test event from ND WhatsApp Gateway V29"},
                )
                self._send_json(200, {"ok": True, "event_id": eid, "message": "Test webhook event dispatched asynchronously."})
                return

            m_wh = re.match(r"^/api/admin/webhooks/([^/]+)$", path)
            if m_wh:
                wh_id = m_wh.group(1)
                if method == "PUT":
                    data, err = self._read_json()
                    if err or data is None:
                        self._send_json(400, {"ok": False, "error": "invalid_json", "message": err})
                        return
                    if "url" in data and not str(data["url"]).strip().startswith(("http://", "https://")):
                        self._send_json(400, {"ok": False, "error": "invalid_url", "message": "Webhook URL must start with http:// or https://."})
                        return
                    updated = ctx.db.update_webhook(wh_id, data)
                    if not updated:
                        self._send_json(404, {"ok": False, "error": "not_found", "message": "Webhook not found."})
                        return
                    self._send_json(200, {"ok": True, "webhook": updated})
                    return
                if method == "DELETE":
                    ok = ctx.db.delete_webhook(wh_id)
                    self._send_json(200 if ok else 404, {"ok": ok})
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
