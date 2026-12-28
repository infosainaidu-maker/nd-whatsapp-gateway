"""File validation, MIME/magic-byte verification, and media classification for ND WhatsApp Gateway."""

from __future__ import annotations

import base64
import binascii
import os
import re
from dataclasses import dataclass
from pathlib import Path

MAX_ATTACHMENT_BYTES = 16 * 1024 * 1024  # 16 MB

IMAGE_EXTENSIONS = {".png", ".jpg", ".jpeg"}
DOCUMENT_EXTENSIONS = {".pdf", ".doc", ".docx", ".xlsx", ".csv", ".txt"}
SUPPORTED_EXTENSIONS = IMAGE_EXTENSIONS | DOCUMENT_EXTENSIONS

EXPECTED_MIMES: dict[str, set[str]] = {
    ".pdf": {"application/pdf"},
    ".png": {"image/png"},
    ".jpg": {"image/jpeg", "image/jpg"},
    ".jpeg": {"image/jpeg", "image/jpg"},
    ".doc": {"application/msword", "application/octet-stream"},
    ".docx": {
        "application/vnd.openxmlformats-officedocument.wordprocessingml.document",
        "application/zip",
        "application/octet-stream",
    },
    ".xlsx": {
        "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet",
        "application/zip",
        "application/octet-stream",
    },
    ".csv": {"text/csv", "application/csv", "text/plain", "application/vnd.ms-excel"},
    ".txt": {"text/plain"},
}


@dataclass
class ValidatedAttachment:
    filename: str
    extension: str
    mime_type: str
    media_kind: str  # "image" or "document"
    data: bytes
    size_bytes: int


def sanitize_filename(filename: str) -> str:
    """Sanitize a filename without silently changing its extension."""
    base = os.path.basename((filename or "").strip())
    if not base:
        return ""
    cleaned = re.sub(r"[^A-Za-z0-9._-]+", "_", base).strip("._")
    return cleaned or ""


def decode_base64_payload(raw_b64: str) -> tuple[bytes | None, str | None, str | None]:
    """Decode base64 string (optionally a data: URI). Returns (bytes, declared_mime, error)."""
    if not isinstance(raw_b64, str) or not raw_b64.strip():
        return None, None, "Base64 file payload is empty."

    declared_mime: str | None = None
    payload = raw_b64.strip()
    if payload.startswith("data:"):
        if ";base64," not in payload:
            return None, None, "Data URI must be base64-encoded."
        header, payload = payload.split(";base64,", 1)
        declared_mime = header[5:].split(";")[0].strip().lower() or None

    payload = re.sub(r"\s+", "", payload)
    if not payload:
        return None, declared_mime, "Base64 file payload contains no data."

    try:
        decoded = base64.b64decode(payload, validate=True)
    except (binascii.Error, ValueError):
        return None, declared_mime, "Invalid base64 encoding."

    if not decoded:
        return None, declared_mime, "Decoded file is empty (0 bytes)."
    return decoded, declared_mime, None


def _detect_magic_format(data: bytes, ext: str) -> tuple[str | None, str | None]:
    """Verify actual file bytes match the declared extension. Returns (detected_mime, error)."""
    if ext == ".pdf":
        if not data.lstrip()[:16].startswith(b"%PDF-"):
            return None, "File content is not a valid PDF (missing %PDF- header)."
        return "application/pdf", None

    if ext == ".png":
        if not data.startswith(b"\x89PNG\r\n\x1a\n"):
            return None, "File content is not a valid PNG image."
        return "image/png", None

    if ext in (".jpg", ".jpeg"):
        if not data.startswith(b"\xff\xd8\xff"):
            return None, "File content is not a valid JPEG image."
        return "image/jpeg", None

    if ext == ".doc":
        if not data.startswith(b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1"):
            return None, "invalid_file_content", "File content is not a valid DOC (OLE2) document."
        return "application/msword", None

    if ext in (".docx", ".xlsx"):
        if not data.startswith(b"PK\x03\x04"):
            return None, f"File content is not a valid {ext.upper()} archive."
        return (
            "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
            if ext == ".docx"
            else "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
        ), None

    if ext in (".csv", ".txt"):
        if b"\x00" in data[:4096]:
            return None, f"File content appears to be binary, not a valid {ext.upper()} text file."
        try:
            data[:8192].decode("utf-8")
        except UnicodeDecodeError:
            try:
                data[:8192].decode("latin-1")
            except UnicodeDecodeError:
                return None, f"File content could not be decoded as {ext.upper()} text."
        return ("text/csv" if ext == ".csv" else "text/plain"), None

    return None, f"Unsupported file extension '{ext}'."


def validate_attachment(
    filename: str,
    data: bytes,
    declared_mime: str | None = None,
    max_bytes: int = MAX_ATTACHMENT_BYTES,
) -> tuple[ValidatedAttachment | None, str | None, str | None]:
    """Validate filename, extension, size, MIME type, and file magic bytes.

    Returns (ValidatedAttachment, error_code, error_message).
    """
    safe_name = sanitize_filename(filename)
    if not safe_name:
        return None, "invalid_filename", "A valid filename with extension is required."

    ext = Path(safe_name).suffix.lower()
    if not ext or ext not in SUPPORTED_EXTENSIONS:
        supported = ", ".join(sorted(SUPPORTED_EXTENSIONS))
        return (
            None,
            "unsupported_extension",
            f"Unsupported file extension '{ext or '(none)'}'. Supported formats: {supported}.",
        )

    if not data:
        return None, "empty_file", f"Attachment '{safe_name}' is empty (0 bytes)."

    if len(data) > max_bytes:
        mb_limit = round(max_bytes / (1024 * 1024), 1)
        return (
            None,
            "file_too_large",
            f"Attachment '{safe_name}' ({len(data)} bytes) exceeds the {mb_limit} MB limit.",
        )

    if declared_mime:
        norm_mime = declared_mime.strip().lower()
        allowed = EXPECTED_MIMES.get(ext, set())
        if norm_mime != "application/octet-stream" and allowed and norm_mime not in allowed:
            return (
                None,
                "invalid_mime_type",
                f"MIME type '{declared_mime}' does not match extension '{ext}'.",
            )

    detected_mime, magic_err = _detect_magic_format(data, ext)
    if magic_err or not detected_mime:
        return None, "invalid_file_content", magic_err or "Invalid file content."

    media_kind = "image" if ext in IMAGE_EXTENSIONS else "document"
    return (
        ValidatedAttachment(
            filename=safe_name,
            extension=ext,
            mime_type=detected_mime,
            media_kind=media_kind,
            data=data,
            size_bytes=len(data),
        ),
        None,
        None,
    )
