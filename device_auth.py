"""Protected local device authorization store (DPAPI on Windows, HMAC fallback elsewhere)."""

from __future__ import annotations

import base64
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
from typing import Any

from config import RUNTIME_DIR, UNLOCK_CODE_HASH


def _store_path(runtime_dir: Path | None = None) -> Path:
    base = Path(runtime_dir) if runtime_dir else RUNTIME_DIR
    base.mkdir(parents=True, exist_ok=True)
    return base / ".device_auth.dat"


def _dpapi_protect(raw: bytes) -> bytes | None:
    if os.name != "nt":
        return None
    try:
        import ctypes.wintypes as wt

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_buf = ctypes.create_string_buffer(raw, len(raw))
        in_blob = DATA_BLOB(len(raw), in_buf)
        out_blob = DATA_BLOB()
        if not crypt32.CryptProtectData(ctypes.byref(in_blob), "NDGatewayDevice", None, None, None, 0, ctypes.byref(out_blob)):
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None


def _dpapi_unprotect(enc: bytes) -> bytes | None:
    if os.name != "nt":
        return None
    try:
        import ctypes.wintypes as wt

        class DATA_BLOB(ctypes.Structure):
            _fields_ = [("cbData", wt.DWORD), ("pbData", ctypes.POINTER(ctypes.c_char))]

        crypt32 = ctypes.windll.crypt32
        kernel32 = ctypes.windll.kernel32
        in_buf = ctypes.create_string_buffer(enc, len(enc))
        in_blob = DATA_BLOB(len(enc), in_buf)
        out_blob = DATA_BLOB()
        if not crypt32.CryptUnprotectData(ctypes.byref(in_blob), None, None, None, None, 0, ctypes.byref(out_blob)):
            return None
        try:
            return ctypes.string_at(out_blob.pbData, out_blob.cbData)
        finally:
            kernel32.LocalFree(out_blob.pbData)
    except Exception:
        return None


def _seal_key(runtime_dir: Path | None = None) -> bytes:
    if UNLOCK_CODE_HASH:
        seed = f"{UNLOCK_CODE_HASH}:{os.environ.get('COMPUTERNAME', 'local')}:nd-v28".encode("utf-8")
        return hashlib.sha256(seed).digest()
    base = Path(runtime_dir) if runtime_dir else RUNTIME_DIR
    base.mkdir(parents=True, exist_ok=True)
    key_path = base / ".device_seal.key"
    if key_path.is_file():
        raw = key_path.read_bytes().strip()
        if len(raw) >= 32:
            return hashlib.sha256(raw).digest()
    import secrets
    new_key = secrets.token_bytes(32)
    try:
        key_path.write_bytes(new_key)
    except Exception:
        pass
    return hashlib.sha256(new_key).digest()


def save_local_device_token(
    device_token: str,
    github_login: str = "",
    runtime_dir: Path | None = None,
) -> bool:
    """Persist a device authorization token using Windows DPAPI when available."""
    payload = json.dumps(
        {"device_token": device_token, "github_login": github_login},
        separators=(",", ":"),
    ).encode("utf-8")
    enc = _dpapi_protect(payload)
    if enc is not None:
        wrapper = {"mode": "dpapi", "blob": base64.b64encode(enc).decode("ascii")}
    else:
        sig = hmac.new(_seal_key(runtime_dir), payload, "sha256").hexdigest()
        wrapper = {"mode": "hmac", "blob": base64.b64encode(payload).decode("ascii"), "sig": sig}
    try:
        _store_path(runtime_dir).write_text(json.dumps(wrapper), encoding="utf-8")
        return True
    except Exception:
        return False


def load_local_device_token(runtime_dir: Path | None = None) -> dict[str, Any] | None:
    """Load and verify the local device authorization token, or return None."""
    path = _store_path(runtime_dir)
    if not path.is_file():
        return None
    try:
        wrapper = json.loads(path.read_text(encoding="utf-8"))
        mode = wrapper.get("mode")
        blob = base64.b64decode(wrapper.get("blob", ""))
        if mode == "dpapi":
            raw = _dpapi_unprotect(blob)
            if not raw:
                return None
        elif mode == "hmac":
            expected = hmac.new(_seal_key(runtime_dir), blob, "sha256").hexdigest()
            if not hmac.compare_digest(str(wrapper.get("sig", "")), expected):
                return None
            raw = blob
        else:
            return None
        data = json.loads(raw.decode("utf-8"))
        if not data.get("device_token"):
            return None
        return data
    except Exception:
        return None


def clear_local_device_token(runtime_dir: Path | None = None) -> None:
    try:
        path = _store_path(runtime_dir)
        if path.is_file():
            path.unlink(missing_ok=True)
    except Exception:
        pass
