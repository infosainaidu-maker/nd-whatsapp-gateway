"""Security primitives: password hashing, API keys, OTP hashing, and rate limiting."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import threading
import time
from collections import defaultdict, deque

from config import API_KEY_PREFIX

_PBKDF2_ITERATIONS = 200_000
_PHONE_CLEAN_RE = re.compile(r"[^\d+]")
_PHONE_DIGITS_RE = re.compile(r"^\d{7,15}$")


def hash_password(password: str, salt: str | None = None) -> str:
    """Hash a password with PBKDF2-HMAC-SHA256."""
    if not salt:
        salt = secrets.token_hex(16)
    dk = hashlib.pbkdf2_hmac(
        "sha256",
        password.encode("utf-8"),
        salt.encode("utf-8"),
        _PBKDF2_ITERATIONS,
    )
    return f"pbkdf2_sha256${_PBKDF2_ITERATIONS}${salt}${dk.hex()}"


def verify_password(password: str, stored_hash: str) -> bool:
    """Constant-time verification of a PBKDF2-HMAC-SHA256 password hash."""
    try:
        scheme, iters_s, salt, digest_hex = stored_hash.split("$", 3)
        if scheme != "pbkdf2_sha256":
            return False
        iters = int(iters_s)
        dk = hashlib.pbkdf2_hmac(
            "sha256",
            password.encode("utf-8"),
            salt.encode("utf-8"),
            iters,
        )
        return hmac.compare_digest(dk.hex(), digest_hex)
    except Exception:
        return False


def generate_api_key() -> tuple[str, str, str, str]:
    """Generate a new API key.

    Returns (full_key, key_hash, key_prefix, last4).
    """
    raw = secrets.token_urlsafe(30).replace("-", "").replace("_", "")[:32]
    full_key = f"{API_KEY_PREFIX}{raw}"
    key_hash = hash_token(full_key)
    key_prefix = full_key[:14]
    last4 = full_key[-4:]
    return full_key, key_hash, key_prefix, last4


def hash_token(token: str) -> str:
    """Return SHA-256 hex digest of an API key or session token."""
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def generate_session_token() -> tuple[str, str]:
    """Generate a secure admin session token and its SHA-256 hash."""
    token = secrets.token_urlsafe(36)
    return token, hash_token(token)


def generate_request_id() -> str:
    """Generate a traceable request ID for API responses and logs."""
    return f"req_{secrets.token_hex(8)}"


def generate_webhook_secret() -> str:
    """Generate a random HMAC-SHA256 signing secret for webhooks."""
    return f"whsec_{secrets.token_urlsafe(24)}"


def sign_webhook_payload(secret: str, raw_body: bytes) -> str:
    """Compute HMAC-SHA256 webhook signature header value ('sha256=<hex>')."""
    digest = hmac.new(secret.encode("utf-8"), raw_body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def verify_webhook_signature(secret: str, raw_body: bytes, signature_header: str) -> bool:
    """Constant-time verification of an incoming webhook signature."""
    if not secret or not signature_header:
        return False
    expected = sign_webhook_payload(secret, raw_body)
    return hmac.compare_digest(expected, signature_header.strip())


_REDACT_PATTERNS = (
    re.compile(r"(ndwhatsapp_[A-Za-z0-9_-]{4})[A-Za-z0-9_-]+"),
    re.compile(r"(ND_LIVE_[A-Za-z0-9_-]{4})[A-Za-z0-9_-]+"),
    re.compile(r"(whsec_[A-Za-z0-9_-]{4})[A-Za-z0-9_-]+"),
    re.compile(r"(Bearer\s+)[A-Za-z0-9._-]+", re.IGNORECASE),
)


def redact_secrets(text: str) -> str:
    """Redact API keys, webhook secrets, and bearer tokens before writing logs."""
    out = str(text or "")
    for pat in _REDACT_PATTERNS:
        out = pat.sub(r"\1***REDACTED***", out)
    return out


def generate_otp_code(length: int = 6) -> str:
    """Generate a cryptographically random numeric OTP."""
    length = max(4, min(8, int(length)))
    upper = 10 ** length
    return str(secrets.randbelow(upper)).zfill(length)


def hash_otp(code: str, salt: str | None = None) -> tuple[str, str]:
    """Hash an OTP code with a per-OTP salt so raw OTPs are never stored."""
    if not salt:
        salt = secrets.token_hex(12)
    digest = hashlib.sha256(f"{salt}:{code}".encode("utf-8")).hexdigest()
    return digest, salt


def verify_otp_hash(code: str, salt: str, stored_hash: str) -> bool:
    """Constant-time verification of an OTP hash."""
    candidate = hashlib.sha256(f"{salt}:{code}".encode("utf-8")).hexdigest()
    return hmac.compare_digest(candidate, stored_hash)


def normalize_phone(phone: str) -> tuple[str | None, str | None]:
    """Normalize a phone number to digits (E.164 without '+').

    Returns (normalized_digits, error_message).
    """
    if not isinstance(phone, str):
        return None, "Phone number must be a string."
    cleaned = _PHONE_CLEAN_RE.sub("", phone.strip())
    if cleaned.startswith("+"):
        cleaned = cleaned[1:]
    if cleaned.startswith("00"):
        cleaned = cleaned[2:]
    if not _PHONE_DIGITS_RE.match(cleaned):
        return (
            None,
            "Invalid phone number. Use international format with country code (e.g. +919876543210).",
        )
    return cleaned, None


class SlidingWindowRateLimiter:
    """Thread-safe in-memory per-key sliding window rate limiter (requests per minute)."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit_per_minute: int) -> tuple[bool, int, int]:
        """Check whether request is allowed.

        Returns (allowed, remaining, retry_after_seconds).
        """
        if limit_per_minute <= 0:
            return True, 999999, 0
        now = time.monotonic()
        window = 60.0
        with self._lock:
            dq = self._buckets[key]
            while dq and (now - dq[0]) >= window:
                dq.popleft()
            if len(dq) >= limit_per_minute:
                retry_after = max(1, int(window - (now - dq[0])) + 1)
                return False, 0, retry_after
            dq.append(now)
            remaining = max(0, limit_per_minute - len(dq))
            return True, remaining, 0
