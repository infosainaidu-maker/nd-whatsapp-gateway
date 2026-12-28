"""Configuration management for ND WhatsApp Gateway (Naidu Digital)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "ND WhatsApp Gateway"
BRAND_NAME = "NAIDU DIGITAL"


def _read_version() -> str:
    """Single authoritative version read from VERSION file."""
    for base in (
        Path(getattr(sys, "_MEIPASS", "")) if getattr(sys, "frozen", False) else None,
        Path(__file__).resolve().parent,
    ):
        if base and (base / "VERSION").is_file():
            text = (base / "VERSION").read_text(encoding="utf-8", errors="ignore").strip()
            if text:
                return text.split()[0]
    return "2.8.0"


APP_VERSION = _read_version()


def get_bundle_dir() -> Path:
    """Return directory containing bundled static assets."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


def get_runtime_dir() -> Path:
    """Return persistent writable directory for database, session, and logs."""
    env_dir = os.environ.get("ND_DATA_DIR")
    if env_dir:
        base = Path(env_dir).expanduser().resolve()
    elif getattr(sys, "frozen", False):
        base = Path(sys.executable).resolve().parent / "nd_gateway_data"
    else:
        base = Path(__file__).resolve().parent / "data"
    base.mkdir(parents=True, exist_ok=True)
    return base


def _load_dotenv_if_present() -> None:
    """Load optional .env file from runtime or source directory without overwriting env."""
    candidates = [
        Path.cwd() / ".env",
        Path(__file__).resolve().parent / ".env",
    ]
    if getattr(sys, "frozen", False):
        candidates.insert(0, Path(sys.executable).resolve().parent / ".env")
    for env_path in candidates:
        if env_path.is_file():
            try:
                from dotenv import load_dotenv
                load_dotenv(env_path, override=False)
            except Exception:
                # Fallback lightweight parser
                for raw in env_path.read_text(encoding="utf-8", errors="ignore").splitlines():
                    line = raw.strip()
                    if not line or line.startswith("#") or "=" not in line:
                        continue
                    k, v = line.split("=", 1)
                    k = k.strip()
                    v = v.strip().strip('"').strip("'")
                    if k and k not in os.environ:
                        os.environ[k] = v
            break


_load_dotenv_if_present()

BUNDLE_DIR = get_bundle_dir()
STATIC_DIR = BUNDLE_DIR / "static"
RUNTIME_DIR = get_runtime_dir()
DB_PATH = Path(os.environ.get("ND_DB_PATH") or (RUNTIME_DIR / "nd_gateway.db"))
WA_SESSION_DIR = Path(os.environ.get("ND_WA_SESSION_DIR") or (RUNTIME_DIR / "wa_session"))
WA_SESSION_DIR.mkdir(parents=True, exist_ok=True)

HOST = os.environ.get("ND_HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT") or os.environ.get("ND_PORT", "8787"))
PUBLIC_BASE_URL = os.environ.get("ND_PUBLIC_BASE_URL", "").rstrip("/")
ALLOW_CORS_ORIGINS = os.environ.get("ND_CORS_ORIGINS", "*")
AUTO_OPEN_BROWSER = os.environ.get("ND_OPEN_BROWSER", "true").lower() in ("1", "true", "yes")
ADMIN_SESSION_TTL_HOURS = int(os.environ.get("ND_SESSION_TTL_HOURS", "720"))
API_KEY_PREFIX = "ndwhatsapp_"
MAX_BODY_BYTES = int(os.environ.get("ND_MAX_BODY_BYTES", str(24 * 1024 * 1024)))

# Owner-only GitHub OAuth 2.0 + Device Unlock Gate (configured strictly via environment variables).
# Never hardcode plaintext passwords, access codes, or default OAuth credentials.
UNLOCK_CODE_HASH = os.environ.get("ND_UNLOCK_CODE_HASH", "").strip().lower()
GITHUB_CLIENT_ID = os.environ.get("ND_GITHUB_CLIENT_ID", "").strip()
GITHUB_CLIENT_SECRET = os.environ.get("ND_GITHUB_CLIENT_SECRET", "").strip()
GITHUB_REDIRECT_URI = os.environ.get("ND_GITHUB_REDIRECT_URI", "").strip().rstrip("/")
ALLOWED_GITHUB_LOGIN = os.environ.get("ND_ALLOWED_GITHUB_LOGIN", "").strip().lower()
GITHUB_OAUTH_ENABLED = bool(GITHUB_CLIENT_ID and GITHUB_CLIENT_SECRET)
# GitHub login is strictly opt-in so source & Render behave like the Windows EXE by default.
GITHUB_LOGIN_REQUIRED = (
    os.environ.get("ND_FORCE_GITHUB_OAUTH", "false").strip().lower() in ("1", "true", "yes")
    and GITHUB_OAUTH_ENABLED
)
DEVICE_UNLOCK_ENABLED = bool(UNLOCK_CODE_HASH)
IS_FROZEN_EXE = bool(getattr(sys, "frozen", False))


def _detect_operating_mode() -> str:
    """Explicit operating mode: 'cloud' (Render/Docker/VPS) or 'local' (Windows EXE/source)."""
    explicit = os.environ.get("ND_MODE", "").strip().lower()
    if explicit in ("cloud", "local"):
        return explicit
    if any(os.environ.get(k) for k in ("RENDER", "RAILWAY_ENVIRONMENT", "FLY_APP_NAME", "DYNO")):
        return "cloud"
    if Path("/.dockerenv").is_file() or os.environ.get("ND_DATA_DIR") == "/data":
        return "cloud"
    return "local"


OPERATING_MODE = _detect_operating_mode()

# === V27 TRAINING AI MODE ===
# Learning mode settings - system learns from user interactions to improve send success rates

TRAINING_MODE_ENABLED = os.environ.get("ND_TRAINING_MODE", "false").lower() in ("1", "true", "yes")
SEPARATE_MESSAGE_ATTACHMENT_TRAINING = os.environ.get("ND_SEPARATE_TRAINING", "true").lower() in ("1", "true", "yes")
TRAINING_LOG_DIR = Path(os.environ.get("ND_TRAINING_DIR") or (RUNTIME_DIR / "training_logs"))
TRAINING_LOG_DIR.mkdir(parents=True, exist_ok=True)
LEARNING_RATE = float(os.environ.get("ND_LEARNING_RATE", "0.1"))
AUTO_TRAIN_AFTER_COMPLETION = os.environ.get("ND_AUTO_TRAIN", "false").lower() in ("1", "true", "yes")
OFFLINE_TRAINING_MANAGEMENT = os.environ.get("ND_OFFLINE_TRAINING", "false").lower() in ("1", "true", "yes")
# When True, system queues training tasks and manages them even if desktop is shut down
# via remote API. Training data is persisted and processed when connection restored.
TRAINING_QUEUE_PERSISTENCE_HOURS = int(os.environ.get("ND_TRAINING_QUEUE_TTL", "168"))  # 7 days default
