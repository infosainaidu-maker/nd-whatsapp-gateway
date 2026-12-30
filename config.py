"""Configuration management for ND WhatsApp Gateway V30 (Naidu Digital).

V30 Security & Storage rules:
- Local Windows source mode stores ALL application data inside the owner-selected
  encrypted vault folder ('ND WhatsApp Gateway'), unlocked on every launch via the
  owner's private phrase (scrypt + AES-256-GCM).
- Does NOT create a plaintext 'data/' folder inside the repository on import.
- No hardcoded unlock phrase, no unlock hash env var, no persistent trusted-device
  bypass, and no GitHub OAuth login requirement.
- Hosted/cloud mode configures storage and encryption strictly via server-side
  environment variables (ND_DATA_DIR + ND_VAULT_PASSPHRASE).
"""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "ND WhatsApp Gateway"
BRAND_NAME = "NAIDU DIGITAL"
VAULT_FOLDER_NAME = "ND WhatsApp Gateway"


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
    return "3.1.0"


APP_VERSION = _read_version()


def get_bundle_dir() -> Path:
    """Return directory containing bundled static assets."""
    if getattr(sys, "frozen", False) and hasattr(sys, "_MEIPASS"):
        return Path(sys._MEIPASS)
    return Path(__file__).resolve().parent


def _load_dotenv_if_present() -> None:
    """Load optional .env file without overwriting existing environment variables."""
    candidates = [
        Path.cwd() / ".env",
        Path(__file__).resolve().parent / ".env",
    ]
    for env_path in candidates:
        if env_path.is_file():
            try:
                from dotenv import load_dotenv
                load_dotenv(env_path, override=False)
            except Exception:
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

# Legacy path checked strictly for safe one-time V29 -> V30 migration (never created on import).
LEGACY_V29_DATA_DIR = Path(__file__).resolve().parent / "data"

# Runtime paths are assigned strictly AFTER vault unlock in app.py via configure_runtime_paths().
RUNTIME_DIR = Path(os.environ.get("ND_DATA_DIR")).expanduser().resolve() if os.environ.get("ND_DATA_DIR") else Path()
DB_PATH = Path(os.environ.get("ND_DB_PATH")).expanduser().resolve() if os.environ.get("ND_DB_PATH") else Path()
WA_SESSION_DIR = Path(os.environ.get("ND_WA_SESSION_DIR")).expanduser().resolve() if os.environ.get("ND_WA_SESSION_DIR") else Path()
TRAINING_LOG_DIR = Path(os.environ.get("ND_TRAINING_DIR")).expanduser().resolve() if os.environ.get("ND_TRAINING_DIR") else Path()


def configure_runtime_paths(runtime_dir: Path | str) -> None:
    """Point module-level runtime paths strictly at the unlocked vault working directory."""
    global RUNTIME_DIR, DB_PATH, WA_SESSION_DIR, TRAINING_LOG_DIR
    base = Path(runtime_dir).expanduser().resolve()
    base.mkdir(parents=True, exist_ok=True)
    RUNTIME_DIR = base
    DB_PATH = base / "nd_gateway.db"
    WA_SESSION_DIR = base / "wa_session"
    TRAINING_LOG_DIR = base / "training_logs"
    WA_SESSION_DIR.mkdir(parents=True, exist_ok=True)
    TRAINING_LOG_DIR.mkdir(parents=True, exist_ok=True)


HOST = os.environ.get("ND_HOST", "0.0.0.0")
PORT = int(os.environ.get("PORT") or os.environ.get("ND_PORT", "8787"))
PUBLIC_BASE_URL = os.environ.get("ND_PUBLIC_BASE_URL", "").rstrip("/")
ALLOW_CORS_ORIGINS = os.environ.get("ND_CORS_ORIGINS", "*")
AUTO_OPEN_BROWSER = os.environ.get("ND_OPEN_BROWSER", "true").lower() in ("1", "true", "yes")
API_KEY_PREFIX = "ndwhatsapp_"
MAX_BODY_BYTES = int(os.environ.get("ND_MAX_BODY_BYTES", str(24 * 1024 * 1024)))

# V30: All old auth flags are permanently removed/disabled.
TRUSTED_DEVICE_AUTH_ENABLED = False
FIRST_RUN_ACCESS_SETUP_ENABLED = False
GITHUB_OAUTH_ENABLED = False
GITHUB_LOGIN_REQUIRED = False

# Optional default webhook signing secret (per-webhook secrets are auto-generated in encrypted DB).
WEBHOOK_DEFAULT_SECRET = os.environ.get("ND_WEBHOOK_SECRET", "").strip()
WEBHOOK_TIMEOUT_SECONDS = int(os.environ.get("ND_WEBHOOK_TIMEOUT_SECONDS", "8"))

# Hosted/cloud mode only (never used to send local phrase to any external server).
HOSTED_VAULT_PASSPHRASE = os.environ.get("ND_VAULT_PASSPHRASE", "")
CLOUD_SESSION_TTL_HOURS = max(1, min(168, int(os.environ.get("ND_CLOUD_SESSION_TTL_HOURS", "24"))))
CLOUD_SNAPSHOT_INTERVAL_SECONDS = max(60, int(os.environ.get("ND_SNAPSHOT_INTERVAL_SECONDS", "600")))

IS_FROZEN_EXE = bool(getattr(sys, "frozen", False))


def _detect_operating_mode() -> str:
    """Explicit operating mode: 'cloud' (Render/Docker/VPS) or 'local' (Windows source)."""
    explicit = os.environ.get("ND_MODE", "").strip().lower()
    if explicit in ("cloud", "local"):
        return explicit
    if any(os.environ.get(k) for k in ("RENDER", "RAILWAY_ENVIRONMENT", "FLY_APP_NAME", "DYNO")):
        return "cloud"
    if Path("/.dockerenv").is_file() or os.environ.get("ND_DATA_DIR") == "/data":
        return "cloud"
    return "local"


OPERATING_MODE = _detect_operating_mode()

# Training mode flags (do NOT create folders on import)
TRAINING_MODE_ENABLED = os.environ.get("ND_TRAINING_MODE", "false").lower() in ("1", "true", "yes")
SEPARATE_MESSAGE_ATTACHMENT_TRAINING = os.environ.get("ND_SEPARATE_TRAINING", "true").lower() in ("1", "true", "yes")
LEARNING_RATE = float(os.environ.get("ND_LEARNING_RATE", "0.1"))
AUTO_TRAIN_AFTER_COMPLETION = os.environ.get("ND_AUTO_TRAIN", "false").lower() in ("1", "true", "yes")
OFFLINE_TRAINING_MANAGEMENT = os.environ.get("ND_OFFLINE_TRAINING", "false").lower() in ("1", "true", "yes")
TRAINING_QUEUE_PERSISTENCE_HOURS = int(os.environ.get("ND_TRAINING_QUEUE_TTL", "168"))
