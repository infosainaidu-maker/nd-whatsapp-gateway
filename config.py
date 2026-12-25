"""Configuration management for ND WhatsApp Gateway (Naidu Digital)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

APP_NAME = "ND WhatsApp Gateway"
BRAND_NAME = "NAIDU DIGITAL"
APP_VERSION = "1.0.0"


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
ADMIN_SESSION_TTL_HOURS = int(os.environ.get("ND_SESSION_TTL_HOURS", "8760"))
API_KEY_PREFIX = "ndwhatsapp_"
MAX_BODY_BYTES = int(os.environ.get("ND_MAX_BODY_BYTES", str(12 * 1024 * 1024)))
