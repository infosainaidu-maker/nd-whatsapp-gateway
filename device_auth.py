"""DEPRECATED in V30 (3.0.0) — Persistent trusted-device authentication removed.

V30 enforces every-launch unlocking via private phrase + AES-256-GCM/scrypt vault
(see vault_manager.py). No persistent device tokens (.device_auth.dat / .device_seal.key)
are ever created, loaded, or accepted.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any


def save_local_device_token(
    device_token: str,
    github_login: str = "",
    runtime_dir: Path | None = None,
) -> bool:
    """Disabled in V30: persistent trusted-device tokens are no longer supported."""
    raise RuntimeError("Persistent trusted-device authentication has been removed in V30.")


def load_local_device_token(runtime_dir: Path | None = None) -> dict[str, Any] | None:
    """Always returns None in V30 (no automatic trusted-device bypass)."""
    return None


def clear_local_device_token(runtime_dir: Path | None = None) -> None:
    """Remove any leftover legacy V28/V29 trusted-device files if present."""
    if not runtime_dir:
        return
    for name in (".device_auth.dat", ".device_seal.key"):
        try:
            p = Path(runtime_dir) / name
            if p.is_file():
                p.unlink(missing_ok=True)
        except Exception:
            pass
