"""Real WhatsApp Web QR & Pairing session manager backed by Playwright + Chrome/Edge.

V28 Complete Repair:
- Dedicated Playwright worker thread (satisfies Playwright sync thread-affinity).
- Playwright instance, BrowserContext, and Page stay alive for the ENTIRE session
  and are stopped ONLY on explicit disconnect() or shutdown().
- Uses launch_persistent_context() so WhatsApp Web IndexedDB/cookies persist.
- NEVER generates fake QR codes, fake pairing codes, fake connections, or fake sends.
- Strict live authentication detection (never treats historical chat bubbles as connected).
- Genuine "Link with phone number" pairing-code flow (never returns ok=True with empty code).
- Reliable image/document attachment engine:
    * Navigates to the actual recipient chat.
    * Handles hidden <input type="file"> AND registers expect_file_chooser() BEFORE clicking.
    * Routes images via Photos/Videos input and PDFs/docs via Document input.
    * Uses Playwright bounding_box() (not bbox()) with 3-layer Send button fallback.
    * Verifies outgoing message bubble delta (preview close alone is NEVER reported as 'sent').
"""

from __future__ import annotations

import base64
import json
import logging
import os
import queue
import re
import shutil
import threading
import time
import urllib.parse
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

from config import RUNTIME_DIR, WA_SESSION_DIR
from file_validation import validate_attachment as _fv_validate_attachment
from security import redact_secrets

PREVIEW_DEADLINE_SECONDS = 30
CONFIRMATION_DEADLINE_SECONDS = 40
PAIRING_TIMEOUT_SECONDS = 30

UNOFFICIAL_NOTICE = (
    "Unofficial WhatsApp Web automation for authorized testing only. "
    "Requires an active WhatsApp mobile link. Sessions may expire or disconnect, "
    "and high-volume automated messaging may violate WhatsApp Terms of Service."
)

TRAINING_MODE: bool = os.environ.get("ND_TRAINING_MODE", "false").lower() in ("1", "true", "yes")
SEPARATE_MESSAGE_ATTACHMENT_TRAINING: bool = os.environ.get("ND_SEPARATE_TRAINING", "true").lower() in ("1", "true", "yes")
TRAINING_LOG_DIR: Path = Path(os.environ.get("ND_TRAINING_DIR") or str(RUNTIME_DIR / "training_logs"))
LEARNING_RATE: float = float(os.environ.get("ND_LEARNING_RATE", "0.1"))
AUTO_TRAIN_AFTER_COMPLETION: bool = os.environ.get("ND_AUTO_TRAIN", "false").lower() in ("1", "true", "yes")
OFFLINE_TRAINING_MANAGEMENT: bool = os.environ.get("ND_OFFLINE_TRAINING", "false").lower() in ("1", "true", "yes")
TRAINING_QUEUE_PERSISTENCE_HOURS: int = int(os.environ.get("ND_TRAINING_QUEUE_TTL", "168"))

_PAIRING_CODE_RE = re.compile(r"\b([A-HJ-NP-Z0-9]{4}[-\s]?[A-HJ-NP-Z0-9]{4})\b")


_AUTH_STATES = (
    "disconnected",
    "initializing",
    "loading",
    "qr_required",
    "qr_expired",
    "qr_scanned",
    "authenticating",
    "syncing",
    "connected",
    "logged_out",
    "network_error",
    "browser_error",
    "unknown",
)

_STATUS_TO_AUTH_STATE: dict[str, str] = {
    "disconnected": "disconnected",
    "starting": "initializing",
    "launching": "initializing",
    "browser_ready": "loading",
    "loading_whatsapp": "loading",
    "qr_ready": "qr_required",
    "pairing_ready": "qr_required",
    "qr_scanned": "qr_scanned",
    "authenticating": "authenticating",
    "syncing": "syncing",
    "connected": "connected",
    "reconnecting": "authenticating",
    "session_expired": "qr_expired",
    "logged_out": "logged_out",
    "network_error": "network_error",
    "browser_error": "browser_error",
    "error": "browser_error",
}


_AUTH_STATE_TO_STAGE: dict[str, str] = {
    "disconnected": "DISCONNECTED",
    "initializing": "AUTHENTICATING",
    "loading": "AUTHENTICATING",
    "qr_required": "WAITING_FOR_SCAN",
    "qr_expired": "DISCONNECTED",
    "qr_scanned": "AUTHENTICATING",
    "authenticating": "AUTHENTICATING",
    "syncing": "SYNCING",
    "connected": "CONNECTED",
    "logged_out": "DISCONNECTED",
    "network_error": "ERROR",
    "browser_error": "ERROR",
    "unknown": "ERROR",
}


def auth_state_to_stage(auth_state: str | None) -> str:
    """Return normalized 6-state auth_stage for dashboards and integrations."""
    return _AUTH_STATE_TO_STAGE.get(str(auth_state or "disconnected"), "ERROR")


def _get_playwright_version() -> str | None:
    try:
        import importlib.metadata as _md
        return _md.version("playwright")
    except Exception:
        return None


def classify_auth_signals(
    signals: dict[str, Any],
    *,
    qr_ever_shown: bool = False,
    prev_auth_state: str = "disconnected",
) -> str:
    """Conservative, language-independent multi-signal WhatsApp Web auth classifier.

    V34 fixes:
    - Evaluates terminal/failure states FIRST (browser_error, network_error,
      logged_out, qr_expired, qr_required) so a logged-out modal or visible QR
      is NEVER overridden by stale chat-navigation DOM behind it.
    - Groups related selectors into 5 independent functional groups so duplicate
      selectors cannot double-count and NO single selector ever proves 'connected'.
    - Keeps 'syncing' strictly distinct from 'connected' while sync/progress runs.
    - Preserves transitional state on a single temporary missing selector when
      previously 'connected' instead of immediately inventing 'disconnected'.
    """
    if not isinstance(signals, dict):
        return "unknown"

    # 1. Terminal / failure states take highest priority
    if signals.get("browser_closed"):
        return "browser_error"
    if signals.get("has_unsupported_browser"):
        return "browser_error"
    if signals.get("network_error"):
        return "network_error"
    if signals.get("has_logged_out_signal"):
        return "logged_out"

    has_qr = bool(signals.get("has_qr_canvas"))
    has_qr_reload = bool(signals.get("has_qr_reload"))
    has_progress = bool(signals.get("has_progress_bar"))
    has_full_startup = bool(signals.get("has_full_startup_loader"))
    has_sync_text = bool(signals.get("has_sync_text_hint"))

    if has_qr_reload and not has_qr:
        return "qr_expired"
    if has_qr:
        return "qr_required"

    # 2. Full-screen pre-chat startup loader remains strictly 'syncing'
    if has_full_startup and qr_ever_shown:
        return "syncing"

    # 3. Independent functional UI evidence groups (max 1 per group; no double counting)
    #    Evaluated BEFORE background progress bars / "Downloading messages" banners because
    #    modern WhatsApp Web keeps background sync progress bars visible inside the live
    #    authenticated chat interface!
    g_nav = bool(signals.get("has_pane_side") or signals.get("has_nav_sidebar"))
    g_header = int(signals.get("header_action_count") or 0) >= 2
    g_search = bool(signals.get("has_search_input"))
    chat_rows = int(signals.get("chat_row_count") or 0)
    g_content = bool(signals.get("has_chat_list_container") or chat_rows > 0)
    g_composer = bool(signals.get("has_composer"))
    groups = sum((g_nav, g_header, g_search, g_content, g_composer))
    has_substantive_content = chat_rows > 0 or g_composer

    if groups >= 3 or (groups >= 2 and g_nav and has_substantive_content):
        return "connected"

    # 4. Active post-scan synchronization (when chat UI is NOT yet ready)
    if has_sync_text or (qr_ever_shown and (has_progress or has_full_startup)):
        return "syncing"

    # 5. Incomplete / transitional states — NEVER invent 'connected' from 1 selector or QR disappearance
    if prev_auth_state == "connected" and groups >= 1:
        return "authenticating"
    if qr_ever_shown and prev_auth_state in ("qr_required", "qr_scanned"):
        return "qr_scanned"
    if qr_ever_shown and prev_auth_state in ("authenticating", "syncing"):
        return prev_auth_state
    if groups >= 1 and qr_ever_shown:
        return "authenticating"
    if (has_progress or has_full_startup) and not qr_ever_shown:
        return "loading"
    if prev_auth_state in ("initializing", "loading"):
        return "loading"
    return "unknown"


class _HandledConnectError(RuntimeError):
    """Sentinel raised after open_browser() already recorded a categorized error state & event."""


def _classify_nav_error(err_text: str) -> tuple[str, str]:
    """Map Playwright navigation error text to (error_category, auth_state)."""
    low = (err_text or "").lower()
    net_markers = (
        "err_name_not_resolved",
        "err_name_resolution_failed",
        "err_internet_disconnected",
        "err_connection_refused",
        "err_connection_reset",
        "err_connection_closed",
        "err_connection_timed_out",
        "err_network_changed",
        "err_address_unreachable",
        "err_timed_out",
    )
    if any(m in low for m in net_markers):
        return "network_unavailable", "network_error"
    if "timeout" in low:
        return "whatsapp_load_timeout", "network_error"
    return "navigation_failed", "browser_error"


def _utc_now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _find_playwright_chromium_binary(root: Path) -> Path | None:
    """Locate a real executable browser binary inside a Playwright browsers directory."""
    patterns = (
        "chromium*/chrome-linux/chrome",
        "chromium*/chrome-linux64/chrome",
        "chromium_headless_shell*/chrome-linux/headless_shell",
        "chromium_headless_shell*/chrome-headless-shell-linux64/chrome-headless-shell",
        "chromium*/chrome-win/chrome.exe",
        "chromium*/chrome-win64/chrome.exe",
        "chromium_headless_shell*/chrome-win/headless_shell.exe",
        "chromium*/chrome-mac*/Chromium.app/Contents/MacOS/Chromium",
    )
    for pat in patterns:
        try:
            for candidate in sorted(root.glob(pat)):
                if candidate.is_file():
                    return candidate
        except Exception:
            continue
    return None


def _is_singleton_lock_active(lock_path: Path) -> bool:
    """Return True if a Chromium SingletonLock symlink references a live PID."""
    try:
        if not lock_path.is_symlink():
            return False
        target = os.readlink(str(lock_path))
        # Chromium encodes SingletonLock symlink target as "<hostname>-<pid>"
        if "-" not in target:
            return False
        pid_str = target.rsplit("-", 1)[-1].strip()
        if not pid_str.isdigit():
            return False
        pid = int(pid_str)
        if pid <= 0:
            return False
        if os.name == "nt":
            return False
        try:
            os.kill(pid, 0)
            return True
        except OSError:
            return False
    except Exception:
        return False


def _free_disk_mb(path: Path) -> int | None:
    try:
        target = path if path.exists() else path.parent
        usage = shutil.disk_usage(str(target))
        return int(usage.free // (1024 * 1024))
    except Exception:
        return None


def _available_ram_mb() -> int | None:
    """Return available system RAM in MB on Linux (/proc/meminfo), or None elsewhere."""
    try:
        meminfo = Path("/proc/meminfo")
        if not meminfo.is_file():
            return None
        for line in meminfo.read_text(encoding="utf-8", errors="ignore").splitlines():
            if line.startswith("MemAvailable:"):
                kb = int(line.split()[1])
                return kb // 1024
    except Exception:
        pass
    return None


def _probe_whatsapp_network(timeout_sec: float = 4.0) -> tuple[bool, str, str]:
    """Check DNS + TCP:443 reachability to web.whatsapp.com (no credentials/cookies sent)."""
    import socket
    try:
        socket.getaddrinfo("web.whatsapp.com", 443, type=socket.SOCK_STREAM)
    except Exception as exc:
        return False, "dns_failed", redact_secrets(f"DNS lookup for web.whatsapp.com failed: {exc}")
    try:
        with socket.create_connection(("web.whatsapp.com", 443), timeout=timeout_sec):
            return True, "none", "DNS and TCP/443 reachable to web.whatsapp.com."
    except Exception as exc:
        return False, "network_unavailable", redact_secrets(f"TCP/443 connection to web.whatsapp.com failed: {exc}")


_DIAG_STAGE_KEYS = (
    "A_playwright_package",
    "B_browser_executable",
    "C_browser_dependencies",
    "D_browser_launch",
    "E_browser_context",
    "F_profile_writable",
    "G_external_network",
    "H_whatsapp_navigation",
    "I_whatsapp_app_loaded",
    "J_whatsapp_auth_or_qr",
)


def detect_available_browser() -> dict[str, Any]:
    """Detect whether Playwright and a real Chrome/Edge/Chromium executable binary exist."""
    playwright_ok = False
    playwright_err = None
    try:
        import playwright.sync_api  # noqa: F401
        playwright_ok = True
    except Exception as exc:
        playwright_err = redact_secrets(str(exc))

    candidates = [
        ("chrome", Path(r"C:\Program Files\Google\Chrome\Application\chrome.exe")),
        ("chrome", Path(r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe")),
        ("msedge", Path(r"C:\Program Files\Microsoft\Edge\Application\msedge.exe")),
        ("msedge", Path(r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe")),
        ("chrome", Path("/usr/bin/google-chrome")),
        ("chrome", Path("/usr/bin/google-chrome-stable")),
        ("chromium", Path("/usr/bin/chromium")),
        ("chromium", Path("/usr/bin/chromium-browser")),
    ]
    found: list[dict[str, str]] = []
    for channel, path in candidates:
        if path.is_file() and not any(x["channel"] == channel for x in found):
            found.append({"channel": channel, "path": str(path)})

    # Check Playwright's bundled chromium cache for an ACTUAL executable binary (not just folder name)
    pw_roots = [
        Path("/ms-playwright"),
        Path.home() / ".cache" / "ms-playwright",
    ]
    env_pw = os.environ.get("PLAYWRIGHT_BROWSERS_PATH", "").strip()
    if env_pw and env_pw != "0":
        pw_roots.insert(0, Path(env_pw))
    local_app = os.environ.get("LOCALAPPDATA", "").strip()
    if local_app:
        pw_roots.append(Path(local_app) / "ms-playwright")

    for root in pw_roots:
        try:
            if root.is_dir():
                exe = _find_playwright_chromium_binary(root)
                if exe is not None and not any(x["channel"] == "chromium" for x in found):
                    found.append({"channel": "chromium", "path": str(exe)})
        except Exception:
            continue

    return {
        "playwright_installed": playwright_ok,
        "playwright_error": playwright_err,
        "browsers": found,
        "ready": playwright_ok and len(found) > 0,
    }


@dataclass
class _Command:
    action: str
    payload: dict[str, Any] = field(default_factory=dict)
    event: threading.Event = field(default_factory=threading.Event)
    result: Any = None
    error: str | None = None


class WhatsAppWebService:
    """Thread-safe manager for a single real WhatsApp Web persistent browser session."""

    def __init__(
        self,
        session_dir: Path | str = WA_SESSION_DIR,
        get_setting: Callable[[str, str], str] | None = None,
        set_setting: Callable[[dict[str, Any]], Any] | None = None,
        on_status_change: Callable[[str, str, dict[str, Any]], None] | None = None,
        on_incoming: Callable[[dict[str, Any]], None] | None = None,
    ) -> None:
        self.session_dir = Path(session_dir)
        self.session_dir.mkdir(parents=True, exist_ok=True)
        self._get_setting = get_setting or (lambda k, d="": d)
        self._set_setting = set_setting or (lambda d: None)
        self._on_status_change = on_status_change
        self._on_incoming = on_incoming
        self._seen_incoming_ids: set[str] = set()

        self._lock = threading.RLock()
        self._connect_inflight = False
        self._cmd_queue: queue.Queue[_Command] = queue.Queue()
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None

        self._env_info = detect_available_browser()
        self._diag_stages: dict[str, dict[str, Any]] = {
            k: {"state": "pending", "timestamp": None, "error_category": "none", "retryable": True, "message": "Not yet checked."}
            for k in _DIAG_STAGE_KEYS
        }
        self._set_stage(
            "A_playwright_package",
            "ok" if self._env_info["playwright_installed"] else "failed",
            "none" if self._env_info["playwright_installed"] else "playwright_missing",
            False,
            "Playwright package available." if self._env_info["playwright_installed"] else (self._env_info.get("playwright_error") or "Playwright package not installed."),
        )
        self._set_stage(
            "B_browser_executable",
            "ok" if self._env_info["browsers"] else "failed",
            "none" if self._env_info["browsers"] else "browser_missing",
            False,
            f"Found {len(self._env_info['browsers'])} browser executable(s)." if self._env_info["browsers"] else "No Chrome/Edge/Chromium executable binary found.",
        )
        prof_ok = self.session_dir.exists() and os.access(str(self.session_dir), os.W_OK)
        self._set_stage(
            "F_profile_writable",
            "ok" if prof_ok else "failed",
            "none" if prof_ok else "profile_not_writable",
            False,
            "Persistent profile directory is writable." if prof_ok else "Persistent profile directory is not writable.",
        )
        import secrets as _secrets
        self._state_epoch = _secrets.token_hex(8)
        self._state: dict[str, Any] = {
            "connection_status": "disconnected",  # backward-compatible status
            "auth_state": "disconnected",         # V34 explicit 13-state auth detector value
            "auth_stage": "DISCONNECTED",         # normalized stage: WAITING_FOR_SCAN|AUTHENTICATING|SYNCING|CONNECTED|DISCONNECTED|ERROR
            "state_seq": 1,                       # monotonic counter preventing stale frontend overwrites
            "state_epoch": self._state_epoch,     # resets client state_seq cleanly after process restart
            "session_status": "inactive",         # inactive | pending_qr | pending_pairing | active | expired | logged_out | error
            "reconnection_status": "idle",        # idle | attempting | connected | failed
            "browser_launch_state": "idle",       # idle | launching | launched | crashed | failed | closed
            "connected": False,
            "qr_data_url": None,
            "qr_updated_at": None,
            "qr_code_available": False,
            "pairing_code": None,
            "pairing_phone": None,
            "connected_at": None,
            "last_checked_at": None,
            "last_status_update_at": _utc_now(),
            "last_error": None,
            "last_error_category": "none",
            "last_error_retryable": False,
            "connect_attempts": 0,
            "browser_channel": None,
            "browser_version": None,
            "browser_engine_ready": self._env_info["ready"],
            "available_browsers": self._env_info["browsers"],
            "playwright_installed": self._env_info["playwright_installed"],
            "session_dir_exists": self.session_dir.exists(),
            "session_dir_writable": prof_ok,
            "session_has_data": any(self.session_dir.iterdir()) if self.session_dir.exists() else False,
            "auth_elapsed_seconds": 0,
            "auth_signals": {},
            "unofficial_notice": UNOFFICIAL_NOTICE,
            "events": [],
        }
        self._add_event("info", "Gateway V34 initialized. WhatsApp session is currently disconnected.")

    def _set_stage(self, stage: str, state: str, error_category: str = "none", retryable: bool = True, message: str = "") -> None:
        with self._lock:
            self._diag_stages[stage] = {
                "state": state,
                "timestamp": _utc_now(),
                "error_category": error_category,
                "retryable": bool(retryable),
                "message": redact_secrets(message)[:240],
            }

    # ---------- State Helpers ----------

    def _add_event(self, level: str, message: str) -> None:
        with self._lock:
            events = self._state["events"]
            events.insert(0, {"ts": _utc_now(), "level": level, "message": message})
            del events[50:]

    def _set_state(self, **kwargs: Any) -> None:
        changed: tuple[str, str, dict[str, Any]] | None = None
        with self._lock:
            old_status = str(self._state.get("connection_status") or "disconnected")
            old_auth = str(self._state.get("auth_state") or "disconnected")
            self._state.update(kwargs)
            conn_status = str(self._state.get("connection_status") or "disconnected")
            if "auth_state" not in kwargs:
                if conn_status == "error":
                    cat = str(self._state.get("last_error_category") or "")
                    self._state["auth_state"] = "network_error" if cat in ("network_unavailable", "dns_failed") else "browser_error"
                else:
                    self._state["auth_state"] = _STATUS_TO_AUTH_STATE.get(conn_status, "unknown")
            elif self._state["auth_state"] not in _AUTH_STATES:
                self._state["auth_state"] = "unknown"
            new_auth = str(self._state.get("auth_state") or "unknown")
            self._state["auth_stage"] = auth_state_to_stage(new_auth)
            self._state["state_seq"] = int(self._state.get("state_seq") or 0) + 1
            now_ts = _utc_now()
            self._state["connected"] = conn_status == "connected" and new_auth == "connected"
            self._state["qr_code_available"] = bool(self._state.get("qr_data_url"))
            self._state["last_checked_at"] = now_ts
            self._state["last_status_update_at"] = now_ts
            self._state["session_has_data"] = self.session_dir.exists() and any(self.session_dir.iterdir())
            if (old_status != conn_status or old_auth != new_auth) and self._on_status_change:
                changed = (
                    old_status,
                    conn_status,
                    {
                        "auth_state": new_auth,
                        "state_seq": self._state["state_seq"],
                        "last_error": self._state.get("last_error"),
                        "browser_channel": self._state.get("browser_channel"),
                    },
                )
        if changed and self._on_status_change:
            try:
                self._on_status_change(*changed)
            except Exception:
                pass

    def get_status(self, include_qr: bool = True) -> dict[str, Any]:
        with self._lock:
            snap = dict(self._state)
            snap["events"] = list(self._state["events"])
            snap["auth_signals"] = dict(self._state.get("auth_signals") or {})
            snap["connected"] = snap.get("connection_status") == "connected" and snap.get("auth_state") == "connected"
            snap["worker_alive"] = bool(self._worker is not None and self._worker.is_alive())
            snap["connect_in_flight"] = bool(self._connect_inflight)
            snap["session_dir_writable"] = os.access(str(self.session_dir), os.W_OK) if self.session_dir.exists() else False
            if not include_qr:
                snap["qr_data_url"] = None
            return snap

    def get_diagnostics(self, probe_network: bool = False) -> dict[str, Any]:
        """Return strictly non-secret 10-stage operational diagnostics (no cookies/QR/profile/secrets)."""
        if probe_network:
            net_ok, net_cat, net_msg = _probe_whatsapp_network(timeout_sec=4.0)
            self._set_stage("G_external_network", "ok" if net_ok else "failed", net_cat, True, net_msg)
        ram_mb = _available_ram_mb()
        disk_mb = _free_disk_mb(self.session_dir)
        warnings: list[str] = []
        if ram_mb is not None and ram_mb < 300:
            warnings.append(f"Low available RAM ({ram_mb} MB). Persistent Chromium typically needs >=512 MB total RAM.")
        if disk_mb is not None and disk_mb < 200:
            warnings.append(f"Low free disk space ({disk_mb} MB).")
        with self._lock:
            worker_alive = bool(self._worker is not None and self._worker.is_alive())
            stages_copy = {k: dict(v) for k, v in self._diag_stages.items()}
            ctx_state = str(stages_copy.get("E_browser_context", {}).get("state") or "pending")
            nav_state = str(stages_copy.get("H_whatsapp_navigation", {}).get("state") or "pending")
            launch_state = str(stages_copy.get("D_browser_launch", {}).get("state") or "pending")
            return {
                "browser_engine_ready": bool(self._state.get("browser_engine_ready")),
                "playwright_installed": bool(self._state.get("playwright_installed")),
                "playwright_version": _get_playwright_version(),
                "available_browser_channels": [b.get("channel") for b in (self._state.get("available_browsers") or [])],
                "browser_channel": self._state.get("browser_channel"),
                "browser_version": self._state.get("browser_version"),
                "browser_launch_state": self._state.get("browser_launch_state", "idle"),
                "chromium_launch_result": launch_state,
                "context_health": ctx_state,
                "whatsapp_navigation_status": nav_state,
                "whatsapp_connection_status": self._state.get("connection_status", "disconnected"),
                "auth_state": self._state.get("auth_state", "disconnected"),
                "auth_stage": auth_state_to_stage(self._state.get("auth_state", "disconnected")),
                "state_seq": int(self._state.get("state_seq") or 0),
                "state_epoch": self._state.get("state_epoch"),
                "last_status_update_at": self._state.get("last_status_update_at"),
                "auth_signals": dict(self._state.get("auth_signals") or {}),
                "session_status": self._state.get("session_status", "inactive"),
                "worker_alive": worker_alive,
                "pending_commands": self._cmd_queue.qsize(),
                "connect_in_flight": bool(self._connect_inflight),
                "connect_attempts": int(self._state.get("connect_attempts") or 0),
                "session_dir_writable": os.access(str(self.session_dir), os.W_OK) if self.session_dir.exists() else False,
                "free_disk_mb": disk_mb,
                "available_ram_mb": ram_mb,
                "resource_warnings": warnings,
                "last_error": self._state.get("last_error"),
                "last_error_category": self._state.get("last_error_category", "none"),
                "last_error_retryable": bool(self._state.get("last_error_retryable", False)),
                "stages": stages_copy,
            }

    def is_connected(self) -> bool:
        with self._lock:
            return self._state["connection_status"] == "connected" and self._state.get("auth_state") == "connected"

    def _setting(self, key: str, default: str = "") -> str:
        try:
            val = self._get_setting(key, default)
            return default if val is None else str(val)
        except Exception:
            return default

    # ---------- Worker Dispatch ----------

    def _ensure_worker(self) -> None:
        with self._lock:
            if self._worker and self._worker.is_alive():
                return
            self._stop_event.clear()
            self._worker = threading.Thread(
                target=self._run_worker,
                name="ND-WhatsAppWeb-Worker",
                daemon=True,
            )
            self._worker.start()

    def _dispatch(self, action: str, payload: dict[str, Any] | None = None, timeout: float = 45.0) -> Any:
        self._ensure_worker()
        cmd = _Command(action=action, payload=payload or {})
        self._cmd_queue.put(cmd)
        if not cmd.event.wait(timeout=timeout):
            raise TimeoutError(f"WhatsApp worker timed out waiting for '{action}'.")
        if cmd.error:
            raise RuntimeError(cmd.error)
        return cmd.result

    # ---------- Public Connection API ----------

    def connect(self, force_new: bool = False, wait: bool = False) -> dict[str, Any]:
        """Start real persistent WhatsApp Web browser session.

        By default (wait=False), enqueues browser launch onto the dedicated Playwright
        worker thread and returns IMMEDIATELY so the HTTP API and UI never block.
        """
        self._env_info = detect_available_browser()
        self._set_state(
            browser_engine_ready=self._env_info["ready"],
            available_browsers=self._env_info["browsers"],
            playwright_installed=self._env_info["playwright_installed"],
        )
        if not self._env_info["ready"]:
            msg = (
                "No supported browser executable available for real WhatsApp Web QR authentication. "
                "Install Playwright and Google Chrome, Edge, or Chromium on this host."
            )
            self._set_state(
                connection_status="error",
                session_status="error",
                reconnection_status="failed",
                browser_launch_state="failed",
                last_error=msg,
                last_error_category="browser_missing",
                last_error_retryable=False,
                qr_data_url=None,
                pairing_code=None,
            )
            self._add_event("error", msg)
            return self.get_status(include_qr=True)

        if not os.access(str(self.session_dir), os.W_OK):
            msg = "WhatsApp session profile directory is not writable. Check disk mount permissions."
            self._set_state(
                connection_status="error",
                session_status="error",
                reconnection_status="failed",
                browser_launch_state="failed",
                last_error=msg,
                last_error_category="profile_not_writable",
                last_error_retryable=False,
                qr_data_url=None,
                pairing_code=None,
            )
            self._add_event("error", msg)
            return self.get_status(include_qr=True)

        with self._lock:
            cur = self._state["connection_status"]
            worker_alive = bool(self._worker is not None and self._worker.is_alive())
            auth_elapsed = int(self._state.get("auth_elapsed_seconds") or 0)
            if self._connect_inflight:
                return self.get_status(include_qr=True)
            is_stuck = cur in ("authenticating", "loading_whatsapp") and auth_elapsed >= 90
            if not force_new and worker_alive and not is_stuck and cur in (
                "connected",
                "starting",
                "launching",
                "browser_ready",
                "loading_whatsapp",
                "qr_ready",
                "pairing_ready",
                "authenticating",
                "reconnecting",
            ):
                return self.get_status(include_qr=True)
            self._connect_inflight = True
            attempts = int(self._state.get("connect_attempts") or 0) + 1

        try:
            self._set_setting({"wa_desired_connected": "true"})
        except Exception:
            pass

        self._set_state(
            connection_status="starting",
            session_status="pending_qr",
            reconnection_status="attempting",
            browser_launch_state="launching",
            connect_attempts=attempts,
            auth_elapsed_seconds=0,
            last_error=None,
            last_error_category="none",
            last_error_retryable=True,
            qr_data_url=None,
            pairing_code=None,
        )
        self._add_event("info", f"Queued WhatsApp Web browser launch (attempt {attempts})...")
        if wait:
            try:
                self._dispatch("connect", {"force_new": bool(force_new), "reopen": bool(is_stuck)}, timeout=45.0)
            except Exception as exc:
                err = redact_secrets(f"Failed to start WhatsApp Web session: {exc}")
                self._set_state(
                    connection_status="error",
                    session_status="error",
                    reconnection_status="failed",
                    browser_launch_state="failed",
                    last_error=err,
                    last_error_category="launch_failed",
                    last_error_retryable=True,
                )
                self._add_event("error", err)
            finally:
                with self._lock:
                    self._connect_inflight = False
        else:
            try:
                self._ensure_worker()
                cmd = _Command(action="connect", payload={"force_new": bool(force_new), "reopen": bool(is_stuck)})
                self._cmd_queue.put(cmd)
            except Exception as exc:
                with self._lock:
                    self._connect_inflight = False
                err = redact_secrets(f"Failed to start WhatsApp worker thread: {exc}")
                self._set_state(
                    connection_status="error",
                    auth_state="browser_error",
                    session_status="error",
                    reconnection_status="failed",
                    browser_launch_state="failed",
                    last_error=err,
                    last_error_category="worker_start_failed",
                    last_error_retryable=True,
                )
                self._add_event("error", err)
        return self.get_status(include_qr=True)

    def disconnect(self, clear_session: bool = False) -> dict[str, Any]:
        """Close the active browser session cleanly and stop Playwright."""
        try:
            self._set_setting({"wa_desired_connected": "false"})
        except Exception:
            pass

        with self._lock:
            worker_alive = self._worker is not None and self._worker.is_alive()
        if worker_alive:
            try:
                self._dispatch("disconnect", {"clear_session": clear_session}, timeout=20.0)
            except Exception as exc:
                self._add_event("warning", f"Disconnect warning: {exc}")
        if clear_session:
            self._clear_session_dir()
        self._set_state(
            connection_status="disconnected",
            session_status="logged_out" if clear_session else "inactive",
            reconnection_status="idle",
            qr_data_url=None,
            qr_updated_at=None,
            pairing_code=None,
            pairing_phone=None,
            connected_at=None,
            last_error=None,
        )
        self._add_event(
            "info",
            "WhatsApp session disconnected and local profile cleared."
            if clear_session
            else "WhatsApp session disconnected.",
        )
        return self.get_status(include_qr=False)

    def heal_session(self) -> dict[str, Any]:
        """Safely recover an unhealthy or stuck session without wiping saved cookies/profile."""
        with self._lock:
            worker_alive = self._worker is not None and self._worker.is_alive()
            cur = self._state.get("connection_status", "disconnected")
            elapsed = int(self._state.get("auth_elapsed_seconds") or 0)
        if cur == "connected":
            self._add_event("info", "Auto-Solver skipped reload: session is healthy (connected).")
            return self.get_status(include_qr=True)
        if cur == "authenticating" and worker_alive and elapsed < 60:
            self._add_event("info", f"Auto-Solver skipped reload: fresh authentication in progress ({elapsed}s < 60s).")
            return self.get_status(include_qr=True)
        if cur == "qr_ready" and worker_alive:
            self._add_event("info", "Auto-Solver skipped reload: live QR is currently active and awaiting scan.")
            return self.get_status(include_qr=True)
        if not worker_alive:
            self._add_event("info", "Auto-Solver starting fresh session...")
            return self.connect(force_new=False)
        reason = f"stuck authenticating ({elapsed}s)" if cur == "authenticating" else f"status={cur}"
        self._add_event("info", f"Auto-Solver safely reloading WhatsApp Web page ({reason}; session profile preserved)...")
        try:
            self._dispatch("heal", timeout=25.0)
        except Exception as exc:
            self._add_event("warning", f"Auto-Solver recovery warning: {redact_secrets(str(exc))}")
            return self.connect(force_new=False)
        return self.get_status(include_qr=True)

    def get_live_preview_png(self) -> bytes | None:
        """Capture a live PNG screenshot of the active WhatsApp Web page."""
        with self._lock:
            worker_alive = self._worker is not None and self._worker.is_alive()
        if not worker_alive:
            return None
        try:
            return self._dispatch("preview", timeout=15.0)
        except Exception:
            return None

    def request_pairing_code(self, phone: str) -> dict[str, Any]:
        """Request a genuine 8-character pairing code from WhatsApp Web.

        NEVER returns ok=True with an empty code or QR data.
        """
        digits = re.sub(r"\D+", "", str(phone or ""))
        if not (7 <= len(digits) <= 15):
            return {
                "ok": False,
                "error": "invalid_phone",
                "message": "Enter a valid phone number with country code (7-15 digits).",
                "pairing_code": "",
            }
        with self._lock:
            worker_alive = self._worker is not None and self._worker.is_alive()
            cur_status = self._state["connection_status"]
        if not worker_alive or cur_status == "disconnected":
            return {
                "ok": False,
                "error": "no_active_session",
                "message": "No active WhatsApp Web session. Click 'Connect WhatsApp' first and wait for the login screen.",
                "pairing_code": "",
            }
        if cur_status == "connected":
            return {
                "ok": False,
                "error": "already_connected",
                "message": "WhatsApp is already authenticated and connected.",
                "pairing_code": "",
            }
        try:
            res = self._dispatch("pairing_code", {"phone": digits}, timeout=45.0)
            if not isinstance(res, dict):
                return {"ok": False, "error": "pairing_failed", "message": "Unexpected pairing response.", "pairing_code": ""}
            if res.get("ok") and not str(res.get("pairing_code", "")).strip():
                return {
                    "ok": False,
                    "error": "empty_pairing_code",
                    "message": "WhatsApp Web did not display a pairing code. Retry or use QR scan.",
                    "pairing_code": "",
                }
            return res
        except Exception as exc:
            return {
                "ok": False,
                "error": "pairing_exception",
                "message": f"Pairing code request failed: {exc}",
                "pairing_code": "",
            }

    def send_message(self, recipient_digits: str, message: str) -> dict[str, Any]:
        """Send a real WhatsApp text message through the authenticated browser session."""
        if not self.is_connected():
            return {
                "ok": False,
                "status": "failed",
                "error_code": "whatsapp_not_connected",
                "error": (
                    "WhatsApp session is not connected. Open Dashboard -> WhatsApp Connection "
                    "and authenticate with your real WhatsApp mobile QR scan or pairing code first."
                ),
            }
        timeout = max(20.0, float(self._setting("wa_send_timeout_seconds", "35") or 35))
        try:
            return self._dispatch(
                "send_message",
                {"recipient": recipient_digits, "message": message},
                timeout=timeout + 15.0,
            )
        except TimeoutError as exc:
            return {
                "ok": False,
                "uncertain": True,
                "status": "timeout",
                "delivery_stage": "TIMEOUT",
                "error_code": "timeout",
                "error": redact_secrets(str(exc)),
            }
        except Exception as exc:
            return {
                "ok": False,
                "status": "failed",
                "delivery_stage": "FAILED",
                "error_code": "send_failed",
                "error": redact_secrets(str(exc)),
            }

    def send_document(
        self,
        recipient_digits: str,
        file_path: str,
        caption: str = "",
        filename: str | None = None,
        media_kind: str = "document",
    ) -> dict[str, Any]:
        """Send a validated image or document attachment through the authenticated session.

        Uses file_validation.py as the single validation source of truth.
        Never reports 'sent' without outgoing message bubble confirmation.
        """
        if not self.is_connected():
            return {
                "ok": False,
                "status": "failed",
                "error_code": "whatsapp_not_connected",
                "error": (
                    "WhatsApp session is not connected. Connect WhatsApp before sending attachments."
                ),
                "filename": filename or Path(file_path).name,
                "media_type": media_kind,
                "states": {"file_selected": False, "file_attached": False, "preview_loaded": False, "send_attempted": False, "message_in_chat": False, "delivery_confirmed": False},
            }

        p = Path(file_path)
        if not p.is_file():
            return {
                "ok": False,
                "status": "failed",
                "error_code": "file_not_found",
                "error": f"Attachment file not found: {file_path}",
                "filename": filename or p.name,
                "media_type": media_kind,
                "states": {},
            }

        try:
            raw_bytes = p.read_bytes()
        except OSError as exc:
            return {
                "ok": False,
                "status": "failed",
                "error_code": "file_read_error",
                "error": f"Could not read attachment: {exc}",
                "filename": filename or p.name,
                "media_type": media_kind,
                "states": {},
            }

        effective_name = filename or p.name
        validated, err_code, err_msg = _fv_validate_attachment(effective_name, raw_bytes)
        if err_code or validated is None:
            return {
                "ok": False,
                "status": "failed",
                "error_code": err_code or "invalid_attachment",
                "error": err_msg or "Attachment validation failed.",
                "filename": effective_name,
                "media_type": media_kind,
                "states": {},
            }

        actual_kind = validated.media_kind or media_kind
        timeout = max(35.0, float(self._setting("wa_send_timeout_seconds", "35") or 35))
        try:
            return self._dispatch(
                "send_document",
                {
                    "recipient": recipient_digits,
                    "file_path": str(p.resolve()),
                    "caption": caption or "",
                    "filename": validated.filename,
                    "media_kind": actual_kind,
                },
                timeout=timeout + PREVIEW_DEADLINE_SECONDS + CONFIRMATION_DEADLINE_SECONDS + 15.0,
            )
        except TimeoutError as exc:
            return {
                "ok": False,
                "uncertain": True,
                "status": "timeout",
                "delivery_stage": "TIMEOUT",
                "error_code": "timeout",
                "error": redact_secrets(str(exc)),
                "filename": validated.filename,
                "media_type": actual_kind,
                "states": {"delivery_stage": "TIMEOUT", "file_selected": True, "send_attempted": False, "message_in_chat": False, "delivery_confirmed": False},
            }
        except Exception as exc:
            return {
                "ok": False,
                "status": "failed",
                "delivery_stage": "FAILED",
                "error_code": "document_send_failed",
                "error": redact_secrets(str(exc)),
                "filename": validated.filename,
                "media_type": actual_kind,
                "states": {"delivery_stage": "FAILED", "file_selected": True, "send_attempted": False, "message_in_chat": False, "delivery_confirmed": False},
            }

    def shutdown(self) -> None:
        """Cleanly terminate browser context, drain pending commands, and stop Playwright."""
        self._stop_event.set()
        with self._lock:
            self._connect_inflight = False
            worker = self._worker
            alive = worker is not None and worker.is_alive()
        if alive and worker is not None:
            try:
                self._dispatch("disconnect", {"clear_session": False}, timeout=10.0)
            except Exception:
                pass
            try:
                worker.join(timeout=5.0)
            except Exception:
                pass
        # Unblock any leftover queued callers
        while True:
            try:
                pending = self._cmd_queue.get_nowait()
                pending.error = "WhatsApp worker shut down."
                pending.event.set()
            except queue.Empty:
                break
        self._set_state(browser_launch_state="closed")

    def _clear_session_dir(self) -> None:
        try:
            if self.session_dir.exists():
                for child in self.session_dir.iterdir():
                    if child.is_dir():
                        shutil.rmtree(child, ignore_errors=True)
                    else:
                        child.unlink(missing_ok=True)
        except Exception as exc:
            self._add_event("warning", f"Could not fully clear session folder: {exc}")

    # ---------- Dedicated Playwright Worker Thread ----------

    def _pick_browser_channel(self) -> str | None:
        preferred = (self._setting("wa_browser_channel", "auto") or "auto").strip().lower()
        available = [b["channel"] for b in self._env_info.get("browsers", [])]
        if preferred in ("chrome", "msedge") and preferred in available:
            return preferred
        if preferred == "chromium" and "chromium" in available:
            return "chromium"
        if "chrome" in available:
            return "chrome"
        if "msedge" in available:
            return "msedge"
        if "chromium" in available:
            # Prefer full Chrome for Testing over stripped chrome-headless-shell
            return "chromium"
        return None

    def _run_worker(self) -> None:
        from playwright.sync_api import sync_playwright

        pw = None
        context = None
        page = None
        last_poll = 0.0
        last_incoming_poll = 0.0
        auth_sync_started_at: float | None = None
        auth_sync_warned = False
        loading_started_at: float | None = None
        loading_warned = False
        qr_ever_shown = False
        missed_auth_checks = 0
        auth_confirm_streak = 0
        tried_unsupported_recovery = False

        def close_browser() -> None:
            nonlocal context, page, pw, qr_ever_shown, auth_sync_started_at, auth_sync_warned, loading_started_at, loading_warned, missed_auth_checks, auth_confirm_streak, tried_unsupported_recovery
            qr_ever_shown = False
            auth_sync_started_at = None
            auth_sync_warned = False
            loading_started_at = None
            loading_warned = False
            missed_auth_checks = 0
            auth_confirm_streak = 0
            tried_unsupported_recovery = False
            try:
                if context is not None:
                    context.close()
            except Exception:
                pass
            context = None
            page = None
            try:
                if pw is not None:
                    pw.stop()
            except Exception:
                pass
            pw = None

        def open_browser(force_new: bool = False, reopen: bool = False) -> None:
            nonlocal pw, context, page
            if not force_new and not reopen and context is not None and page is not None and not page.is_closed():
                return
            close_browser()
            if force_new:
                self._clear_session_dir()
            self.session_dir.mkdir(parents=True, exist_ok=True)
            # Only clean stale Chromium lock files if NO live process owns SingletonLock!
            singleton_lock = self.session_dir / "SingletonLock"
            if _is_singleton_lock_active(singleton_lock):
                err_msg = "WhatsApp browser profile is currently in use by another live process."
                self._set_state(
                    connection_status="error",
                    auth_state="browser_error",
                    session_status="error",
                    reconnection_status="failed",
                    browser_launch_state="failed",
                    last_error=err_msg,
                    last_error_category="profile_locked",
                    last_error_retryable=True,
                )
                self._add_event("error", err_msg)
                raise _HandledConnectError(err_msg)
            for lock_name in ("SingletonLock", "SingletonCookie", "SingletonSocket"):
                lock_path = self.session_dir / lock_name
                try:
                    if lock_path.is_symlink() or lock_path.exists():
                        lock_path.unlink(missing_ok=True)
                except Exception:
                    pass
            channel = self._pick_browser_channel()
            headless_setting = (self._setting("wa_headless", "true") or "true").strip().lower()
            headless = headless_setting in ("1", "true", "yes")

            try:
                pw = sync_playwright().start()
                launch_kwargs: dict[str, Any] = {
                    "user_data_dir": str(self.session_dir),
                    "headless": headless,
                    "args": [
                        "--no-sandbox",
                        "--disable-setuid-sandbox",
                        "--disable-dev-shm-usage",
                        "--disable-gpu",
                        "--disable-extensions",
                        "--disable-background-networking",
                        "--disable-default-apps",
                        "--disable-sync",
                        "--no-first-run",
                    ],
                    "viewport": {"width": 1280, "height": 860},
                }
                if channel:
                    launch_kwargs["channel"] = channel

                try:
                    context = pw.chromium.launch_persistent_context(**launch_kwargs)
                except Exception:
                    # Only fall back from full 'chromium' channel to default bundled shell if full binary isn't installed
                    if channel == "chromium":
                        launch_kwargs.pop("channel", None)
                        channel = None
                        context = pw.chromium.launch_persistent_context(**launch_kwargs)
                    else:
                        raise
                page = context.pages[0] if context.pages else context.new_page()
                browser_ver = None
                try:
                    ua_str = str(page.evaluate("() => navigator.userAgent") or "")
                    m_ver = re.search(r"(HeadlessChrome|Chrome|Edg)/([0-9.]+)", ua_str)
                    if m_ver:
                        browser_ver = f"{m_ver.group(1)}/{m_ver.group(2)}"
                except Exception:
                    browser_ver = None
                self._set_stage("C_browser_dependencies", "ok", "none", False, "Browser runtime dependencies loaded.")
                self._set_stage("D_browser_launch", "ok", "none", False, f"Launched {channel or 'chromium'} ({browser_ver or 'unknown'}) successfully.")
                self._set_stage("E_browser_context", "ok", "none", False, "Persistent browser context opened.")
            except Exception as launch_exc:
                # Guarantee zero orphaned partial browser/playwright resources on launch failure
                close_browser()
                err_msg = redact_secrets(f"Browser failed to launch: {launch_exc}")
                is_dep = any(k in err_msg.lower() for k in ("shared library", "libnss", "libgbm", "libatk", "error while loading"))
                self._set_stage("C_browser_dependencies", "failed" if is_dep else "unknown", "missing_browser_deps" if is_dep else "launch_failed", not is_dep, err_msg)
                self._set_stage("D_browser_launch", "failed", "browser_launch_failed", True, err_msg)
                self._set_stage("E_browser_context", "failed", "browser_launch_failed", True, "Context not created because launch failed.")
                self._set_state(
                    connection_status="error",
                    auth_state="browser_error",
                    session_status="error",
                    reconnection_status="failed",
                    browser_launch_state="failed",
                    last_error=err_msg,
                    last_error_category="browser_launch_failed",
                    last_error_retryable=not is_dep,
                )
                self._add_event("error", err_msg)
                raise _HandledConnectError(err_msg) from launch_exc

            self._set_state(
                browser_channel=channel or "chromium",
                browser_version=browser_ver,
                browser_launch_state="launched",
                connection_status="browser_ready",
                session_status="pending_qr",
                reconnection_status="attempting",
                auth_elapsed_seconds=0,
                last_error=None,
                last_error_category="none",
                last_error_retryable=True,
                qr_data_url=None,
                pairing_code=None,
            )
            self._add_event(
                "info",
                f"Browser ({channel or 'chromium'}, headless={headless}) launched. Loading web.whatsapp.com...",
            )
            self._set_state(connection_status="loading_whatsapp")

            # Navigate using wait_until="commit" (returns immediately on HTTP headers so inspect_page()
            # starts polling QR/auth signals right away instead of freezing the worker for 40-60s waiting
            # for DOMContentLoaded or stalling 7-8s in a redundant pre-flight socket probe).
            # Stage G probe remains available on demand via GET /api/diagnostics?probe=1.
            self._set_stage("G_external_network", "pending", "none", True, "Checked during navigation (or on demand via /api/diagnostics?probe=1).")
            last_nav_exc: Exception | None = None
            for attempt in range(1, 3):
                if self._stop_event.is_set():
                    close_browser()
                    return
                try:
                    page.goto("https://web.whatsapp.com", wait_until="commit", timeout=30000)
                    last_nav_exc = None
                    break
                except Exception as nav_exc:
                    last_nav_exc = nav_exc
                    if attempt < 2:
                        backoff = 2 * attempt
                        self._add_event("warning", f"Navigation attempt {attempt} failed; retrying in {backoff}s...")
                        time.sleep(backoff)
            if last_nav_exc is not None:
                close_browser()
                err_msg = redact_secrets(f"Failed to load web.whatsapp.com: {last_nav_exc}")
                cat, a_state = _classify_nav_error(err_msg)
                self._set_stage("G_external_network", "failed", "network_unavailable" if a_state == "network_error" else "navigation_failed", True, err_msg)
                self._set_stage("H_whatsapp_navigation", "failed", cat, True, err_msg)
                self._set_state(
                    connection_status="error",
                    auth_state=a_state,
                    session_status="error",
                    reconnection_status="failed",
                    browser_launch_state="failed",
                    last_error=err_msg,
                    last_error_category=cat,
                    last_error_retryable=True,
                )
                self._add_event("error", err_msg)
                raise _HandledConnectError(err_msg) from last_nav_exc
            self._set_stage("G_external_network", "ok", "none", False, "Connected to web.whatsapp.com.")
            self._set_stage("H_whatsapp_navigation", "ok", "none", False, "Navigation committed on web.whatsapp.com.")
            self._set_stage("I_whatsapp_app_loaded", "ok", "none", False, "Waiting for WhatsApp Web QR or authenticated UI.")

        def collect_auth_signals() -> dict[str, Any]:
            """Single-roundtrip language-independent structural DOM probe (no text/cookies/QR/secrets)."""
            if page is None or page.is_closed():
                return {"browser_closed": True}
            try:
                raw = page.evaluate(
                    """() => {
                        const isVis = (el) => {
                            if (!el) return false;
                            const r = el.getBoundingClientRect();
                            return r.width > 0 && r.height > 0;
                        };
                        const anyVis = (sels) => sels.some((s) => {
                            const list = document.querySelectorAll(s);
                            for (const el of list) { if (isVis(el)) return true; }
                            return false;
                        });
                        const allCanvases = Array.from(document.querySelectorAll('canvas'));
                        const qrCanvas = Array.from(document.querySelectorAll('div[data-ref] canvas, canvas[aria-label*="QR" i], canvas[aria-label*="Scan" i], canvas')).some((c) => {
                            const r = c.getBoundingClientRect();
                            return r.width >= 140 && r.height >= 140 && isVis(c);
                        });
                        const hasDataRef = document.querySelectorAll('div[data-ref]').length > 0;
                        const hasQrReload = !qrCanvas && anyVis([
                            '[data-testid="refresh-large"]',
                            'button[data-testid="refresh"]',
                            'div[data-ref] button[aria-label*="reload" i]',
                            'div[data-ref] button[aria-label*="refresh" i]',
                        ]);
                        const hasPaneSide = anyVis([
                            '#pane-side',
                            '#side',
                            '[data-testid="pane-side"]',
                            'div[aria-label*="chat list" i]',
                            'div[role="region"][aria-label*="chat" i]',
                        ]);
                        const hasSearchInput = anyVis([
                            '[data-testid="chat-list-search"]',
                            '#side div[contenteditable="true"]',
                            '#side input[type="text"]',
                            'div[contenteditable="true"][data-tab="3"]',
                            'div[role="textbox"][data-tab="3"]',
                            'input[aria-label*="search" i]',
                            'div[role="textbox"][aria-label*="search" i]',
                        ]);
                        const hasChatListContainer = anyVis([
                            '[data-testid="chat-list"]',
                            '#pane-side [role="grid"]',
                            '#pane-side [role="list"]',
                            'div[role="grid"][aria-label*="chat" i]',
                            '[data-testid="pane-side"] [role="grid"]',
                            '[data-testid="pane-side"] [role="list"]',
                        ]);
                        const leftHalfCount = (sel) => {
                            let n = 0;
                            for (const el of document.querySelectorAll(sel)) {
                                const r = el.getBoundingClientRect();
                                if (r.width > 0 && r.height > 0 && r.left < window.innerWidth * 0.45) n += 1;
                            }
                            return n;
                        };
                        const chatRowCount = Math.max(
                            document.querySelectorAll('#pane-side [role="listitem"], #pane-side [role="row"], [data-testid="cell-frame-container"]').length,
                            leftHalfCount('[role="listitem"], [role="row"]')
                        );
                        const headerActionCount = Math.max(
                            document.querySelectorAll('#side header button, #side header [role="button"], header [data-testid="chatlist-header"] button').length,
                            leftHalfCount('header button, header [role="button"]')
                        );
                        const hasComposer = anyVis(['footer div[contenteditable="true"]', '[data-testid="conversation-compose-box-input"]', 'footer [role="textbox"]']);
                        const hasNavSidebar = anyVis(['header nav', 'div[role="navigation"]', '[data-testid="navbar"]', 'span[data-icon="chats-filled"]', 'span[data-icon="chat"]', 'span[data-icon="new-chat-outline"]', 'button[aria-label*="Chats" i]', 'button[aria-label*="New chat" i]']);
                        const hasFullStartupLoader = anyVis(['[data-testid="startup"]']);
                        const hasProgressBar = anyVis(['progress', '[role="progressbar"]']);

                        const bodyText = (document.body && document.body.innerText) || '';
                        const hasSearchHint = bodyText.includes('Search or start a new chat');
                        const hasSyncHint = (
                            bodyText.includes('Loading your chats') ||
                            bodyText.includes('Organizing messages') ||
                            bodyText.includes('Downloading messages') ||
                            bodyText.includes('Logging in')
                        );
                        const hasLoggedOutSignal = anyVis([
                            '[data-testid="confirm-popup"]',
                            'div[data-animate-modal-popup="true"] button',
                        ]) && /logged out|phone not connected|unlink/i.test(bodyText);
                        const hasUnsupportedBrowser = (
                            /whatsapp works with google chrome/i.test(bodyText) ||
                            /update google chrome/i.test(bodyText) ||
                            /browser is not supported/i.test(bodyText) ||
                            /to use whatsapp,\\s*update chrome/i.test(bodyText)
                        );
                        const netErr = (
                            /ERR_INTERNET_DISCONNECTED|ERR_NAME_NOT_RESOLVED|ERR_CONNECTION_REFUSED|ERR_NETWORK_CHANGED/i.test(bodyText) ||
                            (location && /^chrome-error:/.test(location.href || ''))
                        );

                        return {
                            browser_closed: false,
                            network_error: Boolean(netErr),
                            has_qr_canvas: Boolean(qrCanvas),
                            has_data_ref: Boolean(hasDataRef),
                            canvas_count: Math.min(allCanvases.length, 20),
                            has_qr_reload: Boolean(hasQrReload),
                            has_pane_side: Boolean(hasPaneSide),
                            has_search_input: Boolean(hasSearchInput),
                            has_chat_list_container: Boolean(hasChatListContainer),
                            chat_row_count: Math.min(chatRowCount, 500),
                            header_action_count: Math.min(headerActionCount, 50),
                            has_composer: Boolean(hasComposer),
                            has_nav_sidebar: Boolean(hasNavSidebar),
                            has_full_startup_loader: Boolean(hasFullStartupLoader),
                            has_progress_bar: Boolean(hasProgressBar),
                            has_search_text_hint: Boolean(hasSearchHint),
                            has_sync_text_hint: Boolean(hasSyncHint),
                            has_logged_out_signal: Boolean(hasLoggedOutSignal),
                            has_unsupported_browser: Boolean(hasUnsupportedBrowser),
                        };
                    }"""
                )
                return dict(raw) if isinstance(raw, dict) else {}
            except Exception:
                return {}

        def is_authenticated() -> bool:
            """Fast multi-signal structural check for live authenticated WhatsApp Web session."""
            sigs = collect_auth_signals()
            return classify_auth_signals(sigs, qr_ever_shown=qr_ever_shown, prev_auth_state=str(self._state.get("auth_state") or "disconnected")) == "connected"

        def is_syncing_post_scan() -> bool:
            """Fast check for genuine WhatsApp Web post-scan syncing screen."""
            sigs = collect_auth_signals()
            st = classify_auth_signals(sigs, qr_ever_shown=qr_ever_shown, prev_auth_state=str(self._state.get("auth_state") or "disconnected"))
            return st in ("syncing", "qr_scanned", "authenticating")

        def save_diag_screenshot(name: str = "last_doc_error.png") -> str | None:
            if page is None or page.is_closed():
                return None
            try:
                out_dir = self.session_dir.parent / "logs"
                out_dir.mkdir(parents=True, exist_ok=True)
                out = out_dir / name
                page.screenshot(path=str(out), timeout=5000)
                return str(out)
            except Exception:
                return None

        def dismiss_harmless_popups() -> str | None:
            """Auto-dismiss ONLY harmless informational or multi-window 'Use here' prompts.

            NEVER clicks Logout, Unlink, Delete, Block, Report, or security dialogs.
            """
            if page is None or page.is_closed():
                return None
            try:
                action = page.evaluate(
                    """() => {
                        const modals = Array.from(document.querySelectorAll('div[role="dialog"], div[data-animate-modal-popup="true"]'));
                        const danger = /log ?out|unlink|delete|remove|block|report|reset|erase/i;
                        const safeExact = ['use here', 'got it', 'continue', 'not now', 'ok'];
                        for (const m of modals) {
                            const txt = (m.innerText || '');
                            if (!txt || danger.test(txt)) continue;
                            const isKnownSafe = /open in another window|what's new|whats new|introducing|update available|stay connected/i.test(txt);
                            const btns = Array.from(m.querySelectorAll('button, [role="button"]'));
                            for (const b of btns) {
                                const r = b.getBoundingClientRect();
                                if (r.width <= 0 || r.height <= 0) continue;
                                const label = (b.innerText || b.getAttribute('aria-label') || '').trim().toLowerCase();
                                if (label === 'use here' || (isKnownSafe && safeExact.includes(label))) {
                                    b.click();
                                    return label;
                                }
                            }
                        }
                        return null;
                    }"""
                )
                return str(action) if action else None
            except Exception:
                return None

        def inspect_page() -> None:
            nonlocal page, auth_sync_started_at, auth_sync_warned, loading_started_at, loading_warned, qr_ever_shown, missed_auth_checks, auth_confirm_streak, tried_unsupported_recovery
            if page is None or page.is_closed():
                auth_confirm_streak = 0
                with self._lock:
                    was_active = self._state["connection_status"] not in ("disconnected", "error")
                if was_active:
                    self._set_state(
                        connection_status="error",
                        auth_state="browser_error",
                        session_status="error",
                        reconnection_status="failed",
                        browser_launch_state="crashed",
                        last_error="WhatsApp Web browser window closed unexpectedly.",
                        last_error_category="browser_closed",
                        last_error_retryable=True,
                        qr_data_url=None,
                        pairing_code=None,
                        auth_signals={"browser_closed": True},
                    )
                    self._add_event("error", "Browser window closed unexpectedly.")
                return
            try:
                dismissed = dismiss_harmless_popups()
                if dismissed:
                    self._add_event("info", f"Auto-closed WhatsApp Web informational prompt ('{dismissed}').")
                sigs = collect_auth_signals()
                with self._lock:
                    prev_auth = str(self._state.get("auth_state") or "disconnected")
                    cur_status = str(self._state.get("connection_status") or "disconnected")
                    b_chan = self._state.get("browser_channel") or "chromium"
                    b_ver = self._state.get("browser_version") or "unknown"
                detected_auth = classify_auth_signals(sigs, qr_ever_shown=qr_ever_shown, prev_auth_state=prev_auth)

                # -1. Unsupported-browser gate ('WhatsApp works with Google Chrome 100+')
                if sigs.get("has_unsupported_browser"):
                    auth_confirm_streak = 0
                    if not tried_unsupported_recovery:
                        tried_unsupported_recovery = True
                        self._add_event(
                            "warning",
                            f"WhatsApp Web showed 'Update Google Chrome / unsupported browser' ({b_chan}, {b_ver}). "
                            "Clearing stale service-worker/cache once and reloading (cookies preserved)...",
                        )
                        try:
                            page.evaluate(
                                """async () => {
                                    if (navigator.serviceWorker && navigator.serviceWorker.getRegistrations) {
                                        const regs = await navigator.serviceWorker.getRegistrations();
                                        for (const r of regs) { try { await r.unregister(); } catch (e) {} }
                                    }
                                    if (window.caches && caches.keys) {
                                        const keys = await caches.keys();
                                        for (const k of keys) { try { await caches.delete(k); } catch (e) {} }
                                    }
                                }"""
                            )
                        except Exception:
                            pass
                        try:
                            page.reload(wait_until="commit", timeout=30000)
                        except Exception:
                            pass
                        return
                    err_msg = (
                        f"WhatsApp Web blocked this browser as unsupported ('WhatsApp works with Google Chrome 100+'). "
                        f"Running {b_chan} ({b_ver}). Redeploy the latest Render Docker image with official Google Chrome Stable "
                        f"(or update Chrome/Edge on desktop), then click Connect WhatsApp."
                    )
                    self._set_stage("I_whatsapp_app_loaded", "failed", "unsupported_browser", False, err_msg)
                    self._set_state(
                        connection_status="error",
                        auth_state="browser_error",
                        session_status="error",
                        reconnection_status="failed",
                        qr_data_url=None,
                        auth_signals=sigs,
                        last_error=err_msg,
                        last_error_category="unsupported_browser",
                        last_error_retryable=True,
                    )
                    self._add_event("error", err_msg)
                    return

                # 0. Network error page detected (never deletes valid session!)
                if detected_auth == "network_error":
                    auth_confirm_streak = 0
                    self._set_state(
                        connection_status="error",
                        auth_state="network_error",
                        session_status="error",
                        reconnection_status="attempting",
                        auth_signals=sigs,
                        last_error="Network error while loading web.whatsapp.com. Valid session preserved.",
                        last_error_category="network_unavailable",
                        last_error_retryable=True,
                    )
                    self._set_stage("G_external_network", "failed", "network_unavailable", True, "Browser reported network error loading web.whatsapp.com.")
                    return

                # 1. Strict multi-signal live authentication check WITH stability confirmation
                # V34: Require 2 consecutive positive observations before promoting to 'connected'.
                if detected_auth == "connected":
                    missed_auth_checks = 0
                    auth_confirm_streak += 1
                    with self._lock:
                        was_connected = self._state["connection_status"] == "connected" and self._state.get("auth_state") == "connected"
                        connected_at = self._state["connected_at"] or _utc_now()
                    if not was_connected and auth_confirm_streak < 2:
                        self._set_state(
                            connection_status="authenticating",
                            auth_state="syncing",
                            session_status="pending_qr",
                            reconnection_status="attempting",
                            qr_data_url=None,
                            auth_signals=sigs,
                            last_error=None,
                        )
                        self._add_event("info", "Strong authenticated landmarks detected (1/2) — confirming stability before reporting connected...")
                        return
                    auth_sync_started_at = None
                    auth_sync_warned = False
                    self._set_state(
                        connection_status="connected",
                        auth_state="connected",
                        session_status="active",
                        reconnection_status="connected",
                        browser_launch_state="launched",
                        qr_data_url=None,
                        qr_updated_at=None,
                        pairing_code=None,
                        connected_at=connected_at,
                        auth_signals=sigs,
                        last_error=None,
                        last_error_category="none",
                        last_error_retryable=False,
                    )
                    if not was_connected:
                        self._add_event("success", "Real WhatsApp Web session authenticated and connected (stability verified).")
                    self._set_stage("J_whatsapp_auth_or_qr", "ok", "none", False, "Authenticated WhatsApp Web chat session verified.")
                    return

                # Reset confirmation streak on any non-connected observation
                auth_confirm_streak = 0

                # 2. Check logged-out indicator (takes priority over weak chat-nav DOM; do not wipe profile)
                if detected_auth == "logged_out":
                    self._set_state(
                        connection_status="session_expired",
                        auth_state="logged_out",
                        session_status="logged_out",
                        reconnection_status="idle",
                        qr_data_url=None,
                        auth_signals=sigs,
                    )
                    self._add_event("warning", "WhatsApp Web reported session logged out. Scan a fresh QR code to re-link.")
                    return

                # 3. Capture real QR canvas PNG FIRST (never fake; instant zero-compositor toDataURL fast path!)
                data_url: str | None = None
                qr_capture_err: str | None = None
                try:
                    fast_url = page.evaluate(
                        """() => {
                            const sels = [
                                'div[data-ref] canvas',
                                'canvas[aria-label*="Scan" i]',
                                'canvas[aria-label*="QR" i]',
                                'canvas',
                            ];
                            for (const sel of sels) {
                                const list = Array.from(document.querySelectorAll(sel));
                                for (const c of list) {
                                    const r = c.getBoundingClientRect();
                                    if (r.width >= 140 && r.height >= 140 && c.width >= 140 && c.height >= 140) {
                                        try {
                                            // Verify canvas actually has drawn QR modules (dark + light pixels),
                                            // never returning a blank white/transparent canvas before QR renders.
                                            const ctx = c.getContext && c.getContext('2d', { willReadFrequently: true });
                                            if (ctx) {
                                                const w = c.width, h = c.height;
                                                let hasDark = false, hasLight = false;
                                                const stepX = Math.max(1, Math.floor(w / 10));
                                                const stepY = Math.max(1, Math.floor(h / 10));
                                                for (let y = stepY; y < h - stepY; y += stepY) {
                                                    for (let x = stepX; x < w - stepX; x += stepX) {
                                                        const p = ctx.getImageData(x, y, 1, 1).data;
                                                        if (p[3] > 200) {
                                                            const lum = (p[0] + p[1] + p[2]) / 3;
                                                            if (lum < 80) hasDark = true;
                                                            if (lum > 180) hasLight = true;
                                                        }
                                                        if (hasDark && hasLight) break;
                                                    }
                                                    if (hasDark && hasLight) break;
                                                }
                                                if (!hasDark || !hasLight) continue;
                                            }
                                            const url = c.toDataURL('image/png');
                                            if (url && url.startsWith('data:image/png;base64,') && url.length > 700) {
                                                return url;
                                            }
                                        } catch (e) {
                                            // Fall back to Playwright element screenshot if canvas is tainted
                                        }
                                    }
                                }
                            }
                            return null;
                        }"""
                    )
                    if isinstance(fast_url, str) and fast_url.startswith("data:image/png;base64,") and len(fast_url) > 700:
                        data_url = fast_url
                except Exception as eval_exc:
                    qr_capture_err = redact_secrets(str(eval_exc))[:160]

                if not data_url:
                    qr_selectors = [
                        "div[data-ref] canvas",
                        'canvas[aria-label*="Scan" i]',
                        'canvas[aria-label*="QR" i]',
                        "canvas",
                    ]
                    for sel in qr_selectors:
                        try:
                            loc = page.locator(sel)
                            if loc.count() > 0:
                                el = loc.first
                                box = el.bounding_box()
                                if box and box["width"] >= 140 and box["height"] >= 140 and el.is_visible(timeout=500):
                                    qr_bytes = el.screenshot(type="png", timeout=10000)
                                    if qr_bytes and len(qr_bytes) > 500:
                                        data_url = "data:image/png;base64," + base64.b64encode(qr_bytes).decode("ascii")
                                        break
                        except Exception as shot_exc:
                            qr_capture_err = redact_secrets(str(shot_exc))[:160]
                            continue

                if data_url:
                    qr_ever_shown = True
                    loading_started_at = None
                    loading_warned = False
                    auth_sync_started_at = None
                    auth_sync_warned = False
                    sigs["has_qr_canvas"] = True
                    sigs["canvas_count"] = max(1, int(sigs.get("canvas_count") or 0))
                    with self._lock:
                        changed = self._state["qr_data_url"] != data_url or self._state["connection_status"] != "qr_ready"
                    if changed:
                        self._set_state(
                            connection_status="qr_ready",
                            auth_state="qr_required",
                            session_status="pending_qr",
                            reconnection_status="idle",
                            auth_elapsed_seconds=0,
                            qr_data_url=data_url,
                            qr_updated_at=_utc_now(),
                            connected_at=None,
                            auth_signals=sigs,
                            last_error=None,
                            last_error_category="none",
                        )
                        self._add_event(
                            "info",
                            "Live QR code captured from web.whatsapp.com. Scan with WhatsApp -> Linked Devices.",
                        )
                        self._set_stage("J_whatsapp_auth_or_qr", "ok", "none", False, "Genuine WhatsApp Web QR code detected.")
                    return

                if sigs.get("has_qr_canvas") and qr_capture_err:
                    sigs["qr_capture_error"] = qr_capture_err
                    self._add_event("warning", f"QR canvas detected but capture failed: {qr_capture_err}")

                # 4. Check if QR expired / reload prompt visible (ONLY when no live QR canvas was captured)
                reload_btn = page.locator(
                    '[data-testid="refresh-large"], button[data-testid="refresh"], button:has-text("Reload QR"), span:has-text("Click to reload QR")'
                )
                if detected_auth == "qr_expired" or reload_btn.count() > 0:
                    try:
                        if reload_btn.count() > 0 and reload_btn.first.is_visible(timeout=300):
                            self._set_state(
                                connection_status="session_expired",
                                auth_state="qr_expired",
                                session_status="expired",
                                reconnection_status="idle",
                                qr_data_url=None,
                                auth_signals=sigs,
                            )
                            self._add_event("warning", "QR code expired on WhatsApp Web. Requesting a fresh QR code...")
                            try:
                                reload_btn.first.click(timeout=2000)
                            except Exception:
                                pass
                            return
                    except Exception:
                        pass

                # 5. Post-scan transition: QR disappeared -> qr_scanned / authenticating / syncing
                # V33: NEVER report 'connected' just because QR disappeared, and NEVER reload during valid auth!
                if detected_auth in ("qr_scanned", "authenticating", "syncing"):
                    now_m = time.monotonic()
                    if auth_sync_started_at is None:
                        auth_sync_started_at = now_m
                        auth_sync_warned = False
                    elapsed_s = int(now_m - auth_sync_started_at)
                    # If qr_scanned persists beyond 1 tick, escalate state label to authenticating unless syncing
                    effective_auth = detected_auth
                    if detected_auth == "qr_scanned" and prev_auth == "qr_scanned":
                        effective_auth = "authenticating"

                    # Bounded timeout escape hatch: never trap UI in 'authenticating' forever!
                    stuck_limit = 180 if sigs.get("has_full_startup_loader") else 120
                    if elapsed_s >= stuck_limit:
                        sig_summary = (
                            f"nav={bool(sigs.get('has_pane_side') or sigs.get('has_nav_sidebar'))}, "
                            f"search={bool(sigs.get('has_search_input'))}, "
                            f"rows={int(sigs.get('chat_row_count') or 0)}, "
                            f"startup={bool(sigs.get('has_full_startup_loader'))}, "
                            f"progress={bool(sigs.get('has_progress_bar'))}"
                        )
                        err_msg = (
                            f"WhatsApp Web stayed in '{effective_auth}' for {elapsed_s}s without completing chat login "
                            f"({sig_summary}). Open Live Preview to see the exact browser screen, or click Auto-Solve / Heal "
                            f"(session profile preserved)."
                        )
                        self._set_state(
                            connection_status="error",
                            auth_state="unknown",
                            session_status="pending_qr",
                            reconnection_status="failed",
                            auth_elapsed_seconds=elapsed_s,
                            auth_signals=sigs,
                            last_error=err_msg,
                            last_error_category="auth_stuck_timeout",
                            last_error_retryable=True,
                        )
                        self._add_event("error", err_msg)
                        auth_sync_started_at = None
                        auth_sync_warned = False
                        return

                    with self._lock:
                        was_auth = self._state["auth_state"] == effective_auth
                    self._set_state(
                        connection_status="authenticating",
                        auth_state=effective_auth,
                        session_status="pending_qr",
                        reconnection_status="attempting",
                        qr_data_url=None,
                        auth_elapsed_seconds=elapsed_s,
                        auth_signals=sigs,
                        last_error=None,
                    )
                    if not was_auth:
                        msg_map = {
                            "qr_scanned": "QR code disappeared after scan — waiting for browser authentication confirmation...",
                            "authenticating": "WhatsApp Web is authenticating this browser session (no forced reload)...",
                            "syncing": "Browser authenticated! WhatsApp Web is syncing chats (waiting for chat list readiness)...",
                        }
                        self._add_event("info", msg_map.get(effective_auth, "Authenticating WhatsApp Web session..."))
                    elif elapsed_s >= 60 and not auth_sync_warned:
                        auth_sync_warned = True
                        self._add_event(
                            "warning",
                            f"Authentication/sync has taken {elapsed_s}s "
                            f"(nav={bool(sigs.get('has_pane_side') or sigs.get('has_nav_sidebar'))}, "
                            f"search={bool(sigs.get('has_search_input'))}, "
                            f"rows={int(sigs.get('chat_row_count') or 0)}, "
                            f"startup={bool(sigs.get('has_full_startup_loader'))}, "
                            f"progress={bool(sigs.get('has_progress_bar'))}). "
                            f"Click Live Preview to inspect or Auto-Solve / Heal to reload safely.",
                        )
                    return
                auth_sync_started_at = None
                auth_sync_warned = False

                # 6. If previously connected and markers vanished for 2 consecutive polls, mark reconnecting (preserve session!)
                if cur_status == "connected":
                    missed_auth_checks += 1
                    if missed_auth_checks >= 2:
                        self._set_state(
                            connection_status="reconnecting",
                            auth_state="authenticating",
                            session_status="pending_qr",
                            reconnection_status="attempting",
                            auth_signals=sigs,
                        )
                        self._add_event("warning", "WhatsApp Web session temporarily lost authenticated markers; re-verifying without deleting session...")
                else:
                    # Track pre-QR loading timeout so loading_whatsapp can never hang silently forever
                    now_m = time.monotonic()
                    if loading_started_at is None:
                        loading_started_at = now_m
                        loading_warned = False
                    load_elapsed = int(now_m - loading_started_at)
                    with self._lock:
                        self._state["auth_signals"] = sigs
                        self._state["auth_elapsed_seconds"] = load_elapsed
                    if load_elapsed >= 60 and not loading_warned:
                        loading_warned = True
                        self._add_event(
                            "warning",
                            f"Still waiting for WhatsApp Web QR after {load_elapsed}s "
                            f"(canvases={int(sigs.get('canvas_count') or 0)}, data_ref={bool(sigs.get('has_data_ref'))}, "
                            f"startup={bool(sigs.get('has_full_startup_loader'))}, progress={bool(sigs.get('has_progress_bar'))}). "
                            f"Click Preview Live WhatsApp to inspect.",
                        )
                    if load_elapsed >= 120 and cur_status in ("loading_whatsapp", "browser_ready", "starting"):
                        err_msg = (
                            f"WhatsApp Web did not render a QR code within {load_elapsed}s "
                            f"(canvases={int(sigs.get('canvas_count') or 0)}, data_ref={bool(sigs.get('has_data_ref'))}). "
                            f"Open Preview Live WhatsApp to see what Chromium shows, then click Auto-Solve / Heal or Connect WhatsApp."
                        )
                        self._set_state(
                            connection_status="error",
                            auth_state="unknown",
                            session_status="error",
                            reconnection_status="failed",
                            auth_elapsed_seconds=load_elapsed,
                            auth_signals=sigs,
                            last_error=err_msg,
                            last_error_category="qr_load_timeout",
                            last_error_retryable=True,
                        )
                        self._add_event("error", err_msg)
                        loading_started_at = None
                        loading_warned = False

            except Exception as exc:
                self._set_state(
                    connection_status="error",
                    auth_state="browser_error",
                    session_status="error",
                    reconnection_status="failed",
                    last_error=redact_secrets(f"Session monitor error: {exc}"),
                    last_error_category="session_error",
                    last_error_retryable=True,
                )

        def do_pairing_code(phone_digits: str) -> dict[str, Any]:
            nonlocal page
            if page is None or page.is_closed():
                return {"ok": False, "error": "browser_closed", "message": "Browser session is closed.", "pairing_code": ""}
            if is_authenticated():
                return {"ok": False, "error": "already_connected", "message": "WhatsApp is already connected.", "pairing_code": ""}

            try:
                # 1. Click "Link with phone number" button
                link_selectors = [
                    'span:has-text("Link with phone number")',
                    'button:has-text("Link with phone number")',
                    'div[role="button"]:has-text("Link with phone number")',
                    'span:has-text("Log in with phone number")',
                    'button:has-text("Log in with phone number")',
                ]
                clicked_link = False
                for sel in link_selectors:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        try:
                            if loc.first.is_visible(timeout=1500):
                                loc.first.click(timeout=3000)
                                clicked_link = True
                                break
                        except Exception:
                            continue

                # Check if phone input is already visible (user clicked it earlier)
                phone_input_sel = 'input[aria-label*="phone" i], input[type="tel"], input[aria-label*="Type your phone" i]'
                if not clicked_link and page.locator(phone_input_sel).count() == 0:
                    return {
                        "ok": False,
                        "error": "pairing_option_not_found",
                        "message": "WhatsApp Web did not show 'Link with phone number'. Ensure the login/QR screen is visible or use QR login.",
                        "pairing_code": "",
                    }

                time.sleep(0.8)
                # 2. Fill phone number
                inp = page.locator(phone_input_sel).first
                if not inp.is_visible(timeout=5000):
                    return {
                        "ok": False,
                        "error": "phone_input_not_found",
                        "message": "Could not locate phone number input on WhatsApp Web pairing screen.",
                        "pairing_code": "",
                    }
                inp.click()
                # Clear existing country code/value and type full +digits
                page.keyboard.press("Control+A")
                page.keyboard.press("Backspace")
                inp.fill(f"+{phone_digits}")
                time.sleep(0.4)

                # 3. Click Next button
                next_selectors = [
                    'button:has-text("Next")',
                    'div[role="button"]:has-text("Next")',
                ]
                next_clicked = False
                for sel in next_selectors:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        try:
                            if loc.first.is_visible(timeout=2000):
                                loc.first.click(timeout=3000)
                                next_clicked = True
                                break
                        except Exception:
                            continue
                if not next_clicked:
                    page.keyboard.press("Enter")

                # 4. Wait for real 8-character pairing code from DOM
                deadline = time.monotonic() + PAIRING_TIMEOUT_SECONDS
                code_found = ""
                while time.monotonic() < deadline:
                    if is_authenticated():
                        return {"ok": False, "error": "already_connected", "message": "WhatsApp authenticated.", "pairing_code": ""}
                    try:
                        # Preferred: explicit data-link-code attribute if WhatsApp exposes it
                        el = page.locator("[data-link-code]")
                        if el.count() > 0:
                            attr = (el.first.get_attribute("data-link-code") or "").strip()
                            if attr:
                                cleaned = attr.replace(",", "").replace(" ", "").upper()
                                if len(cleaned) == 8:
                                    code_found = f"{cleaned[:4]}-{cleaned[4:]}"
                                    break
                        # Fallback: structured container text matching 8-char code format
                        body_text = page.locator('div[aria-label*="Enter code" i], div[data-testid="link-device-phone-number-code-screen"]').first.inner_text(timeout=1000)
                        m = _PAIRING_CODE_RE.search(body_text or "")
                        if m:
                            raw_code = re.sub(r"[-\s]", "", m.group(1)).upper()
                            if len(raw_code) == 8:
                                code_found = f"{raw_code[:4]}-{raw_code[4:]}"
                                break
                    except Exception:
                        pass
                    time.sleep(0.8)

                if not code_found:
                    return {
                        "ok": False,
                        "error": "pairing_code_timeout",
                        "message": "WhatsApp Web did not return a pairing code in time. Verify your phone number includes country code or use QR scan.",
                        "pairing_code": "",
                    }

                self._set_state(
                    connection_status="pairing_ready",
                    session_status="pending_pairing",
                    pairing_code=code_found,
                    pairing_phone=f"+{phone_digits}",
                    last_error=None,
                )
                self._add_event("info", f"Real pairing code received for +{phone_digits}. Enter it on your phone.")
                return {
                    "ok": True,
                    "pairing_code": code_found,
                    "phone": f"+{phone_digits}",
                    "message": "Enter this real pairing code in WhatsApp -> Linked Devices -> Link with phone number instead.",
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "error": "pairing_failed",
                    "message": f"Pairing flow failed: {exc}",
                    "pairing_code": "",
                }

        def count_outgoing_bubbles() -> int:
            if page is None or page.is_closed():
                return 0
            try:
                return page.locator("div.message-out, [data-testid='msg-container']").count()
            except Exception:
                return 0

        def open_chat(recipient: str, text: str = "", timeout_ms: int = 35000) -> tuple[bool, str | None, str | None]:
            """Navigate to recipient chat via send URL and wait for composer or invalid alert."""
            assert page is not None
            qs = f"phone={recipient}"
            if text:
                qs += f"&text={urllib.parse.quote(text, safe='')}"
            url = f"https://web.whatsapp.com/send?{qs}"
            page.goto(url, wait_until="domcontentloaded", timeout=timeout_ms)
            deadline = time.monotonic() + (timeout_ms / 1000.0)
            invalid_selectors = [
                'div:has-text("Phone number shared via url is invalid")',
                'div:has-text("isn\'t on WhatsApp")',
            ]
            composer_selectors = [
                'div[contenteditable="true"][data-tab="10"]',
                'footer div[contenteditable="true"]',
            ]
            while time.monotonic() < deadline:
                for inv in invalid_selectors:
                    try:
                        loc = page.locator(inv)
                        if loc.count() > 0 and loc.first.is_visible(timeout=200):
                            try:
                                page.locator('button:has-text("OK")').first.click(timeout=1500)
                            except Exception:
                                pass
                            return False, "invalid_recipient", f"Phone number +{recipient} is invalid or not registered on WhatsApp."
                    except Exception:
                        continue
                for sel in composer_selectors:
                    try:
                        comp = page.locator(sel)
                        if comp.count() > 0 and comp.first.is_visible(timeout=300):
                            return True, None, None
                    except Exception:
                        continue
                time.sleep(0.5)
            return False, "chat_load_timeout", "Timed out waiting for WhatsApp Web chat composer."

        def do_send_message(recipient: str, body: str) -> dict[str, Any]:
            if page is None or page.is_closed():
                return {"ok": False, "status": "failed", "error_code": "browser_closed", "error": "WhatsApp Web browser window is closed."}
            timeout_ms = int(float(self._setting("wa_send_timeout_seconds", "35") or 35) * 1000)
            try:
                ok_chat, err_code, err_msg = open_chat(recipient, text=body, timeout_ms=timeout_ms)
                if not ok_chat:
                    return {"ok": False, "status": "failed", "error_code": err_code or "chat_load_failed", "error": err_msg or "Failed to open chat."}

                before_cnt = count_outgoing_bubbles()
                send_btn_selectors = [
                    'button[aria-label="Send"]',
                    '[data-testid="compose-btn-send"]',
                    'span[data-icon="send"]',
                ]
                clicked_send = False
                for sel in send_btn_selectors:
                    try:
                        btn = page.locator(sel)
                        if btn.count() > 0 and btn.first.is_visible(timeout=1500):
                            btn.first.click(timeout=4000)
                            clicked_send = True
                            break
                    except Exception:
                        continue
                if not clicked_send:
                    comp = page.locator('div[contenteditable="true"][data-tab="10"], footer div[contenteditable="true"]').first
                    comp.focus()
                    page.keyboard.press("Enter")

                # Wait for outgoing bubble delta
                confirm_deadline = time.monotonic() + 12.0
                while time.monotonic() < confirm_deadline:
                    if count_outgoing_bubbles() > before_cnt:
                        sent_at = _utc_now()
                        self._add_event("success", f"Message sent and confirmed in chat to +{recipient}.")
                        return {"ok": True, "status": "sent", "sent_at": sent_at}
                    time.sleep(0.5)

                self._add_event("warning", f"Message submitted to +{recipient} but outgoing bubble was not confirmed.")
                return {
                    "ok": False,
                    "uncertain": True,
                    "status": "sent_unconfirmed",
                    "error_code": "sent_unconfirmed",
                    "error": "Message submitted to WhatsApp Web, but outgoing chat bubble was not confirmed.",
                }
            except Exception as exc:
                return {"ok": False, "status": "failed", "error_code": "send_exception", "error": f"WhatsApp Web send error: {exc}"}

        def detect_preview_overlay() -> str | None:
            """Detect WhatsApp Web 2026 media/document preview overlay (returns matched selector or None).

            IMPORTANT: Modern WhatsApp Web renders the image/document preview editor directly
            inside the right chat pane (NOT inside div[role="dialog"]) and uses icons like
            wds-ic-send-filled / send-filled and editor toolbar controls (Crop, Rotate, HD, Draw, Close).
            """
            if page is None or page.is_closed():
                return None
            # Strongest selectors first: caption input, media viewer, editor toolbar, Send icon
            selectors = [
                'div[aria-label*="Add a caption" i]',
                'div[role="textbox"][aria-label*="caption" i]',
                'div[aria-label*="Type a message" i][contenteditable="true"]',
                '[data-testid="media-caption-input-container"]',
                'div[data-animate-media-viewer="true"]',
                'span[data-icon="wds-ic-send-filled"]',
                'span[data-icon="send-filled"]',
                'span[data-icon="wds-ic-send"]',
                'button[aria-label="Send"] span[data-icon="send"]',
                'div[role="button"][aria-label="Send"]',
                'button[aria-label="Send"]',
                'div[aria-label="Send"]',
                # Image/video editor toolbar markers (always present in 2026 WhatsApp Web preview)
                'button[aria-label*="Crop" i]',
                'div[role="button"][aria-label*="Crop" i]',
                'button[aria-label*="Rotate" i]',
                'div[role="button"][aria-label*="Rotate" i]',
                'button[aria-label*="HD" i]',
                'span[data-icon="hd"]',
                'span[data-icon="media-editor-crop"]',
            ]
            for sel in selectors:
                try:
                    loc = page.locator(sel)
                    cnt = loc.count()
                    for i in range(min(cnt, 4)):
                        el = loc.nth(i)
                        if el.is_visible(timeout=200):
                            if sel in ('div[aria-label*="Type a message" i][contenteditable="true"]',):
                                # Only count if a real preview Send button or editor toolbar is visible
                                continue
                            return sel
                except Exception:
                    continue

            # JS DOM fallback: check for large right-pane green circular Send button or media editor toolbar
            try:
                js_hit = page.evaluate(
                    """() => {
                        const btns = Array.from(document.querySelectorAll('button, [role="button"], span[data-icon*="send" i]'));
                        for (const el of btns) {
                            const r = el.getBoundingClientRect();
                            if (r.width === 0 || r.height === 0) continue;
                            const label = (el.getAttribute('aria-label') || el.getAttribute('title') || el.getAttribute('data-icon') || '').toLowerCase();
                            const bg = window.getComputedStyle(el).backgroundColor || '';
                            const isGreen = bg.includes('0, 168, 132') || bg.includes('29, 170, 97') || bg.includes('37, 211, 102') || bg.includes('0, 128, 105') || bg.includes('33, 192, 99');
                            if (r.left > window.innerWidth * 0.6 && r.top > window.innerHeight * 0.6 && (label.includes('send') || (isGreen && r.width >= 36 && r.height >= 36))) {
                                return 'js_right_bottom_send:' + (label || bg);
                            }
                        }
                        return null;
                    }"""
                )
                if js_hit:
                    return str(js_hit)
            except Exception:
                pass
            return None

        def has_active_preview_overlay() -> bool:
            return detect_preview_overlay() is not None

        def select_attachment_file(file_path: str, media_kind: str) -> bool:
            """Attach file using hidden file inputs or expect_file_chooser registered BEFORE click."""
            assert page is not None
            resolved = str(Path(file_path).resolve())
            logging.info(f"[ATTACHMENT] Selecting file path='{resolved}' media_kind='{media_kind}'")

            # 1. Try direct hidden <input type="file"> matching media_kind first (no OS dialog flakiness)
            input_selectors = (
                [
                    'input[type="file"][accept*="image" i]',
                    'input[type="file"][accept*="video" i]',
                ]
                if media_kind == "image"
                else [
                    'input[type="file"][accept="*"]',
                    'input[type="file"]:not([accept*="image" i])',
                ]
            )
            for sel in input_selectors:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        logging.info(f"[ATTACHMENT] Found direct hidden input selector='{sel}' (count={loc.count()})")
                        loc.first.set_input_files(resolved, timeout=5000)
                        logging.info(f"[ATTACHMENT] File uploaded via direct input selector='{sel}'")
                        return True
                except Exception as exc:
                    logging.debug(f"[ATTACHMENT] Direct input '{sel}' failed: {exc}")
                    continue

            # 2. Open Attach menu and register expect_file_chooser BEFORE clicking menu item
            attach_selectors = [
                'button[aria-label="Attach"]',
                'div[title="Attach"]',
                'button[title="Attach"]',
                'span[data-icon="plus"]',
                'span[data-icon="plus-rounded"]',
                'span[data-icon="clip"]',
            ]
            attach_clicked = False
            for sel in attach_selectors:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0 and loc.first.is_visible(timeout=1000):
                        loc.first.click(timeout=3000)
                        attach_clicked = True
                        logging.info(f"[ATTACHMENT] Opened Attach menu using selector='{sel}'")
                        break
                except Exception:
                    continue

            if not attach_clicked:
                logging.warning("[ATTACHMENT] Could not locate or click Attach button.")
                return False
            time.sleep(0.5)

            # Re-check hidden file inputs injected after opening Attach menu
            for sel in input_selectors:
                try:
                    loc = page.locator(sel)
                    if loc.count() > 0:
                        logging.info(f"[ATTACHMENT] Found post-menu hidden input selector='{sel}' (count={loc.count()})")
                        loc.first.set_input_files(resolved, timeout=5000)
                        logging.info(f"[ATTACHMENT] File uploaded via post-menu input selector='{sel}'")
                        return True
                except Exception as exc:
                    logging.debug(f"[ATTACHMENT] Post-menu input '{sel}' failed: {exc}")
                    continue

            # Register file chooser listener BEFORE clicking menu item
            menu_targets = (
                ['li:has-text("Photos")', 'span:has-text("Photos & videos")', '[aria-label*="Photos" i]']
                if media_kind == "image"
                else ['li:has-text("Document")', 'span:has-text("Document")', '[aria-label*="Document" i]']
            )
            for m_sel in menu_targets:
                try:
                    btn = page.locator(m_sel)
                    if btn.count() > 0 and btn.first.is_visible(timeout=1000):
                        logging.info(f"[ATTACHMENT] Registering expect_file_chooser BEFORE clicking '{m_sel}'")
                        with page.expect_file_chooser(timeout=8000) as fc_info:
                            btn.first.click(timeout=3000)
                        fc_info.value.set_files(resolved)
                        logging.info(f"[ATTACHMENT] File uploaded via file_chooser triggered by '{m_sel}'")
                        return True
                except Exception as exc:
                    logging.debug(f"[ATTACHMENT] File chooser '{m_sel}' failed: {exc}")
                    continue

            # Last resort: any file input
            try:
                loc = page.locator('input[type="file"]')
                if loc.count() > 0:
                    logging.info(f"[ATTACHMENT] Fallback: using last input[type='file'] (count={loc.count()})")
                    loc.last.set_input_files(resolved, timeout=5000)
                    return True
            except Exception as exc:
                logging.warning(f"[ATTACHMENT] Last-resort input[type='file'] failed: {exc}")
            return False

        def click_preview_send() -> bool:
            """3-layer Send button click using Playwright bounding_box() + 2026 WhatsApp Web selectors."""
            assert page is not None
            selectors = [
                'div[role="dialog"] button[aria-label="Send"]',
                'div[role="dialog"] [data-testid="send"]',
                'div[data-animate-media-viewer="true"] button[aria-label="Send"]',
                'span[data-icon="wds-ic-send-filled"]',
                'span[data-icon="send-filled"]',
                'span[data-icon="wds-ic-send"]',
                'span[data-icon="send"]',
                '[data-testid="compose-btn-send"]',
                'div[role="button"][aria-label="Send"]',
                'button[aria-label="Send"]',
                'div[aria-label="Send"]',
                'div[role="button"][aria-label*="Send" i]',
                'button[aria-label*="Send" i]',
            ]
            # Layer 1: Coordinate click on bottom-rightmost visible Send button
            candidates = []
            for sel in selectors:
                try:
                    loc = page.locator(sel)
                    for i in range(loc.count()):
                        el = loc.nth(i)
                        if el.is_visible(timeout=250):
                            box = el.bounding_box()
                            if box and box["width"] > 0 and box["height"] > 0 and box["x"] > 380:
                                candidates.append((box["y"], box["x"], sel, el, box))
                except Exception:
                    continue
            if candidates:
                candidates.sort(key=lambda t: (t[0], t[1]), reverse=True)
                _, _, best_sel, best_el, box = candidates[0]
                cx = box["x"] + box["width"] / 2.0
                cy = box["y"] + box["height"] / 2.0
                try:
                    page.mouse.click(cx, cy)
                    logging.info(f"[ATTACHMENT] Layer 1 mouse.click Send at ({cx:.0f},{cy:.0f}) selector='{best_sel}'")
                    return True
                except Exception as exc:
                    logging.debug(f"[ATTACHMENT] Layer 1 click failed: {exc}")
                # Layer 2: Force click
                try:
                    best_el.click(force=True, timeout=3000)
                    logging.info(f"[ATTACHMENT] Layer 2 force click Send selector='{best_sel}'")
                    return True
                except Exception as exc:
                    logging.debug(f"[ATTACHMENT] Layer 2 force click failed: {exc}")

            # Layer 3: Direct DOM click fallback (including bottom-right green circular button)
            try:
                hit = page.evaluate(
                    """() => {
                        const direct = Array.from(document.querySelectorAll(
                            'button[aria-label="Send"], [role="button"][aria-label="Send"], ' +
                            'button[aria-label*="Send" i], [role="button"][aria-label*="Send" i], ' +
                            '[data-testid="send"], span[data-icon="wds-ic-send-filled"], ' +
                            'span[data-icon="send-filled"], span[data-icon="send"]'
                        ));
                        for (const b of direct.reverse()) {
                            const r = b.getBoundingClientRect();
                            if (r.width > 0 && r.height > 0 && r.left > window.innerWidth * 0.4) {
                                const target = b.closest('button, [role="button"]') || b;
                                target.click();
                                return 'direct:' + (b.getAttribute('aria-label') || b.getAttribute('data-icon') || 'send');
                            }
                        }
                        // Fallback: bright green circular button in bottom-right corner
                        const allBtns = Array.from(document.querySelectorAll('button, [role="button"]'));
                        for (const el of allBtns.reverse()) {
                            const r = el.getBoundingClientRect();
                            if (r.width < 36 || r.height < 36) continue;
                            if (r.left < window.innerWidth * 0.7 || r.top < window.innerHeight * 0.7) continue;
                            const bg = window.getComputedStyle(el).backgroundColor || '';
                            if (bg.includes('0, 168, 132') || bg.includes('29, 170, 97') || bg.includes('37, 211, 102') || bg.includes('0, 128, 105') || bg.includes('33, 192, 99')) {
                                el.click();
                                return 'green_fab:' + bg;
                            }
                        }
                        return null;
                    }"""
                )
                if hit:
                    logging.info(f"[ATTACHMENT] Layer 3 DOM click Send ({hit})")
                    return True
            except Exception as exc:
                logging.debug(f"[ATTACHMENT] Layer 3 DOM click failed: {exc}")
            logging.warning("[ATTACHMENT] All 3 Send button click layers failed.")
            return False

        def do_send_document(recipient: str, file_path: str, caption: str, filename: str, media_kind: str) -> dict[str, Any]:
            states: dict[str, bool] = {
                "file_selected": False,
                "file_attached": False,
                "preview_loaded": False,
                "send_attempted": False,
                "message_in_chat": False,
                "delivery_confirmed": False,
            }
            if page is None or page.is_closed():
                return {
                    "ok": False,
                    "status": "failed",
                    "error_code": "browser_closed",
                    "error": "WhatsApp Web browser window is closed.",
                    "filename": filename,
                    "media_type": media_kind,
                    "states": states,
                }
            timeout_ms = int(float(self._setting("wa_send_timeout_seconds", "35") or 35) * 1000)
            try:
                # 1. Navigate to the ACTUAL recipient chat
                ok_chat, err_code, err_msg = open_chat(recipient, text="", timeout_ms=timeout_ms)
                if not ok_chat:
                    return {
                        "ok": False,
                        "status": "failed",
                        "error_code": err_code or "chat_load_failed",
                        "error": err_msg or "Could not open recipient chat.",
                        "filename": filename,
                        "media_type": media_kind,
                        "states": states,
                        "diagnostic_screenshot": save_diag_screenshot(),
                    }

                before_cnt = count_outgoing_bubbles()

                # Dismiss any previously opened PDF/media viewer modal so it cannot hijack preview detection
                try:
                    viewer = page.locator('button:has-text("Edit PDF"), span[data-icon="x-viewer"]')
                    if viewer.count() > 0 and viewer.first.is_visible(timeout=300):
                        page.keyboard.press("Escape")
                        time.sleep(0.4)
                except Exception:
                    pass

                # 2. Select & attach file properly
                states["file_selected"] = True
                attached = select_attachment_file(file_path, media_kind)
                if not attached:
                    return {
                        "ok": False,
                        "status": "failed",
                        "error_code": "file_selection_failed",
                        "error": f"Failed to attach '{filename}' to WhatsApp Web.",
                        "filename": filename,
                        "media_type": media_kind,
                        "states": states,
                        "diagnostic_screenshot": save_diag_screenshot(),
                    }
                states["file_attached"] = True

                # 3. Wait for preview overlay (logs exact matched selector)
                prev_deadline = time.monotonic() + PREVIEW_DEADLINE_SECONDS
                preview_visible = False
                matched_preview_sel = None
                while time.monotonic() < prev_deadline:
                    matched_preview_sel = detect_preview_overlay()
                    if matched_preview_sel:
                        preview_visible = True
                        logging.info(f"[ATTACHMENT] Preview detected for '{filename}' via '{matched_preview_sel}'")
                        break
                    time.sleep(0.4)

                if not preview_visible:
                    states["delivery_stage"] = "TIMEOUT"
                    return {
                        "ok": False,
                        "status": "timeout",
                        "delivery_stage": "TIMEOUT",
                        "error_code": "preview_timeout",
                        "error": f"Media preview did not appear for '{filename}' within {PREVIEW_DEADLINE_SECONDS}s.",
                        "filename": filename,
                        "media_type": media_kind,
                        "states": states,
                        "diagnostic_screenshot": save_diag_screenshot(),
                    }
                states["preview_loaded"] = True
                states["delivery_stage"] = "UPLOADED"

                # 4. Type optional caption in preview caption box
                if caption:
                    for cap_sel in (
                        'div[aria-label*="Add a caption" i]',
                        'div[role="textbox"][aria-label*="caption" i]',
                        '[data-testid="media-caption-input-container"] div[contenteditable="true"]',
                    ):
                        try:
                            cap = page.locator(cap_sel).first
                            if cap.is_visible(timeout=1500):
                                cap.click()
                                cap.fill(caption)
                                break
                        except Exception:
                            continue

                # 5. Wait briefly for Send button to be clickable, then click Send ONCE
                send_deadline = time.monotonic() + 6.0
                send_clicked = False
                while time.monotonic() < send_deadline:
                    if click_preview_send():
                        send_clicked = True
                        break
                    time.sleep(0.4)
                if not send_clicked:
                    states["delivery_stage"] = "FAILED"
                    return {
                        "ok": False,
                        "status": "failed",
                        "delivery_stage": "FAILED",
                        "error_code": "send_button_failed",
                        "error": f"Could not click Send button for '{filename}'.",
                        "filename": filename,
                        "media_type": media_kind,
                        "states": states,
                        "diagnostic_screenshot": save_diag_screenshot(),
                    }
                states["send_attempted"] = True
                states["delivery_stage"] = "SENDING"

                # 6. Wait for outgoing bubble confirmation (NEVER treat preview close alone as 'sent',
                #    and NEVER blindly re-click Send while a large attachment is still uploading!)
                confirm_deadline = time.monotonic() + CONFIRMATION_DEADLINE_SECONDS
                confirmed = False
                preview_closed_after_send = False

                while time.monotonic() < confirm_deadline:
                    if count_outgoing_bubbles() > before_cnt:
                        confirmed = True
                        break
                    if not has_active_preview_overlay():
                        preview_closed_after_send = True
                    time.sleep(0.5)

                if confirmed:
                    states["message_in_chat"] = True
                    states["delivery_confirmed"] = True
                    states["delivery_stage"] = "SENT"
                    sent_at = _utc_now()
                    self._add_event("success", f"Attachment '{filename}' sent and confirmed in chat to +{recipient}.")
                    return {
                        "ok": True,
                        "status": "sent",
                        "delivery_stage": "SENT",
                        "sent_at": sent_at,
                        "filename": filename,
                        "media_type": media_kind,
                        "states": states,
                    }

                if preview_closed_after_send:
                    states["delivery_stage"] = "TIMEOUT"
                    self._add_event("warning", f"Preview closed for '{filename}' to +{recipient}, but outgoing bubble not confirmed.")
                    return {
                        "ok": False,
                        "uncertain": True,
                        "status": "sent_unconfirmed",
                        "delivery_stage": "TIMEOUT",
                        "error_code": "sent_unconfirmed",
                        "error": "Media preview closed after Send, but no new outgoing message bubble was confirmed. Check WhatsApp chat before retrying.",
                        "filename": filename,
                        "media_type": media_kind,
                        "states": states,
                        "diagnostic_screenshot": save_diag_screenshot(),
                    }

                states["delivery_stage"] = "TIMEOUT"
                return {
                    "ok": False,
                    "uncertain": True,
                    "status": "timeout",
                    "delivery_stage": "TIMEOUT",
                    "error_code": "document_not_sent",
                    "error": f"Attachment '{filename}' confirmation timed out after Send was clicked. Check WhatsApp chat before retrying to avoid duplicates.",
                    "filename": filename,
                    "media_type": media_kind,
                    "states": states,
                    "diagnostic_screenshot": save_diag_screenshot(),
                }
            except Exception as exc:
                return {
                    "ok": False,
                    "status": "failed",
                    "error_code": "document_send_failed",
                    "error": f"Attachment send error: {exc}",
                    "filename": filename,
                    "media_type": media_kind,
                    "states": states,
                    "diagnostic_screenshot": save_diag_screenshot(),
                }

        def poll_incoming_chats() -> None:
            """Read genuine visible unread/incoming chat previews from WhatsApp Web."""
            if not self._on_incoming or page is None or page.is_closed() or not self.is_connected():
                return
            try:
                rows = page.evaluate(
                    """() => {
                        const pane = document.querySelector('#pane-side');
                        if (!pane) return [];
                        const items = Array.from(pane.querySelectorAll('[role="listitem"], [data-testid="cell-frame-container"]')).slice(0, 15);
                        const out = [];
                        for (const el of items) {
                            const titleEl = el.querySelector('span[title][dir="auto"], span[title]');
                            const title = titleEl ? (titleEl.getAttribute('title') || '').trim() : '';
                            if (!title) continue;
                            const unreadEl = el.querySelector('[aria-label*="unread" i], span[data-testid="icon-unread-count"]');
                            if (!unreadEl) continue;
                            const texts = Array.from(el.querySelectorAll('span[dir="ltr"], span[dir="auto"]'))
                                .map(s => (s.innerText || '').trim())
                                .filter(t => t && t !== title);
                            const snippet = texts.length ? texts[texts.length - 1] : '';
                            const timeEl = el.querySelector('div[class*="_ak8i"], [data-testid="cell-frame-meta"] span');
                            const timeStr = timeEl ? (timeEl.innerText || '').trim() : '';
                            out.push({ contact: title, body: snippet, time: timeStr });
                        }
                        return out;
                    }"""
                )
                for row in (rows or []):
                    contact = str(row.get("contact") or "").strip()
                    body = str(row.get("body") or "").strip()
                    tstr = str(row.get("time") or "").strip()
                    if not contact or not body:
                        continue
                    import hashlib
                    wa_id = "wa_prev_" + hashlib.sha256(f"{contact}|{body}|{tstr}".encode("utf-8")).hexdigest()[:20]
                    if wa_id in self._seen_incoming_ids:
                        continue
                    self._seen_incoming_ids.add(wa_id)
                    if len(self._seen_incoming_ids) > 2000:
                        self._seen_incoming_ids.clear()
                    phone_digits = re.sub(r"\D+", "", contact)
                    phone_val = f"+{phone_digits}" if 7 <= len(phone_digits) <= 15 else contact
                    self._on_incoming({
                        "wa_message_id": wa_id,
                        "direction": "in",
                        "contact_name": contact,
                        "phone": phone_val,
                        "body": body,
                        "status": "received",
                        "event_ts": _utc_now(),
                    })
            except Exception:
                pass

        # ---------- Worker Loop ----------
        try:
            while not self._stop_event.is_set():
                try:
                    cmd = self._cmd_queue.get(timeout=0.5)
                except queue.Empty:
                    cmd = None

                if cmd is not None:
                    try:
                        if cmd.action == "connect":
                            try:
                                open_browser(force_new=bool(cmd.payload.get("force_new")), reopen=bool(cmd.payload.get("reopen")))
                                cmd.result = True
                            finally:
                                with self._lock:
                                    self._connect_inflight = False
                        elif cmd.action == "disconnect":
                            close_browser()
                            self._set_state(browser_launch_state="closed")
                            cmd.result = True
                            cmd.event.set()
                            return
                        elif cmd.action == "heal":
                            if page is not None and not page.is_closed():
                                page.reload(wait_until="commit", timeout=30000)
                                time.sleep(1.0)
                                inspect_page()
                            else:
                                open_browser(force_new=False)
                            cmd.result = True
                        elif cmd.action == "preview":
                            cmd.result = page.screenshot(full_page=False, timeout=10000) if (page is not None and not page.is_closed()) else None
                        elif cmd.action == "pairing_code":
                            cmd.result = do_pairing_code(cmd.payload["phone"])
                        elif cmd.action == "send_message":
                            cmd.result = do_send_message(cmd.payload["recipient"], cmd.payload["message"])
                        elif cmd.action == "send_document":
                            cmd.result = do_send_document(
                                cmd.payload["recipient"],
                                cmd.payload["file_path"],
                                cmd.payload["caption"],
                                cmd.payload["filename"],
                                cmd.payload["media_kind"],
                            )
                        else:
                            cmd.error = f"Unknown action: {cmd.action}"
                    except _HandledConnectError as exc:
                        # Already categorized, logged, and state-updated inside open_browser()
                        cmd.error = redact_secrets(str(exc))
                    except Exception as exc:
                        safe_err = redact_secrets(str(exc))
                        cmd.error = safe_err
                        with self._lock:
                            cur_cat = self._state.get("last_error_category") or "none"
                        self._set_state(
                            connection_status="error",
                            auth_state="network_error" if cur_cat in ("network_unavailable", "dns_failed") else "browser_error",
                            session_status="error",
                            reconnection_status="failed",
                            last_error=safe_err,
                            last_error_category=cur_cat if cur_cat != "none" else "worker_error",
                            last_error_retryable=True,
                        )
                        self._add_event("error", f"Worker error ({cmd.action}): {safe_err}")
                    finally:
                        cmd.event.set()

                now = time.monotonic()
                with self._lock:
                    cur_st = self._state["connection_status"]
                poll_interval = 1.0 if cur_st in ("starting", "launching", "browser_ready", "loading_whatsapp", "qr_ready", "authenticating", "pairing_ready") else 2.0
                if context is not None and page is not None and (now - last_poll) >= poll_interval:
                    last_poll = now
                    inspect_page()
                if cur_st == "connected" and context is not None and page is not None and (now - last_incoming_poll) >= 10.0:
                    last_incoming_poll = now
                    poll_incoming_chats()
        except Exception as fatal_exc:
            safe_err = redact_secrets(f"Worker crashed unexpectedly: {fatal_exc}")
            self._set_state(
                connection_status="error",
                auth_state="browser_error",
                session_status="error",
                reconnection_status="failed",
                browser_launch_state="crashed",
                last_error=safe_err,
                last_error_category="worker_crashed",
                last_error_retryable=True,
            )
            self._add_event("error", safe_err)
        finally:
            with self._lock:
                self._connect_inflight = False
            close_browser()
            # Never leave callers hanging forever on the command queue if the worker exits
            while True:
                try:
                    pending = self._cmd_queue.get_nowait()
                    if not pending.event.is_set():
                        pending.error = pending.error or "WhatsApp worker exited before completing command."
                        pending.event.set()
                except queue.Empty:
                    break

    # ---------- V27 Training Mode Helpers (Preserved) ----------

    def check_training_mode_status(self) -> dict[str, Any]:
        return {
            "ok": True,
            "training_mode": TRAINING_MODE,
            "separate_message_attachment": SEPARATE_MESSAGE_ATTACHMENT_TRAINING,
            "auto_train_after_completion": AUTO_TRAIN_AFTER_COMPLETION,
            "offline_management": OFFLINE_TRAINING_MANAGEMENT,
            "learning_rate": LEARNING_RATE,
            "persistence_ttl_hours": TRAINING_QUEUE_PERSISTENCE_HOURS,
            "training_log_dir": str(TRAINING_LOG_DIR),
        }

    def start_training_session(self, session_type: str = "general") -> dict[str, Any]:
        TRAINING_LOG_DIR.mkdir(parents=True, exist_ok=True)
        session_id = f"train_{int(time.time())}_{session_type}"
        rec = {
            "session_id": session_id,
            "session_type": session_type,
            "start_time": _utc_now(),
            "training_mode": TRAINING_MODE,
            "status": "started",
        }
        (TRAINING_LOG_DIR / f"session_{session_id}.json").write_text(json.dumps(rec, indent=2), encoding="utf-8")
        return {"ok": True, "session_id": session_id, "status": "started"}

    def record_training_feedback(
        self,
        session_id: str,
        success: bool,
        user_guidance: str = "",
        attachment_type: str = "",
        message_text: str = "",
    ) -> dict[str, Any]:
        TRAINING_LOG_DIR.mkdir(parents=True, exist_ok=True)
        path = TRAINING_LOG_DIR / "training_data.json"
        entries: list[dict[str, Any]] = json.loads(path.read_text(encoding="utf-8")) if path.is_file() else []
        entries.append({
            "entry_id": f"entry_{int(time.time())}",
            "session_id": session_id,
            "timestamp": _utc_now(),
            "success": bool(success),
            "user_guidance": user_guidance,
            "attachment_type": attachment_type,
            "message_text": message_text,
        })
        entries = entries[-1000:]
        path.write_text(json.dumps(entries, indent=2), encoding="utf-8")
        return {"ok": True, "entry_recorded": True, "total_entries": len(entries)}
